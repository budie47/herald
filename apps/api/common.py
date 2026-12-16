"""Shared by every API module: who is calling, scope checks, and keyset (cursor) pagination.

Pagination is by keyset, not page numbers, so page 6,000 of 6 million findings costs the same as page 1: each page
continues after the last row of the previous one, through an index, and no total is counted.

- Without `updated_since`, rows come in `id` order.
- With `updated_since`, only rows changed at or after it come, in (`updated_at`, `id`) order, so a sync can resume
  from the last page and start the next sync from the newest `updated_at` it saw.
"""

import base64
import binascii
import json
from datetime import UTC, datetime
from functools import wraps

from django.db import connection
from django.utils.dateparse import parse_datetime
from ninja import Field, Router, Schema
from pydantic import create_model

from .errors import ApiError

DEFAULT_LIMIT = 100
MAX_LIMIT = 1000


def is_token(request):
    """True for a service account (an API key or an identity provider token), False for a signed-in user."""
    return getattr(request.auth, "is_service", False)


def caller(request):
    """The signed-in user, whose role limits what they see; None for a token, which sees everything it has scope for."""
    return None if is_token(request) else request.auth


def has_scope(request, scope):
    """Signed-in users have every scope: their role decides what they see."""
    return not is_token(request) or request.auth.has_scope(scope)


def check_scope(request, scope):
    if not has_scope(request, scope):
        raise ApiError(403, "insufficient_scope", f"This token doesn't have the '{scope}' scope.")


def requires(scope):
    """Endpoint decorator: refuse tokens without `scope`. The scope is also shown in the OpenAPI documentation."""

    def decorator(view):
        @wraps(view)
        def wrapped(request, *args, **kwargs):
            check_scope(request, scope)
            return view(request, *args, **kwargs)

        wrapped.required_scope = scope
        return wrapped

    return decorator


class ScopedRouter(Router):
    """Shows each endpoint's scope (from @requires) in its OpenAPI description and as `x-required-scope`."""

    def add_api_operation(self, path, methods, view_func, **kwargs):
        scope = getattr(view_func, "required_scope", None)
        if scope is not None:
            note = f"Scope: `{scope}`."
            description = kwargs.get("description")
            kwargs["description"] = f"{description}\n\n{note}" if description else note
            kwargs["openapi_extra"] = {**(kwargs.get("openapi_extra") or {}), "x-required-scope": str(scope)}
        super().add_api_operation(path, methods, view_func, **kwargs)


class PageParams(Schema):
    limit: int = Field(DEFAULT_LIMIT, ge=1, le=MAX_LIMIT, description=f"Rows per page, at most {MAX_LIMIT}")
    cursor: str = Field("", description="`next_cursor` from the previous page; empty for the first page")


_pages = {}


def page_of(item):
    """The response schema for a page of `item`, named after it (e.g. `ApplicationPage`) for generated clients."""
    if item not in _pages:
        name = item.__name__.removesuffix("Out") + "Page"
        _pages[item] = create_model(
            name,
            __base__=Schema,
            items=(list[item], ...),
            next_cursor=(
                str | None,
                Field(None, description="Pass as `cursor` to get the next page; null on the last page"),
            ),
            has_more=(bool, ...),
        )
    return _pages[item]


def _encode(data):
    return base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")


def _decode(cursor):
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        data = json.loads(raw)
        if not isinstance(data, dict) or not isinstance(data.get("id"), int):
            raise ValueError
        return data
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise ApiError(400, "invalid_cursor", "The cursor is not one Herald gave out.") from exc


def keyset(qs, page, updated_since=None):
    """One page of `qs`: {'items', 'next_cursor', 'has_more'}. See the module docstring for the order."""
    by_update = updated_since is not None
    if by_update:
        if updated_since.tzinfo is None:
            updated_since = updated_since.replace(tzinfo=UTC)
        qs = qs.filter(updated_at__gte=updated_since).order_by("updated_at", "id")
    else:
        qs = qs.order_by("id")
    if page.cursor:
        after = _decode(page.cursor)
        if after.get("u") != by_update:
            raise ApiError(
                400, "invalid_cursor", "This cursor was made with a different updated_since; start again."
            )
        if by_update:
            stamp = parse_datetime(after.get("t") or "")
            if stamp is None:
                raise ApiError(400, "invalid_cursor", "The cursor is not one Herald gave out.")
            table = connection.ops.quote_name(qs.model._meta.db_table)
            # A row comparison uses the (updated_at, id) index; the equivalent OR of two conditions does not.
            qs = qs.extra(  # noqa: S610 (fixed SQL; the values are parameters)
                where=[f"({table}.updated_at, {table}.id) > (%s, %s)"], params=[stamp, after["id"]]
            )
        else:
            qs = qs.filter(id__gt=after["id"])
    rows = list(qs[: page.limit + 1])
    has_more = len(rows) > page.limit
    rows = rows[: page.limit]
    next_cursor = None
    if has_more:
        last = rows[-1]
        data = {"u": by_update, "id": last.id}
        if by_update:
            data["t"] = last.updated_at.isoformat()
        next_cursor = _encode(data)
    return {"items": rows, "next_cursor": next_cursor, "has_more": has_more}


class SyncFilter(Schema):
    updated_since: datetime | None = Field(
        None,
        description="Only rows created or changed at or after this time (ISO 8601, e.g. 2026-12-16T00:00:00Z; "
        "UTC when no offset is given). Rows then come oldest change first.",
    )
