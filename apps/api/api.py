"""Herald API v1. Documentation (OpenAPI / Swagger) is at /api/v1/docs, the schema at /api/v1/openapi.json.

A copy of the schema is kept in docs/api/openapi.json (`manage.py export_openapi`); see docs/api/README.md.
"""

from datetime import datetime
from functools import wraps

from django.contrib.auth.views import redirect_to_login
from django.http import JsonResponse
from ninja import Field, NinjaAPI, Schema

from . import errors
from .auth import TokenAuth, UserSessionAuth, identify
from .dashboard import router as dashboard_router
from .directory import router as directory_router
from .dispositions import router as dispositions_router
from .findings import router as findings_router
from .findings import server_router

DESCRIPTION = """Application ownership and vulnerability data for other systems, such as the End of Life application.

**Authentication.** Send a service-account token: `Authorization: Bearer hrd_...`. Administrators create tokens in
Herald under Settings > Service accounts. Where Herald is set up for it, a service account may instead send an
access token from the company identity provider (OAuth2 client credentials). Each token has read-only scopes; an endpoint's scope is listed in its
description. Signed-in Herald users can also call the API from the browser, and see what their role allows.

**Paging.** Lists return `{"items": [...], "next_cursor": "...", "has_more": true}`. Pass `next_cursor` back as
`cursor` until `has_more` is false. `limit` is 100 by default, 1000 at most.

**Incremental sync.** Add `updated_since=<time>` to a list to get only rows changed since then, oldest change first.
Start the next sync from the largest `updated_at` you received, minus a few minutes for safety.

**Errors** always look like `{"error": {"code": "not_found", "message": "...", "details": null}}`. Codes:
`unauthorized` (401), `insufficient_scope` (403), `not_found` (404), `ambiguous` (409), `invalid_request` (422),
`invalid_cursor` / `bad_request` (400), `rate_limited` (429, with a `Retry-After` header).
"""


def docs_access(view):
    """The documentation and schema are for signed-in users and for valid tokens (so other teams can fetch the
    schema to generate a client)."""

    @wraps(view)
    def wrapped(request, *args, **kwargs):
        user = request.user
        signed_in = user.is_authenticated and user.is_active and not user.must_change_password
        header = request.headers.get("Authorization", "")
        token = identify(header[7:].strip(), request) if header.lower().startswith("bearer ") else None
        if signed_in or token is not None:
            return view(request, *args, **kwargs)
        if request.path.endswith(".json"):
            response = JsonResponse(
                {"error": {"code": "unauthorized", "message": "Sign in or send a token.", "details": None}},
                status=401,
            )
            response["WWW-Authenticate"] = 'Bearer realm="herald"'
            return response
        return redirect_to_login(request.get_full_path())

    return wrapped


class HeraldAPI(NinjaAPI):
    def get_openapi_operation_id(self, operation):
        # Plain names ("list_servers", "lookup") make readable methods in generated clients.
        return operation.view_func.__name__


api = HeraldAPI(
    title="Herald API",
    version="1.0.0",
    description=DESCRIPTION,
    urls_namespace="api",
    auth=[TokenAuth(), UserSessionAuth()],
    docs_decorator=docs_access,
)
errors.install(api)


class HealthOut(Schema):
    status: str


class WhoAmIOut(Schema):
    kind: str = Field(description="'token' (Herald API key), 'oauth' (identity provider token) or 'user'")
    name: str = Field(description="The service account's name, or the user's email")
    role: str | None = Field(None, description="Users only")
    token: str | None = Field(None, description="Tokens only: the token's name")
    scopes: list[str] | None = Field(None, description="Tokens only")
    rate_limit_per_minute: int | None = Field(None, description="Tokens only: shared by the account's tokens")
    expires_at: datetime | None = Field(None, description="Tokens only; null if it never expires")


@api.get("/health", auth=None, response=HealthOut, tags=["system"], summary="Is the API up?")
def health(request):
    return {"status": "ok"}


@api.get("/me", response={200: WhoAmIOut, **errors.ERRORS}, tags=["system"], summary="Who is calling")
def me(request):
    caller = request.auth
    if getattr(caller, "is_service", False):
        return {
            "kind": caller.kind,
            "name": caller.service_account.name,
            "token": caller.name,
            "scopes": caller.scopes,
            "rate_limit_per_minute": caller.service_account.rate_limit,
            "expires_at": caller.expires_at,
        }
    return {"kind": "user", "name": caller.email, "role": caller.role}


api.add_router("/", directory_router)
api.add_router("/", findings_router)
api.add_router("/", server_router)
api.add_router("/", dashboard_router)
api.add_router("/", dispositions_router)
