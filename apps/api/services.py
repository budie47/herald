"""Service accounts and their API tokens: changes made in Settings, and the checks run on every API call."""

from datetime import timedelta

from django.core.exceptions import ValidationError
from django.db import connection, transaction
from django.utils import timezone

from apps.core import audit

from .models import ApiToken, RateWindow, ServiceAccount

ACCOUNT_FIELDS = ["name", "description", "owner_email", "rate_limit", "oauth_client_id", "oauth_scopes"]


def _label(account):
    return f"service account {account.name}"


@transaction.atomic
def create_service_account(*, actor, request=None, **fields):
    account = ServiceAccount(created_by=actor, **{k: fields[k] for k in ACCOUNT_FIELDS if k in fields})
    account.full_clean()
    account.save()
    audit.record("service_account.created", actor=actor, target=account, request=request)
    return account


@transaction.atomic
def update_service_account(*, actor, account, request=None, **fields):
    changes = {}
    for name in ACCOUNT_FIELDS:
        if name in fields and getattr(account, name) != fields[name]:
            changes[name] = [getattr(account, name), fields[name]]
            setattr(account, name, fields[name])
    if changes:
        account.full_clean()
        account.save()
        audit.record("service_account.updated", actor=actor, target=account, request=request, changes=changes)
    return account


@transaction.atomic
def set_service_account_active(*, actor, account, active, request=None):
    """Disabling an account stops every one of its tokens at once; enabling it lets unexpired ones work again."""
    if account.is_active == active:
        return account
    account.is_active = active
    account.save(update_fields=["is_active"])
    audit.record(
        "service_account.enabled" if active else "service_account.disabled",
        actor=actor,
        target=account,
        request=request,
    )
    return account


@transaction.atomic
def issue_token(*, actor, account, name, scopes, valid_days=None, request=None):
    """Returns (token, raw key). Show the raw key once; it is never stored."""
    account = ServiceAccount.objects.select_for_update().get(pk=account.pk)
    if not account.is_active:
        raise ValidationError("This service account is disabled. Enable it before creating a token.")
    token, raw = ApiToken.issue(
        service_account=account, name=name, created_by=actor, scopes=scopes, valid_days=valid_days
    )
    audit.record(
        "api_token.created",
        actor=actor,
        target=token,
        request=request,
        service_account=account.name,
        scopes=token.scopes,
        valid_days=valid_days,
    )
    return token, raw


@transaction.atomic
def revoke_token(*, actor, token, request=None):
    if token.revoked_at:
        return token
    token.revoked_at = timezone.now()
    token.revoked_by = actor
    token.save(update_fields=["revoked_at", "revoked_by"])
    audit.record("api_token.revoked", actor=actor, target=token, request=request)
    return token


def record_refused(token, request):
    """A revoked or expired token, or one of a disabled account, was used. Logged at most once an hour per token."""
    now = timezone.now()
    if token.last_refused_at and now - token.last_refused_at < timedelta(hours=1):
        return
    ApiToken.objects.filter(pk=token.pk).update(last_refused_at=now)
    audit.record(
        "api_token.refused",
        target=token,
        request=request,
        actor_label=_label(token.service_account),
        reason=token.status,
    )


def record_oauth_refused(account, request):
    """An identity provider token for a disabled service account. Logged at most once an hour per account."""
    now = timezone.now()
    if account.oauth_last_refused_at and now - account.oauth_last_refused_at < timedelta(hours=1):
        return
    ServiceAccount.objects.filter(pk=account.pk).update(oauth_last_refused_at=now)
    audit.record(
        "api_oauth.refused",
        target=account,
        request=request,
        actor_label=_label(account),
        reason="Account disabled",
    )


def count_call(account):
    """Count one call in the account's current minute. Returns (allowed, calls so far, seconds left in the minute).

    One upsert per call, in PostgreSQL, so every web worker shares the same count.
    """
    now = timezone.now()
    window = now.replace(second=0, microsecond=0)
    table = RateWindow._meta.db_table
    with connection.cursor() as cursor:
        cursor.execute(
            f"""
            INSERT INTO {table} (service_account_id, window_start, hits) VALUES (%s, %s, 1)
            ON CONFLICT (service_account_id) DO UPDATE SET
                hits = CASE WHEN {table}.window_start = EXCLUDED.window_start THEN {table}.hits + 1 ELSE 1 END,
                window_start = EXCLUDED.window_start
            RETURNING hits
            """,  # noqa: S608 (the table name is ours; values are parameters)
            [account.pk, window],
        )
        hits = cursor.fetchone()[0]
    retry_after = max(1, 60 - now.second)
    return hits <= account.rate_limit, hits, retry_after


def record_rate_limited(account, request, hits):
    """Logged once per minute: on the first call over the limit."""
    if hits == account.rate_limit + 1:
        audit.record(
            "api.rate_limited",
            target=account,
            request=request,
            actor_label=_label(account),
            limit_per_minute=account.rate_limit,
        )
