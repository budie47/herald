"""API authentication, service accounts, tokens, scopes, rate limits, errors and the Settings pages for them."""

from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from apps.accounts.roles import Role
from apps.api.models import ApiToken, RateWindow, Scope, ServiceAccount
from apps.core.models import AuditEvent

from .conftest import make_user, signed_in
from .factories import make_app, make_contact, make_token

pytestmark = pytest.mark.django_db


def bearer(raw):
    return {"Authorization": f"Bearer {raw}"}


def error(response):
    return response.json()["error"]["code"]


# Authentication -------------------------------------------------------------------------------------------------


def test_health_is_public(client):
    assert client.get("/api/v1/health").json() == {"status": "ok"}


def test_calls_without_credentials_are_refused(client):
    response = client.get("/api/v1/me")
    assert response.status_code == 401
    assert error(response) == "unauthorized"
    assert response["WWW-Authenticate"].startswith("Bearer")


def test_token_authenticates_and_records_use(client, superadmin):
    raw = make_token(superadmin, scopes=[Scope.APPLICATIONS], name="EoL application", rate_limit=50)
    response = client.get("/api/v1/me", headers=bearer(raw))
    assert response.status_code == 200
    assert response.json() == {
        "kind": "token",
        "name": "EoL application",
        "role": None,
        "token": "sync",
        "scopes": ["applications:read"],
        "rate_limit_per_minute": 50,
        "expires_at": None,
    }
    token = ApiToken.objects.get()
    assert token.last_used_at is not None
    assert raw not in token.key_hash and len(token.key_hash) == 64


def test_last_use_is_written_at_most_every_five_minutes(client, superadmin, django_assert_num_queries):
    raw = make_token(superadmin)
    client.get("/api/v1/me", headers=bearer(raw))
    # Token look-up and rate count only: no write of last_used_at.
    with django_assert_num_queries(2):
        client.get("/api/v1/me", headers=bearer(raw))


@pytest.mark.parametrize("change", ["revoke", "expire", "disable", "tamper", "garbage"])
def test_unusable_tokens_are_refused(client, superadmin, change):
    raw = make_token(superadmin)
    token = ApiToken.objects.get()
    if change == "revoke":
        token.revoked_at = timezone.now()
        token.save()
    elif change == "expire":
        token.expires_at = timezone.now() - timedelta(seconds=1)
        token.save()
    elif change == "disable":
        ServiceAccount.objects.update(is_active=False)
    elif change == "tamper":
        raw = raw[:-2] + ("aa" if not raw.endswith("aa") else "bb")
    else:
        raw = "not-a-token"
    response = client.get("/api/v1/applications", headers=bearer(raw))
    assert response.status_code == 401 and error(response) == "unauthorized"


@pytest.mark.parametrize("change", ["revoke", "expire", "disable"])
def test_use_of_a_dead_token_is_audited_once_an_hour(client, superadmin, change):
    raw = make_token(superadmin)
    token = ApiToken.objects.get()
    if change == "revoke":
        ApiToken.objects.update(revoked_at=timezone.now())
    elif change == "expire":
        ApiToken.objects.update(expires_at=timezone.now() - timedelta(days=1))
    else:
        ServiceAccount.objects.update(is_active=False)
    client.get("/api/v1/me", headers=bearer(raw))
    client.get("/api/v1/me", headers=bearer(raw))
    events = AuditEvent.objects.filter(action="api_token.refused")
    assert events.count() == 1
    event = events.get()
    assert event.target_id == str(token.pk) and event.actor is None
    assert event.actor_label == "service account System 1"
    ApiToken.objects.update(last_refused_at=timezone.now() - timedelta(hours=2))
    client.get("/api/v1/me", headers=bearer(raw))
    assert events.count() == 2


def test_tokens_are_shown_once_and_stored_hashed(superadmin):
    account = ServiceAccount.objects.create(name="EoL")
    token, raw = ApiToken.issue(service_account=account, name="x", created_by=superadmin)
    prefix = f"hrd_{token.lookup}_"
    assert raw.startswith(prefix)
    # The secret is token_urlsafe, which can itself contain "_", so take
    # everything after the prefix rather than splitting on "_".
    secret = raw.removeprefix(prefix)
    assert secret and not ApiToken.objects.filter(key_hash__contains=secret).exists()
    assert ApiToken.authenticate(raw) == token


def test_signed_in_users_can_call_the_api(plain_user):
    response = signed_in(plain_user).get("/api/v1/me")
    assert response.json()["kind"] == "user"
    assert response.json()["name"] == "user@example.com" and response.json()["role"] == Role.USER


def test_user_with_temporary_password_cannot_use_the_api():
    user = make_user(must_change_password=True)
    assert signed_in(user).get("/api/v1/me").status_code == 401


# Documentation --------------------------------------------------------------------------------------------------


def test_docs_need_sign_in_or_a_token(client, plain_user, superadmin):
    assert client.get("/api/v1/docs").status_code == 302
    assert signed_in(plain_user).get("/api/v1/docs").status_code == 200
    schema = signed_in(plain_user).get("/api/v1/openapi.json").json()
    assert schema["info"]["title"] == "Herald API"
    response = client.get("/api/v1/openapi.json")
    assert response.status_code == 401 and error(response) == "unauthorized"
    assert client.get("/api/v1/openapi.json", headers=bearer(make_token(superadmin))).status_code == 200


def test_schema_documents_scopes_errors_and_pages(plain_user):
    schema = signed_in(plain_user).get("/api/v1/openapi.json").json()
    servers = schema["paths"]["/api/v1/servers"]["get"]
    assert servers["x-required-scope"] == "servers:read" and "Scope: `servers:read`" in servers["description"]
    assert {"200", "401", "403", "429"} <= set(servers["responses"])
    assert "ServerPage" in schema["components"]["schemas"]
    assert {"items", "next_cursor", "has_more"} <= set(
        schema["components"]["schemas"]["ServerPage"]["properties"]
    )
    params = {p["name"] for p in servers["parameters"]}
    assert {"limit", "cursor", "updated_since", "ci_id", "hostname"} <= params


# Scopes ---------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path, scope",
    [
        ("/applications", Scope.APPLICATIONS),
        ("/applications/APP-1", Scope.APPLICATIONS),
        ("/cloud-accounts", Scope.APPLICATIONS),
        ("/lookup?app_id=APP-1", Scope.APPLICATIONS),
        ("/applications/APP-1/contacts", Scope.CONTACTS),
        ("/servers", Scope.SERVERS),
        ("/servers/srv-1", Scope.SERVERS),
        ("/cloud-findings", Scope.FINDINGS),
        ("/cloud-findings/summary", Scope.FINDINGS),
        ("/server-findings", Scope.FINDINGS),
        ("/server-findings/summary", Scope.FINDINGS),
        ("/dashboard", Scope.FINDINGS),
    ],
)
def test_each_endpoint_needs_its_scope(client, superadmin, path, scope):
    make_app("APP-1")
    others = [s for s in Scope.values if s != scope]
    without = client.get(f"/api/v1{path}", headers=bearer(make_token(superadmin, scopes=others)))
    assert without.status_code == 403 and error(without) == "insufficient_scope"
    assert scope in without.json()["error"]["message"]
    with_scope = client.get(f"/api/v1{path}", headers=bearer(make_token(superadmin, scopes=[scope])))
    assert with_scope.status_code != 403


def test_contacts_are_hidden_without_the_contacts_scope(client, superadmin):
    make_contact(make_app("APP-1"), "team@example.com")
    raw = make_token(superadmin, scopes=[Scope.APPLICATIONS])
    assert client.get("/api/v1/applications", headers=bearer(raw)).json()["items"][0]["contacts"] is None
    assert client.get("/api/v1/applications/APP-1", headers=bearer(raw)).json()["contacts"] is None
    by_contact = client.get("/api/v1/applications", {"contact": "team@example.com"}, headers=bearer(raw))
    assert by_contact.status_code == 403
    raw = make_token(superadmin, scopes=[Scope.APPLICATIONS, Scope.CONTACTS])
    items = client.get("/api/v1/applications", {"contact": "TEAM@example.com"}, headers=bearer(raw)).json()
    assert [c["email"] for c in items["items"][0]["contacts"]] == ["team@example.com"]


def test_hostname_lookup_also_needs_the_servers_scope(client, superadmin):
    raw = make_token(superadmin, scopes=[Scope.APPLICATIONS])
    response = client.get("/api/v1/lookup", {"hostname": "srv-1"}, headers=bearer(raw))
    assert response.status_code == 403 and "servers:read" in response.json()["error"]["message"]


# Rate limit -----------------------------------------------------------------------------------------------------


def test_rate_limit_per_service_account(client, superadmin):
    raw = make_token(superadmin, rate_limit=2)
    account = ServiceAccount.objects.get()
    second_token = ApiToken.issue(service_account=account, name="other", created_by=superadmin)[1]
    other_account = make_token(superadmin, rate_limit=2)
    assert client.get("/api/v1/me", headers=bearer(raw)).status_code == 200
    assert client.get("/api/v1/me", headers=bearer(second_token)).status_code == 200
    limited = client.get("/api/v1/me", headers=bearer(raw))
    assert limited.status_code == 429 and error(limited) == "rate_limited"
    assert 1 <= int(limited["Retry-After"]) <= 60
    # The limit is shared by the account's tokens, not other accounts.
    assert client.get("/api/v1/me", headers=bearer(second_token)).status_code == 429
    assert client.get("/api/v1/me", headers=bearer(other_account)).status_code == 200
    assert AuditEvent.objects.filter(action="api.rate_limited", target_id=str(account.pk)).count() == 1
    # A new minute starts a new count.
    RateWindow.objects.filter(service_account=account).update(
        window_start=timezone.now() - timedelta(minutes=2)
    )
    assert client.get("/api/v1/me", headers=bearer(raw)).status_code == 200


def test_signed_in_users_are_not_rate_limited(plain_user):
    client = signed_in(plain_user)
    for _ in range(3):
        assert client.get("/api/v1/me").status_code == 200
    assert not RateWindow.objects.exists()


# Errors ---------------------------------------------------------------------------------------------------------


def test_errors_have_one_shape(client, superadmin):
    raw = make_token(superadmin)
    invalid = client.get("/api/v1/applications", {"limit": 0}, headers=bearer(raw))
    assert invalid.status_code == 422
    body = invalid.json()["error"]
    assert body["code"] == "invalid_request" and body["details"][0]["field"] == "limit"
    missing = client.get("/api/v1/applications/NOPE", headers=bearer(raw))
    assert missing.status_code == 404
    assert missing.json() == {
        "error": {"code": "not_found", "message": "No application with App ID NOPE.", "details": None}
    }
    too_big = client.get("/api/v1/cloud-findings", {"limit": 1001}, headers=bearer(raw))
    assert too_big.status_code == 422


# Settings > Service accounts ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "role, allowed", [("superadmin", True), ("administrator", True), ("operation", False)]
)
def test_who_manages_service_accounts(role, allowed):
    client = signed_in(make_user(role))
    expected = 200 if allowed else 403
    assert client.get(reverse("settings:service_accounts")).status_code == expected
    account = ServiceAccount.objects.create(name=f"S-{role}")
    assert client.get(reverse("settings:service_account", args=[account.pk])).status_code == expected
    response = client.post(
        reverse("settings:api_token_create", args=[account.pk]), {"name": "x", "scopes": ["findings:read"]}
    )
    assert response.status_code == expected


def test_plain_users_cannot_manage_service_accounts(plain_user):
    assert signed_in(plain_user).get(reverse("settings:service_accounts")).status_code == 403


def test_administrator_creates_account_and_token_shown_once(administrator, client):
    admin = signed_in(administrator)
    response = admin.post(
        reverse("settings:service_accounts"),
        {"name": "EoL application", "owner_email": "eol@example.com", "rate_limit": 300, "description": ""},
    )
    account = ServiceAccount.objects.get()
    assert response.url == reverse("settings:service_account", args=[account.pk])
    assert account.rate_limit == 300 and account.created_by == administrator

    response = admin.post(
        reverse("settings:api_token_create", args=[account.pk]),
        {"name": "production", "scopes": ["applications:read", "servers:read"], "valid_for": "90"},
    )
    body = response.content.decode()
    raw = body.split('id="new-key">')[1].split("<")[0]
    token = ApiToken.objects.get()
    assert ApiToken.authenticate(raw) == token
    assert token.scopes == ["applications:read", "servers:read"]
    assert token.expires_at.date() == (timezone.now() + timedelta(days=90)).date()
    assert raw not in admin.get(reverse("settings:service_account", args=[account.pk])).content.decode()
    assert client.get("/api/v1/servers", headers=bearer(raw)).status_code == 200
    assert client.get("/api/v1/server-findings", headers=bearer(raw)).status_code == 403
    actions = set(AuditEvent.objects.values_list("action", flat=True))
    assert {"service_account.created", "api_token.created"} <= actions
    created = AuditEvent.objects.get(action="api_token.created")
    assert raw not in str(created.details) and created.details["scopes"] == token.scopes


def test_token_needs_a_scope_and_a_unique_account_name(administrator):
    admin = signed_in(administrator)
    account = ServiceAccount.objects.create(name="EoL")
    response = admin.post(
        reverse("settings:api_token_create", args=[account.pk]), {"name": "x", "valid_for": ""}
    )
    assert response.status_code == 400 and "Choose at least one scope" in response.content.decode()
    assert not ApiToken.objects.exists()
    response = admin.post(reverse("settings:service_accounts"), {"name": "EoL", "rate_limit": 10})
    assert response.status_code == 200 and ServiceAccount.objects.count() == 1


def test_never_expiring_token(administrator):
    account = ServiceAccount.objects.create(name="EoL")
    signed_in(administrator).post(
        reverse("settings:api_token_create", args=[account.pk]), {"name": "x", "scopes": ["findings:read"]}
    )
    assert ApiToken.objects.get().expires_at is None


def test_edit_account_is_audited(administrator):
    account = ServiceAccount.objects.create(name="EoL", rate_limit=600)
    signed_in(administrator).post(
        reverse("settings:service_account", args=[account.pk]),
        {"name": "EoL", "rate_limit": 100, "owner_email": "", "description": "Sync"},
    )
    account.refresh_from_db()
    assert account.rate_limit == 100
    event = AuditEvent.objects.get(action="service_account.updated")
    assert event.details["changes"]["rate_limit"] == [600, 100]


def test_revoke_token(administrator, client):
    raw = make_token(administrator)
    token = ApiToken.objects.get()
    response = signed_in(administrator).post(reverse("settings:api_token_revoke", args=[token.pk]))
    assert response.url == reverse("settings:service_account", args=[token.service_account_id])
    token.refresh_from_db()
    assert token.revoked_by == administrator and token.status == "Revoked"
    assert client.get("/api/v1/me", headers=bearer(raw)).status_code == 401
    assert AuditEvent.objects.filter(action="api_token.revoked").exists()


def test_disable_and_enable_account(administrator, client):
    raw = make_token(administrator)
    account = ServiceAccount.objects.get()
    admin = signed_in(administrator)
    admin.post(reverse("settings:service_account_toggle", args=[account.pk]))
    assert client.get("/api/v1/me", headers=bearer(raw)).status_code == 401
    assert ApiToken.objects.get().status == "Account disabled"
    admin.post(reverse("settings:service_account_toggle", args=[account.pk]))
    assert client.get("/api/v1/me", headers=bearer(raw)).status_code == 200
    actions = AuditEvent.objects.filter(action__startswith="service_account.").order_by("id")
    assert list(actions.values_list("action", flat=True)) == [
        "service_account.disabled",
        "service_account.enabled",
    ]


def test_list_page_and_old_tokens_address(superadmin):
    make_token(superadmin, name="EoL application")
    client = signed_in(superadmin)
    page = client.get(reverse("settings:service_accounts")).content.decode()
    assert "EoL application" in page
    assert client.get("/settings/api-tokens/").url == reverse("settings:service_accounts")


def test_published_openapi_file_is_current():
    """docs/api/openapi.json is what other teams generate clients from. Run `manage.py export_openapi` to update."""
    from apps.api.management.commands.export_openapi import DEFAULT_PATH, schema_text

    assert DEFAULT_PATH.read_text() == schema_text()


# Regressions from QA of Phase 6 --------------------------------------------------------------------------------


def test_disabled_account_cannot_get_a_token_even_by_direct_post(administrator):
    """BUG-1: the disabled button was the only guard."""
    from django.core.exceptions import ValidationError

    from apps.api import services

    account = ServiceAccount.objects.create(name="EoL", is_active=False)
    response = signed_in(administrator).post(
        reverse("settings:api_token_create", args=[account.pk]),
        {"name": "x", "scopes": ["findings:read"], "valid_for": "30"},
    )
    assert response.status_code == 400
    body = response.content.decode()
    assert "This service account is disabled" in body and 'id="new-key"' not in body
    assert not ApiToken.objects.exists()
    assert not AuditEvent.objects.filter(action="api_token.created").exists()
    with pytest.raises(ValidationError):
        services.issue_token(actor=administrator, account=account, name="x", scopes=["findings:read"])
    assert not ApiToken.objects.exists()


def test_active_token_count_leaves_out_revoked_expired_and_disabled(superadmin):
    """BUG-2: expired tokens were counted as active."""
    account = ServiceAccount.objects.create(name="EoL")
    for n in range(4):
        ApiToken.issue(
            service_account=account, name=f"ok{n}", created_by=superadmin, valid_days=30 if n else None
        )
    revoked, _ = ApiToken.issue(service_account=account, name="revoked", created_by=superadmin)
    expired, _ = ApiToken.issue(service_account=account, name="expired", created_by=superadmin)
    ApiToken.objects.filter(pk=revoked.pk).update(revoked_at=timezone.now())
    ApiToken.objects.filter(pk=expired.pk).update(expires_at=timezone.now() - timedelta(minutes=1))
    disabled = ServiceAccount.objects.create(name="Old", is_active=False)
    ApiToken.issue(service_account=disabled, name="ok", created_by=superadmin)

    response = signed_in(superadmin).get(reverse("settings:service_accounts"))
    counts = {a.name: a.active_tokens for a in response.context["accounts"]}
    assert counts == {"EoL": 4, "Old": 0}


def test_anonymous_schema_request_asks_for_a_bearer_token(client):
    """BUG-3: the schema's 401 lacked WWW-Authenticate, unlike every other API 401."""
    response = client.get("/api/v1/openapi.json")
    assert response.status_code == 401 and error(response) == "unauthorized"
    assert response["WWW-Authenticate"] == 'Bearer realm="herald"'
    assert client.get("/api/v1/me")["WWW-Authenticate"] == response["WWW-Authenticate"]
