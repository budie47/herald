from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from apps.accounts.roles import Role
from apps.api.models import ApiToken
from apps.core.models import AuditEvent

from .conftest import make_user, signed_in

pytestmark = pytest.mark.django_db


def bearer(raw):
    return {"Authorization": f"Bearer {raw}"}


def test_health_is_public(client):
    assert client.get("/api/v1/health").json() == {"status": "ok"}


def test_calls_without_credentials_are_refused(client):
    assert client.get("/api/v1/me").status_code == 401


def test_token_authenticates_and_records_use(client, superadmin):
    token, raw = ApiToken.issue(name="EoL service", created_by=superadmin)
    response = client.get("/api/v1/me", headers=bearer(raw))
    assert response.status_code == 200
    assert response.json() == {"kind": "token", "name": "EoL service", "role": None}
    token.refresh_from_db()
    assert token.last_used_at is not None
    assert raw not in token.key_hash


@pytest.mark.parametrize("change", ["revoke", "expire", "tamper", "garbage"])
def test_unusable_tokens_are_refused(client, superadmin, change):
    token, raw = ApiToken.issue(name="x", created_by=superadmin)
    if change == "revoke":
        token.revoked_at = timezone.now()
        token.save()
    elif change == "expire":
        token.expires_at = timezone.now() - timedelta(seconds=1)
        token.save()
    elif change == "tamper":
        raw = raw[:-2] + ("aa" if not raw.endswith("aa") else "bb")
    else:
        raw = "not-a-token"
    assert client.get("/api/v1/me", headers=bearer(raw)).status_code == 401


def test_signed_in_users_can_call_the_api(plain_user):
    response = signed_in(plain_user).get("/api/v1/me")
    assert response.json() == {"kind": "user", "name": "user@example.com", "role": Role.USER}


def test_user_with_temporary_password_cannot_use_the_api():
    user = make_user(must_change_password=True)
    assert signed_in(user).get("/api/v1/me").status_code == 401


def test_docs_need_sign_in(client, plain_user):
    assert client.get("/api/v1/docs").status_code == 302
    assert signed_in(plain_user).get("/api/v1/docs").status_code == 200
    schema = signed_in(plain_user).get("/api/v1/openapi.json").json()
    assert schema["info"]["title"] == "Herald API"


def test_superadmin_creates_token_shown_once(superadmin):
    client = signed_in(superadmin)
    response = client.post(reverse("settings:api_tokens"), {"name": "EoL service", "valid_for": "90"})
    body = response.content.decode()
    token = ApiToken.objects.get()
    raw = body.split('id="new-key">')[1].split("<")[0]
    assert ApiToken.authenticate(raw) == token
    assert token.expires_at.date() == (timezone.now() + timedelta(days=90)).date()
    assert raw not in client.get(reverse("settings:api_tokens")).content.decode()
    assert AuditEvent.objects.filter(action="api_token.created").exists()


def test_superadmin_revokes_token(superadmin, client):
    token, raw = ApiToken.issue(name="x", created_by=superadmin)
    signed_in(superadmin).post(reverse("settings:api_token_revoke", args=[token.pk]))
    token.refresh_from_db()
    assert token.revoked_by == superadmin
    assert client.get("/api/v1/me", headers=bearer(raw)).status_code == 401


def test_only_superadmin_manages_tokens(administrator):
    assert signed_in(administrator).get(reverse("settings:api_tokens")).status_code == 403
