"""Single sign-on (OpenID Connect): off by default, matches existing users by email, audited."""

from unittest import mock
from urllib.parse import parse_qs, urlsplit

import pytest
from django.test import Client
from django.urls import reverse

from apps.accounts.models import User
from apps.accounts.roles import Role
from apps.accounts.sso import HeraldOIDCBackend, claimed_email
from apps.core.models import AuditEvent

from .conftest import PASSWORD, make_user

pytestmark = pytest.mark.django_db


@pytest.fixture
def sso(settings):
    settings.HERALD_OIDC_ENABLED = True
    settings.HERALD_OIDC_PROVIDER_NAME = "Contoso ID"
    settings.OIDC_RP_CLIENT_ID = "herald-client"
    settings.OIDC_RP_CLIENT_SECRET = "s3cret"
    settings.OIDC_OP_AUTHORIZATION_ENDPOINT = "https://idp.example.com/authorize"
    settings.OIDC_OP_TOKEN_ENDPOINT = "https://idp.example.com/token"
    settings.OIDC_OP_USER_ENDPOINT = "https://idp.example.com/userinfo"
    settings.OIDC_OP_JWKS_ENDPOINT = "https://idp.example.com/jwks"
    return settings


def start(client):
    response = client.get(reverse("oidc_authentication_init"))
    assert response.status_code == 302
    return response, parse_qs(urlsplit(response.url).query)["state"][0]


def finish(client, claims, state):
    """Come back from the provider with `claims` as the signed-in person."""
    with (
        mock.patch.object(
            HeraldOIDCBackend, "get_token", return_value={"id_token": "id", "access_token": "at"}
        ),
        mock.patch.object(HeraldOIDCBackend, "verify_token", return_value={"sub": "123"}),
        mock.patch.object(HeraldOIDCBackend, "get_userinfo", return_value=claims),
    ):
        return client.get(reverse("oidc_authentication_callback"), {"code": "abc", "state": state})


def signed_in_as(client):
    return client.get("/api/v1/me").json().get("name")


def test_off_by_default(client):
    assert client.get(reverse("oidc_authentication_init")).status_code == 404
    assert client.get(reverse("oidc_authentication_callback")).status_code == 404
    assert "Sign in with" not in client.get(reverse("accounts:login")).content.decode()


def test_login_page_offers_the_provider(client, sso):
    page = client.get(reverse("accounts:login"), {"next": "/servers/"}).content.decode()
    assert "Sign in with Contoso ID" in page and "/oidc/authenticate/?next=/servers/" in page


def test_sign_in_redirects_to_the_provider_with_pkce(client, sso):
    response, state = start(client)
    query = parse_qs(urlsplit(response.url).query)
    assert response.url.startswith("https://idp.example.com/authorize?")
    assert query["client_id"] == ["herald-client"] and query["response_type"] == ["code"]
    assert query["scope"] == ["openid email profile"] and query["code_challenge_method"] == ["S256"]
    assert query["nonce"] and state


def test_existing_user_signs_in_by_email(sso):
    user = make_user(Role.OPERATION, "ops@example.com")
    client = Client()
    _, state = start(client)
    response = finish(client, {"email": "OPS@Example.com", "name": "Ops Person"}, state)
    assert response.status_code == 302 and "/accounts/login" not in response.url
    assert signed_in_as(client) == "ops@example.com"
    event = AuditEvent.objects.filter(action="auth.login").latest("id")
    assert event.actor == user and event.details == {"method": "sso"}
    user.refresh_from_db()
    assert user.full_name == "Ops Person" and user.role == Role.OPERATION


def test_entra_preferred_username_is_used_when_there_is_no_email(sso):
    make_user(email="person@example.com")
    client = Client()
    _, state = start(client)
    finish(client, {"preferred_username": "Person@example.com"}, state)
    assert signed_in_as(client) == "person@example.com"


@pytest.mark.parametrize(
    "claims",
    [
        {"email": "stranger@example.com"},
        {"email": "person@example.com", "email_verified": False},
        {"preferred_username": "not-an-email"},
    ],
)
def test_refused_sign_ins_go_back_to_the_login_page(sso, claims):
    make_user(email="person@example.com")
    client = Client()
    _, state = start(client)
    response = finish(client, claims, state)
    assert response.url == "/accounts/login/"
    page = client.get(response.url).content.decode()
    assert "Single sign-on didn&#x27;t sign you in" in page
    assert client.get("/api/v1/me").status_code == 401
    assert AuditEvent.objects.filter(action="auth.sso_failed").exists()
    assert User.objects.count() == 1


def test_inactive_users_cannot_sign_in(sso):
    make_user(email="gone@example.com", is_active=False)
    client = Client()
    _, state = start(client)
    assert finish(client, {"email": "gone@example.com"}, state).url == "/accounts/login/"
    assert client.get("/api/v1/me").status_code == 401


def test_new_people_get_a_user_account_only_when_switched_on(sso):
    sso.HERALD_OIDC_CREATE_USERS = True
    sso.OIDC_CREATE_USER = True
    client = Client()
    _, state = start(client)
    finish(client, {"email": "new@example.com", "name": "New Person"}, state)
    user = User.objects.get(email="new@example.com")
    assert user.role == Role.USER and not user.has_usable_password() and user.full_name == "New Person"
    assert signed_in_as(client) == "new@example.com"
    assert AuditEvent.objects.get(action="user.created").details["via"] == "sso"


def test_a_forged_state_is_refused(sso):
    make_user(email="person@example.com")
    client = Client()
    start(client)
    response = finish(client, {"email": "person@example.com"}, "not-the-state")
    assert client.get("/api/v1/me").status_code == 401
    assert response.status_code in {302, 400}


def test_password_sign_in_still_works_with_sso_on(sso):
    make_user(email="pw@example.com")
    client = Client()
    response = client.post(reverse("accounts:login"), {"username": "pw@example.com", "password": PASSWORD})
    assert response.status_code == 302 and signed_in_as(client) == "pw@example.com"
    assert AuditEvent.objects.filter(action="auth.login").latest("id").details == {}


def test_claimed_email():
    assert claimed_email({"email": " A@B.com "}) == "a@b.com"
    assert claimed_email({"upn": "x@y.com"}) == "x@y.com"
    assert claimed_email({"email": "a@b.com", "email_verified": False}) == ""
    assert claimed_email({}) == ""
