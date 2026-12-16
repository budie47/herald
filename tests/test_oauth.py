"""OAuth2 client credentials: identity provider access tokens for service accounts."""

import json
import time
from unittest import mock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.urls import reverse

from apps.api import oauth
from apps.api.models import RateWindow, Scope, ServiceAccount
from apps.core.models import AuditEvent

from .conftest import signed_in
from .factories import make_app

pytestmark = pytest.mark.django_db

ISSUER = "https://login.example.com/tenant/v2.0"
AUDIENCE = "api://herald"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwks():
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
    return {"keys": [{**jwk, "kid": "k1", "use": "sig", "alg": "RS256"}]}


@pytest.fixture
def idp(settings):
    settings.HERALD_OAUTH_ISSUER = [ISSUER]
    settings.HERALD_OAUTH_JWKS_URL = "https://login.example.com/keys"
    settings.HERALD_OAUTH_AUDIENCE = AUDIENCE
    oauth._jwks_client.cache_clear()
    with mock.patch.object(jwt.PyJWKClient, "fetch_data", return_value=_jwks()) as fetch:
        yield fetch
    oauth._jwks_client.cache_clear()


def access_token(key=KEY, kid="k1", **claims):
    now = int(time.time())
    body = {"iss": ISSUER, "aud": AUDIENCE, "azp": "eol-client", "iat": now, "exp": now + 3600, **claims}
    return jwt.encode(
        {k: v for k, v in body.items() if v is not None}, key, algorithm="RS256", headers={"kid": kid}
    )


@pytest.fixture
def account():
    return ServiceAccount.objects.create(
        name="EoL application", oauth_client_id="eol-client", oauth_scopes=[Scope.APPLICATIONS, Scope.SERVERS]
    )


def call(client, path, token):
    return client.get(f"/api/v1{path}", headers={"Authorization": f"Bearer {token}"})


def test_valid_token_acts_as_the_service_account(client, idp, account):
    make_app("APP-1")
    me = call(client, "/me", access_token()).json()
    assert me["kind"] == "oauth" and me["name"] == "EoL application"
    assert me["token"] == "identity provider client eol-client"
    assert me["scopes"] == ["applications:read", "servers:read"] and me["expires_at"]
    assert call(client, "/applications", access_token()).status_code == 200
    denied = call(client, "/cloud-findings", access_token())
    assert denied.status_code == 403 and denied.json()["error"]["code"] == "insufficient_scope"
    account.refresh_from_db()
    assert account.oauth_last_used_at is not None


@pytest.mark.parametrize(
    "token",
    [
        pytest.param(lambda: access_token(iss="https://evil.example.com"), id="wrong issuer"),
        pytest.param(lambda: access_token(aud="api://other"), id="wrong audience"),
        pytest.param(lambda: access_token(exp=int(time.time()) - 3600), id="expired"),
        pytest.param(lambda: access_token(exp=None), id="no expiry"),
        pytest.param(lambda: access_token(key=OTHER_KEY), id="wrong key"),
        pytest.param(lambda: access_token(azp="someone-else"), id="unknown client"),
        pytest.param(lambda: access_token(azp=None), id="no client claim"),
        pytest.param(
            lambda: jwt.encode(
                {"iss": ISSUER, "azp": "eol-client"},
                "a-shared-secret-that-is-32-bytes-long",
                algorithm="HS256",
            ),
            id="hs256",
        ),
        pytest.param(lambda: "not.a.jwt", id="garbage"),
    ],
)
def test_bad_tokens_are_refused(client, idp, account, token):
    response = call(client, "/me", token())
    assert response.status_code == 401 and response.json()["error"]["code"] == "unauthorized"


def test_other_client_id_claims(client, idp, account, settings):
    # Cognito puts the client in `client_id` and gives no audience; Entra v1 uses `appid`.
    settings.HERALD_OAUTH_AUDIENCE = ""
    assert call(client, "/me", access_token(azp=None, aud=None, client_id="eol-client")).status_code == 200
    assert call(client, "/me", access_token(azp=None, appid="eol-client")).status_code == 200


def test_several_issuers(client, idp, account, settings):
    settings.HERALD_OAUTH_ISSUER = ["https://sts.example.com/tenant/", ISSUER]
    assert call(client, "/me", access_token()).status_code == 200
    assert call(client, "/me", access_token(iss="https://sts.example.com/tenant/")).status_code == 200


def test_off_unless_configured(client, account, settings):
    settings.HERALD_OAUTH_ISSUER = []
    settings.HERALD_OAUTH_JWKS_URL = ""
    with mock.patch.object(jwt.PyJWKClient, "fetch_data") as fetch:
        assert call(client, "/me", access_token()).status_code == 401
    fetch.assert_not_called()


def test_disabled_account_is_refused_and_audited_once_an_hour(client, idp, account):
    ServiceAccount.objects.update(is_active=False)
    for _ in range(3):
        assert call(client, "/me", access_token()).status_code == 401
    events = AuditEvent.objects.filter(action="api_oauth.refused")
    assert events.count() == 1 and events.get().target_id == str(account.pk)


def test_rate_limit_is_shared_with_the_accounts_api_keys(client, idp, account):
    from .factories import make_token

    ServiceAccount.objects.update(rate_limit=2)
    key = make_token(account=account)
    assert call(client, "/me", key).status_code == 200
    assert call(client, "/me", access_token()).status_code == 200
    limited = call(client, "/me", access_token())
    assert limited.status_code == 429 and limited["Retry-After"]
    assert RateWindow.objects.get(service_account=account).hits == 3


def test_keys_are_fetched_once_and_cached(client, idp, account):
    for _ in range(3):
        call(client, "/me", access_token())
    assert idp.call_count == 1


def test_schema_can_be_read_with_an_identity_provider_token(client, idp, account):
    response = client.get("/api/v1/openapi.json", headers={"Authorization": f"Bearer {access_token()}"})
    assert response.status_code == 200


def test_settings_page_sets_client_id_and_scopes(administrator, idp):
    account = ServiceAccount.objects.create(name="EoL")
    client = signed_in(administrator)
    page = client.get(reverse("settings:service_account", args=[account.pk])).content.decode()
    assert "Identity provider tokens" in page and "Not set up on this Herald" not in page
    client.post(
        reverse("settings:service_account", args=[account.pk]),
        {
            "name": "EoL",
            "rate_limit": 600,
            "oauth_client_id": " eol-client ",
            "oauth_scopes": ["findings:read"],
        },
    )
    account.refresh_from_db()
    assert account.oauth_client_id == "eol-client" and account.oauth_scopes == ["findings:read"]
    changes = AuditEvent.objects.get(action="service_account.updated").details["changes"]
    assert changes["oauth_client_id"] == ["", "eol-client"]


def test_client_id_is_unique_but_may_be_empty(administrator):
    ServiceAccount.objects.create(name="A", oauth_client_id="eol-client")
    ServiceAccount.objects.create(name="B")
    other = ServiceAccount.objects.create(name="C")
    response = signed_in(administrator).post(
        reverse("settings:service_account", args=[other.pk]),
        {"name": "C", "rate_limit": 600, "oauth_client_id": "eol-client"},
    )
    assert response.status_code == 400 and "already uses this client ID" in response.content.decode()


def test_page_says_when_not_set_up(administrator, settings):
    settings.HERALD_OAUTH_ISSUER = []
    account = ServiceAccount.objects.create(name="EoL")
    page = (
        signed_in(administrator).get(reverse("settings:service_account", args=[account.pk])).content.decode()
    )
    assert "Not set up on this Herald" in page
