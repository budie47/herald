"""OAuth2 client credentials: a service account may call the API with an access token from the company identity
provider (Entra ID, Cognito, Okta...) instead of a Herald API key.

Off unless HERALD_OAUTH_ISSUER and HERALD_OAUTH_JWKS_URL are set. Herald checks the token's signature against the
provider's published keys, its issuer, expiry and (if HERALD_OAUTH_AUDIENCE is set) audience. The token's client ID
claim must be a service account's "identity provider client ID"; the account's "scopes for identity provider
tokens" are what it may read. Rate limits, disabling and the audit log work as for API keys.
"""

import logging
from datetime import UTC, datetime, timedelta
from functools import lru_cache

import jwt
from django.conf import settings
from django.utils import timezone

from .models import ServiceAccount

log = logging.getLogger(__name__)

LEEWAY_SECONDS = 60


def enabled():
    return bool(settings.HERALD_OAUTH_ISSUER and settings.HERALD_OAUTH_JWKS_URL)


def looks_like_jwt(raw):
    return raw.count(".") == 2


@lru_cache(maxsize=4)
def _jwks_client(url):
    # Keys are cached for an hour; a token signed with a new key makes PyJWT fetch the key set again.
    return jwt.PyJWKClient(url, cache_keys=True, lifespan=3600, timeout=10)


class ExternalToken:
    """The caller, when it sent an identity provider token: behaves like an ApiToken for the API."""

    is_service = True
    kind = "oauth"

    def __init__(self, service_account, client_id, expires_at):
        self.service_account = service_account
        self.client_id = client_id
        self.expires_at = expires_at
        self.name = f"identity provider client {client_id}"
        self.scopes = sorted(service_account.oauth_scopes)

    def has_scope(self, scope):
        return scope in self.scopes

    def record_use(self):
        now = timezone.now()
        last = self.service_account.oauth_last_used_at
        if last is None or now - last > timedelta(minutes=5):
            ServiceAccount.objects.filter(pk=self.service_account.pk).update(oauth_last_used_at=now)


def verify(raw):
    """The token's claims if it is valid for Herald, else None (the reason is logged)."""
    try:
        key = _jwks_client(settings.HERALD_OAUTH_JWKS_URL).get_signing_key_from_jwt(raw)
        audience = settings.HERALD_OAUTH_AUDIENCE
        claims = jwt.decode(
            raw,
            key.key,
            algorithms=settings.HERALD_OAUTH_ALGORITHMS,
            audience=audience or None,
            options={"require": ["exp", "iss"], "verify_aud": bool(audience)},
            leeway=LEEWAY_SECONDS,
        )
    except (jwt.PyJWTError, OSError) as exc:
        log.info("Identity provider token refused: %s", exc)
        return None
    if claims.get("iss") not in settings.HERALD_OAUTH_ISSUER:
        log.info("Identity provider token refused: issuer %r", claims.get("iss"))
        return None
    return claims


def client_id(claims):
    for name in settings.HERALD_OAUTH_CLIENT_ID_CLAIMS:
        if claims.get(name):
            return str(claims[name])
    return ""


def find(raw):
    """(service account, ExternalToken or None). The account is returned even when unusable, for the audit log."""
    claims = verify(raw)
    if claims is None:
        return None, None
    cid = client_id(claims)
    account = ServiceAccount.objects.filter(oauth_client_id=cid).first() if cid else None
    if account is None:
        log.info("Identity provider token refused: no service account has client ID %r", cid)
        return None, None
    if not account.is_active:
        return account, None
    expires_at = datetime.fromtimestamp(claims["exp"], tz=UTC)
    return account, ExternalToken(account, cid, expires_at)
