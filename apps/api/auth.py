from ninja.security import HttpBearer, SessionAuth

from . import oauth, services
from .errors import ApiError
from .models import TOKEN_PREFIX, ApiToken


def identify(raw, request=None):
    """The service-account caller for a bearer token: an ApiToken (`hrd_...`), an oauth.ExternalToken (an identity
    provider access token), or None. Use of a dead token or of a disabled account is audited."""
    if raw.startswith(f"{TOKEN_PREFIX}_"):
        token = ApiToken.find(raw)
        if token is None:
            return None
        if not token.is_usable:
            services.record_refused(token, request)
            return None
        return token
    if oauth.enabled() and oauth.looks_like_jwt(raw):
        account, external = oauth.find(raw)
        if account is not None and external is None:
            services.record_oauth_refused(account, request)
        return external
    return None


class TokenAuth(HttpBearer):
    """`Authorization: Bearer ...` for service accounts. Each call is counted against the account's rate limit."""

    def authenticate(self, request, token):
        found = identify(token, request)
        if found is None:
            return None
        account = found.service_account
        allowed, hits, retry_after = services.count_call(account)
        if not allowed:
            services.record_rate_limited(account, request, hits)
            raise ApiError(
                429,
                "rate_limited",
                f"More than {account.rate_limit} calls this minute. Retry after {retry_after}s.",
                headers={"Retry-After": retry_after},
            )
        found.record_use()
        return found


class UserSessionAuth(SessionAuth):
    """Signed-in Herald users can call the API from the browser, with their own role's permissions."""

    def authenticate(self, request, key):
        user = super().authenticate(request, key)
        if user is None or not user.is_active or user.must_change_password:
            return None
        return user
