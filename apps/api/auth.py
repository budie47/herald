from ninja.security import HttpBearer, SessionAuth

from . import services
from .errors import ApiError
from .models import ApiToken


class TokenAuth(HttpBearer):
    """`Authorization: Bearer hrd_...` for service accounts. Each call is counted against the account's rate limit."""

    def authenticate(self, request, token):
        found = ApiToken.find(token)
        if found is None:
            return None
        if not found.is_usable:
            services.record_refused(found, request)
            return None
        allowed, hits, retry_after = services.count_call(found.service_account)
        if not allowed:
            services.record_rate_limited(found.service_account, request, hits)
            raise ApiError(
                429,
                "rate_limited",
                f"More than {found.service_account.rate_limit} calls this minute. Retry after {retry_after}s.",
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
