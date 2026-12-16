from ninja.security import HttpBearer, SessionAuth

from .models import ApiToken


class TokenAuth(HttpBearer):
    """`Authorization: Bearer hrd_...` for other systems. Tokens can read everything."""

    def authenticate(self, request, token):
        return ApiToken.authenticate(token)


class UserSessionAuth(SessionAuth):
    """Signed-in Herald users can call the API from the browser, with their own role's permissions."""

    def authenticate(self, request, key):
        user = super().authenticate(request, key)
        if user is None or not user.is_active or user.must_change_password:
            return None
        return user
