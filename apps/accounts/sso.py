"""Single sign-on with the company identity provider (OpenID Connect: Entra ID, Cognito, Okta, Keycloak...).

Off unless HERALD_OIDC_CLIENT_ID is set. People sign in with the provider, and Herald matches them to an existing
Herald user by email; roles are still given in Herald. Password sign-in keeps working.
"""

import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.http import Http404
from mozilla_django_oidc.auth import OIDCAuthenticationBackend
from mozilla_django_oidc.views import OIDCAuthenticationCallbackView, OIDCAuthenticationRequestView

from apps.core import audit

from .roles import Role

log = logging.getLogger(__name__)


def enabled():
    return settings.HERALD_OIDC_ENABLED


def claimed_email(claims):
    """The user's email: `email`, else an email-shaped `preferred_username` or `upn` (Entra ID often sends only
    those). Empty when the provider says the email isn't verified."""
    if claims.get("email_verified") is False:
        return ""
    for name in ("email", "preferred_username", "upn"):
        value = (claims.get(name) or "").strip().lower()
        if "@" in value:
            return value
    return ""


class HeraldOIDCBackend(OIDCAuthenticationBackend):
    def __init__(self, *args, **kwargs):
        # Django builds every backend on each sign-in; read the provider settings only when SSO is on.
        if enabled():
            super().__init__(*args, **kwargs)
        else:
            self.UserModel = get_user_model()

    def authenticate(self, request, **kwargs):
        if not enabled():
            return None
        return super().authenticate(request, **kwargs)

    def verify_claims(self, claims):
        return bool(claimed_email(claims))

    def filter_users_by_claims(self, claims):
        email = claimed_email(claims)
        if not email:
            return self.UserModel.objects.none()
        return self.UserModel.objects.filter(email__iexact=email)

    def get_or_create_user(self, access_token, id_token, payload):
        user = super().get_or_create_user(access_token, id_token, payload)
        if user is not None and self.request is not None:
            # Read by the sign-in audit entry.
            self.request.herald_login_method = "sso"
        return user

    def create_user(self, claims):
        """Only when HERALD_OIDC_CREATE_USERS is on: a new User (the lowest role), with no Herald password."""
        email = claimed_email(claims)
        user = self.UserModel.objects.create_user(
            email=email, password=None, role=Role.USER, full_name=(claims.get("name") or "")[:150]
        )
        audit.record("user.created", target=user, actor_label="single sign-on", role=user.role, via="sso")
        return user

    def update_user(self, user, claims):
        if not user.full_name and claims.get("name"):
            user.full_name = claims["name"][:150]
            user.save(update_fields=["full_name"])
        return user


class SignInView(OIDCAuthenticationRequestView):
    """/oidc/authenticate/: off (404) unless SSO is configured."""

    def __init__(self, *args, **kwargs):
        if enabled():
            super().__init__(*args, **kwargs)

    def dispatch(self, request, *args, **kwargs):
        if not enabled():
            raise Http404
        return super().dispatch(request, *args, **kwargs)


class CallbackView(OIDCAuthenticationCallbackView):
    """/oidc/callback/: back from the provider. A failure returns to the sign-in page with a reason."""

    def dispatch(self, request, *args, **kwargs):
        if not enabled():
            raise Http404
        return super().dispatch(request, *args, **kwargs)

    def login_failure(self):
        audit.record("auth.sso_failed", request=self.request)
        messages.error(
            self.request,
            "Single sign-on didn't sign you in. Your email may not be a Herald user yet, or the account is "
            "inactive; ask a Herald Superadmin.",
        )
        return super().login_failure()
