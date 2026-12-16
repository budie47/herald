from django.contrib.auth.middleware import LoginRequiredMiddleware as DjangoLoginRequiredMiddleware
from django.shortcuts import redirect
from django.urls import reverse

# The API authenticates its own requests (tokens or session), the health check is public, and single sign-on
# starts and ends before anyone is signed in.
PUBLIC_PREFIXES = ("/api/", "/healthz", "/static/", "/oidc/")


class LoginRequiredMiddleware(DjangoLoginRequiredMiddleware):
    """Every page needs a signed-in user unless its view is marked with @login_not_required."""

    def process_view(self, request, view_func, view_args, view_kwargs):
        if request.path.startswith(PUBLIC_PREFIXES):
            return None
        return super().process_view(request, view_func, view_args, view_kwargs)


class ForcePasswordChangeMiddleware:
    """Users with a temporary password can only change it or sign out."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated and user.must_change_password:
            allowed = {reverse("accounts:password_change"), reverse("accounts:logout")}
            if request.path not in allowed and not request.path.startswith(PUBLIC_PREFIXES):
                return redirect("accounts:password_change")
        return self.get_response(request)
