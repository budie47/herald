from axes.signals import user_locked_out
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from apps.core import audit


@receiver(user_logged_in)
def on_login(sender, request, user, **kwargs):
    method = getattr(request, "herald_login_method", None)
    audit.record("auth.login", actor=user, request=request, **({"method": method} if method else {}))


@receiver(user_logged_out)
def on_logout(sender, request, user, **kwargs):
    if user is not None:
        audit.record("auth.logout", actor=user, request=request)


@receiver(user_login_failed)
def on_login_failed(sender, credentials, request=None, **kwargs):
    # Django has already removed the password from `credentials`.
    email = (credentials.get("username") or "")[:254]
    audit.record("auth.login_failed", request=request, actor_label=email)


@receiver(user_locked_out)
def on_locked_out(sender, request, username, ip_address, **kwargs):
    audit.record("auth.locked_out", request=request, actor_label=(username or "")[:254])
