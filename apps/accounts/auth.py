def axes_username(request, credentials):
    """The email a sign-in attempt is for, lower-cased so `A@x.com` and `a@x.com` share one failure count.

    Django's failure signal passes {"username": ...}; Axes' own check may pass {"email": ...}. Read both, so the
    lockout check and the failure record always agree.
    """
    data = credentials or getattr(request, "POST", None) or {}
    value = data.get("username") or data.get("email") or ""
    return value.strip().lower()
