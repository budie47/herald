from django.conf import settings


def client_ip(request):
    """The browser's address. Behind a reverse proxy, the proxy sets X-Real-IP (see the install guide)."""
    if request is None:
        return None
    if getattr(settings, "HERALD_TRUST_X_REAL_IP", False):
        real_ip = request.META.get("HTTP_X_REAL_IP", "").strip()
        if real_ip:
            return real_ip
    return request.META.get("REMOTE_ADDR") or None


def axes_client_ip(request):
    return client_ip(request) or ""
