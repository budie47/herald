from functools import wraps

from django.core.exceptions import PermissionDenied

from .roles import has_capability


def capability_required(capability):
    """Return 403 unless the signed-in user's role has the capability."""

    def decorator(view):
        @wraps(view)
        def wrapped(request, *args, **kwargs):
            if not has_capability(request.user, capability):
                raise PermissionDenied
            return view(request, *args, **kwargs)

        return wrapped

    return decorator
