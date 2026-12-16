from django.contrib.auth.models import AnonymousUser

from .models import Disposition, Status


def pending(request):
    """How many requests wait for a decision, for the menu badge (Administrators only)."""
    user = getattr(request, "user", AnonymousUser())
    if not user.is_authenticated or not user.has_capability("dispositions.decide"):
        return {}
    return {"dispositions_pending": Disposition.objects.filter(status=Status.PENDING).count()}
