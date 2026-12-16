from apps.accounts.roles import has_capability

from .models import OPEN_STATUSES, ImportRun


def open_imports(request):
    """Imports waiting for someone: a badge in the menu and a banner on every page for people who can act."""
    user = getattr(request, "user", None)
    if user is None or not has_capability(user, "imports.manage"):
        return {}
    runs = list(
        ImportRun.objects.filter(status__in=OPEN_STATUSES).only("id", "kind", "status", "original_name")
    )
    return {"open_imports": runs}
