from .roles import capabilities_for


def permissions(request):
    """`can.users_manage` style flags for templates (dots replaced by underscores)."""
    user = getattr(request, "user", None)
    caps = capabilities_for(user) if user is not None else set()
    return {"can": {name.replace(".", "_"): True for name in caps}}
