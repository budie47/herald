from .models import AuditEvent
from .net import client_ip


def record(action, *, actor=None, target=None, request=None, **details):
    """Write one audit event. `actor` defaults to the request's user. Never pass secrets in `details`."""
    if actor is None and request is not None:
        actor = getattr(request, "user", None)
    if actor is not None and not getattr(actor, "is_authenticated", False):
        actor = None
    event = AuditEvent(
        action=action,
        actor=actor,
        actor_label=str(actor) if actor else details.pop("actor_label", ""),
        details=details,
        ip_address=client_ip(request),
    )
    if target is not None:
        event.target_type = target._meta.label_lower
        event.target_id = str(target.pk)
        event.target_label = str(target)[:255]
    event.save()
    return event
