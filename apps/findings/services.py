"""Changes made in Herald to findings data. Each is checked here and written to the audit log."""

from django.core.exceptions import ValidationError
from django.db import transaction

from apps.core import audit
from apps.dashboard.services import request_refresh
from apps.inventory.models import Server

from .models import MatchMethod, QualysHost


@transaction.atomic
def match_host(*, actor, host, server_name, request=None):
    """Match a Qualys host to a CMDB server by hand, or with an empty name go back to automatic matching."""
    from .qualys import ServerIndex

    host = QualysHost.objects.select_for_update().get(pk=host.pk)
    old = host.server.name if host.server_id else None
    if server_name.strip():
        server = Server.objects.filter(name_key=server_name.strip().lower()).first()
        if server is None:
            raise ValidationError(f"{server_name.strip()} isn't a CMDB server in Herald.")
        host.server, host.match_method, host.match_note, host.matched_by = (
            server,
            MatchMethod.MANUAL,
            "",
            actor,
        )
    else:
        server_id, method, note = ServerIndex().match(host.name, host.ipv4)
        host.server_id, host.match_method, host.match_note, host.matched_by = server_id, method, note, None
    host.save(update_fields=["server", "match_method", "match_note", "matched_by"])
    new = host.server.name if host.server_id else None
    request_refresh()
    audit.record(
        "qualys_host.matched",
        actor=actor,
        target=host,
        request=request,
        server=[old, new],
        method=host.match_method,
    )
    return host
