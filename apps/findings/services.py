"""Changes made in Herald to findings data. Each is checked here and written to the audit log."""

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from apps.core import audit
from apps.dashboard.services import request_refresh
from apps.dispositions.services import request_sync as request_disposition_sync
from apps.inventory.models import Server
from apps.teams.routing import request_apply as request_routing
from apps.webhooks import services as webhooks

from .models import MatchMethod, QualysHost, ServerFinding

TOUCH_BATCH = 5000


def touch_server_findings(*, host_ids=None, server_ids=None):
    """Give server findings a new `updated_at` when their owner changes but the finding itself doesn't (its host is
    matched to another server, or its server gets another App ID), so API syncs with `updated_since` see the move.
    """
    now, ids, total = timezone.now(), list(host_ids or server_ids or []), 0
    field = "host_id__in" if host_ids is not None else "host__server_id__in"
    for start in range(0, len(ids), TOUCH_BATCH):
        total += ServerFinding.objects.filter(**{field: ids[start : start + TOUCH_BATCH]}).update(
            updated_at=now
        )
    return total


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
    if old != new:
        touch_server_findings(host_ids=[host.pk])
    request_refresh()
    request_routing()
    request_disposition_sync()
    audit.record(
        "qualys_host.matched",
        actor=actor,
        target=host,
        request=request,
        server=[old, new],
        method=host.match_method,
    )
    if old != new:
        webhooks.emit(
            "ownership.changed",
            {
                "object": "qualys_host",
                "qualys_asset_id": host.qualys_id,
                "name": host.name,
                "server": [old, new],
            },
        )
    return host
