from django.core.exceptions import ValidationError
from django.db import transaction

from apps.applications.selectors import find_application
from apps.core import audit
from apps.dashboard.services import request_refresh
from apps.dispositions.services import request_sync as request_disposition_sync
from apps.teams.routing import request_apply as request_routing
from apps.webhooks import services as webhooks

from .models import AppSource, Server


@transaction.atomic
def assign_server(*, actor, server, app_id, request=None):
    """Give a server without a CMDB App ID an App ID in Herald (or clear it). CMDB's App ID can't be overridden."""
    server = Server.objects.select_for_update().get(pk=server.pk)
    if server.app_source == AppSource.CMDB:
        raise ValidationError("CMDB gives this server its App ID. Change it in CMDB.")
    application = None
    if app_id:
        application = find_application(app_id)
        if application is None:
            raise ValidationError(f"{app_id} isn't a registered App ID.")
    old = server.application.app_id if server.application else None
    new = application.app_id if application else None
    if old == new:
        return server
    server.application = application
    server.app_source = AppSource.MANUAL if application else AppSource.NONE
    server.assigned_by = actor
    server.save(update_fields=["application", "app_source", "assigned_by", "updated_at"])
    from apps.findings.services import touch_server_findings

    touch_server_findings(server_ids=[server.pk])
    request_refresh()
    request_routing()
    request_disposition_sync()
    audit.record("server.assigned", actor=actor, target=server, request=request, app_id=[old, new])
    webhooks.emit(
        "ownership.changed",
        {"object": "server", "name": server.name, "ci_id": server.ci_id, "app_id": [old, new]},
    )
    return server
