"""CMDB server report (ServiceNow) -> Server.

Rules:
- A server is identified by `name`, ignoring capitals.
- `u_id` is its App ID. More than one App ID, or a '/', rejects the row. CMDB's App ID always wins; a server without
  one keeps an App ID given to it in Herald.
- The same name twice counts once when the rows are identical; when they differ, both are rejected.
- Servers missing from the file are left as they are, so a partial file is safe.
- App IDs new to Herald are registered (without contacts) when the import is applied.
"""

import ipaddress
import re
from collections import defaultdict

from django.utils import timezone

from apps.applications.models import Application, Source, validate_app_id
from apps.ingest.adapters import Adapter
from apps.ingest.models import RowAction, StagedRow
from apps.ingest.reader import Columns

from .models import AppSource, Server

FIELDS = [
    "fqdn",
    "ci_id",
    "ip_addresses",
    "environment",
    "sys_class",
    "os",
    "os_version",
    "operational_status",
    "install_status",
    "hosting_model",
    "location",
    "assignment_group",
    "owned_by",
    "managed_by",
    "company",
]

COLUMNS = Columns(
    aliases={
        "name": ["name", "Asset Name", "hostname"],
        "app_id": ["u_id", "AppID", "App ID"],
        "fqdn": ["fqdn"],
        "ci_id": ["u_ci_global_id", "ci_id"],
        "ip_address": ["ip_address", "IP Address"],
        "environment": ["u_environment", "Environment"],
        "sys_class": ["sys_class_name", "class"],
        "os": ["os"],
        "os_version": ["os_version"],
        "operational_status": ["operational_status"],
        "install_status": ["install_status"],
        "hosting_model": ["u_hosting_model", "hosting_model"],
        "location": ["location"],
        "assignment_group": ["assignment_group", "support_group"],
        "owned_by": ["owned_by"],
        "managed_by": ["managed_by"],
        "company": ["company"],
    },
    required=["name"],
)

BATCH = 2000


def split_ips(text):
    ips = []
    for token in re.split(r"[,;\s]+", text or ""):
        try:
            ip = str(ipaddress.ip_address(token))
        except ValueError:
            continue
        if ip not in ips:
            ips.append(ip)
    return ips


def parse(mapped, raw):
    """One file row -> (data, None) or (None, reason)."""
    name = mapped.get("name", "").strip()
    if not name:
        return None, "The name is empty."
    app_id = mapped.get("app_id", "").strip()
    if app_id:
        try:
            validate_app_id(app_id)
        except Exception:
            return None, f"u_id '{app_id}' has more than one App ID or a '/'. A server belongs to one App ID."
    data = {f: mapped.get(f, "") for f in FIELDS if f != "ip_addresses"}
    data.update(
        name=name, app_id=app_id, ip_addresses=split_ips(mapped.get("ip_address", "")), attributes=raw
    )
    return data, None


def snapshot(server):
    data = {f: getattr(server, f) for f in FIELDS}
    data.update(name=server.name, app_id=server.cmdb_app_id, attributes=server.attributes)
    return data


def diff(server, data):
    changes = {}
    current = snapshot(server)
    for key in ["name", "app_id", *FIELDS]:
        if current[key] != data[key]:
            changes[key] = [current[key], data[key]]
    old_attrs, new_attrs = current["attributes"], data["attributes"]
    for column in sorted(set(old_attrs) | set(new_attrs)):
        if old_attrs.get(column, "") != new_attrs.get(column, ""):
            changes.setdefault("attributes", {})[column] = [
                old_attrs.get(column, ""),
                new_attrs.get(column, ""),
            ]
    return changes


def _resulting_app(server, data):
    """The App ID the server will have after this row: CMDB's, else one given in Herald."""
    if data["app_id"]:
        return data["app_id"].upper()
    if server is not None and server.app_source == AppSource.MANUAL and server.application_id:
        return server.application.app_id.upper()
    return ""


class CmdbAdapter(Adapter):
    kind = "cmdb"
    columns = COLUMNS
    rows_template = "ingest/_rows_cmdb.html"

    def stage(self, run, table):
        rows_by_key = defaultdict(list)
        staged = []
        for number, mapped, raw in table.rows():
            data, reason = parse(mapped, raw)
            if reason:
                staged.append(
                    StagedRow(
                        run=run,
                        row_number=number,
                        action=RowAction.REJECTED,
                        key=mapped.get("name", "")[:255],
                        data={"raw": raw},
                        reason=reason,
                    )
                )
                continue
            rows_by_key[data["name"].lower()].append((number, data))

        existing = {
            s.name_key: s
            for s in Server.objects.filter(name_key__in=list(rows_by_key)).select_related("application")
        }
        known_apps = {a.upper() for a in Application.objects.values_list("app_id", flat=True)}
        summary = defaultdict(int)
        new_app_ids = set()

        for key, entries in rows_by_key.items():
            first_number, data = entries[0]
            if len(entries) > 1:
                distinct = {repr(sorted((k, v) for k, v in d.items() if k != "name")) for _, d in entries}
                if len(distinct) > 1:
                    numbers = ", ".join(str(n) for n, _ in entries)
                    for number, d in entries:
                        staged.append(
                            StagedRow(
                                run=run,
                                row_number=number,
                                action=RowAction.REJECTED,
                                key=d["name"][:255],
                                data={"raw": d["attributes"]},
                                reason=f"'{d['name']}' appears on rows {numbers} with different details. Fix it in CMDB.",
                            )
                        )
                    continue
                summary["duplicates_merged"] += len(entries) - 1
            server = existing.get(key)
            if data["app_id"] and data["app_id"].upper() not in known_apps:
                new_app_ids.add(data["app_id"].upper())
            before = server.application.app_id.upper() if server and server.application_id else ""
            after = _resulting_app(server, data)
            if server is None:
                action, changes = RowAction.NEW, {}
            else:
                changes = diff(server, data)
                action = RowAction.UPDATED if changes else RowAction.UNCHANGED
            if server is not None and before != after:
                summary["app_changed"] += 1
                changes["owner"] = [before, after]
            staged.append(
                StagedRow(
                    run=run,
                    row_number=first_number,
                    action=action,
                    key=data["name"][:255],
                    data=data,
                    changes=changes,
                )
            )

        for start in range(0, len(staged), BATCH):
            StagedRow.objects.bulk_create(staged[start : start + BATCH])
        for row in staged:
            summary[row.action] += 1
        result = {k: summary.get(k, 0) for k in ["new", "updated", "unchanged", "rejected"]}
        result.update(
            app_changed=summary["app_changed"],
            duplicates_merged=summary["duplicates_merged"],
            new_app_ids=sorted(new_app_ids),
        )
        return result

    def apply(self, run):
        summary = dict(run.summary)
        rows = run.rows.filter(action__in=[RowAction.NEW, RowAction.UPDATED, RowAction.UNCHANGED])
        app_ids = {r.data["app_id"].upper() for r in rows.only("data") if r.data.get("app_id")}
        apps = {a.app_id.upper(): a for a in Application.objects.all()}
        created_apps = []
        for app_id in sorted(app_ids - set(apps)):
            app = Application.objects.create(app_id=app_id, source=Source.CMDB)
            apps[app_id] = app
            created_apps.append(app_id)

        # name_key is lower(name); keys in staged rows keep the file's capitals.
        servers = {
            s.name_key: s
            for s in Server.objects.filter(
                name_key__in=[k.lower() for k in rows.values_list("key", flat=True)]
            )
        }
        to_create, to_update, owner_changed = [], [], []
        now = timezone.now()
        for row in rows.iterator(chunk_size=BATCH):
            data = row.data
            server = servers.get(data["name"].lower())
            if server is None:
                server = Server(name=data["name"], name_key=data["name"].lower())
                to_create.append(server)
            elif row.action == RowAction.UNCHANGED:
                server.last_import = run
                to_update.append(server)
                continue
            else:
                server.updated_at = now
                to_update.append(server)
            app_before = server.application_id
            server.name = data["name"]
            for f in FIELDS:
                setattr(server, f, data[f])
            server.attributes = data["attributes"]
            server.cmdb_app_id = data["app_id"]
            server.last_import = run
            if data["app_id"]:
                server.application = apps[data["app_id"].upper()]
                server.app_source = AppSource.CMDB
            elif server.app_source == AppSource.CMDB:
                server.application = None
                server.app_source = AppSource.NONE
            if server.pk and server.application_id != app_before:
                owner_changed.append(server.pk)

        Server.objects.bulk_create(to_create, batch_size=BATCH)
        update_fields = [
            "name",
            "cmdb_app_id",
            "application",
            "app_source",
            "attributes",
            "last_import",
            "updated_at",
            *FIELDS,
        ]
        Server.objects.bulk_update(to_update, update_fields, batch_size=BATCH)
        from apps.findings.services import touch_server_findings

        touch_server_findings(server_ids=owner_changed)
        summary["applications_created"] = len(created_apps)
        summary["created_app_ids"] = created_apps
        # Qualys hosts are matched to CMDB servers by name or IP; the servers may have just changed.
        from apps.findings.qualys import rematch_hosts

        summary["qualys_hosts_rematched"] = rematch_hosts()
        return summary
