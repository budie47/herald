"""Salus cloud vulnerability report -> CloudFinding.

Rules:
- A finding is identified by its Salus `Alert ID`. The same Alert ID twice counts once when the rows are identical;
  when they differ, both are rejected.
- App ID: the row's own App ID, else the App ID given to its cloud account in Herald, else Unassigned.
- App IDs and cloud accounts new to Herald are registered when the import is applied. Salus contacts fill an
  application's contacts until someone edits its contacts in Herald; after that, differences are only shown on the
  preview. The OMNI Technical contact fills the Support team (who gets the notifications) when Herald has no Support
  team of its own; the OMNI Group contact is kept as a Group contact. OMNI Business, CMS and Financial aren't read.
- Lifecycle: a finding is Remediated when a newer scan of the same account and asset no longer lists it. Only
  severities present in the file can be closed, so a High-only export never closes Critical findings. A rejected
  row is never proof of a fix: its alert, or its whole asset when the alert is unknown, stays open.
- Rows older than what Herald already has are skipped, so uploading an old file changes nothing.
- Cloud accounts: an account that has never had an App ID gets one when all its open alerts that carry an App ID
  (after this file) carry the same one, and there are at least Settings' minimum of them. An account someone
  assigned or cleared is never touched. This can be turned off in Settings > Findings policy.
"""

import hashlib
import json
from collections import Counter, defaultdict

from django.db.models import Count
from django.db.models.functions import Upper
from django.utils import timezone

from apps.applications.models import (
    Application,
    CloudAccount,
    Contact,
    ContactRole,
    Provider,
    validate_app_id,
)
from apps.applications.models import Source as AppRecordSource
from apps.applications.services import auto_assign_cloud_account
from apps.core.models import SiteSettings
from apps.ingest.adapters import Adapter
from apps.ingest.models import RowAction, StagedRecord, StagedRow
from apps.ingest.reader import Columns
from apps.ingest.values import BadValue, from_iso, iso, parse_date, split_emails

from .models import SEVERITY_NAMES, AppSource, CloudFinding, FindingStatus, Severity, Vulnerability

BATCH = 2000
LIST_LIMIT = 100

CONTACT_FIELDS = {
    "contact_technical": ContactRole.SUPPORT,
    "contact_group": ContactRole.GROUP,
}
SALUS_ROLES = list(CONTACT_FIELDS.values())
APP_FIELDS = {"name": "app_service", "portfolio": "portfolio", "service_area": "service_area"}
ORG_FIELDS = ["csb_id", "cms", "function", "firm", "country"]
DETAIL_FIELDS = ["layer_id", "layer_instruction"]
FINDING_FIELDS = [
    "asset_type",
    "asset_id",
    "environment",
    "cluster",
    "instance",
    "repository",
    "registry",
    "image",
    "package",
    "current_version",
    "fixed_version",
    "package_path",
    "os",
    "os_version",
]
DATE_FIELDS = ["first_seen", "slo_date", "os_end_of_life"]
# What makes a row "Updated" rather than "Unchanged". last_seen moves on every scan, so it isn't one of them.
COMPARED = ["account", "vulnerability", "severity", "salus_app_id", *FINDING_FIELDS, *DATE_FIELDS, "details"]

COLUMNS = Columns(
    aliases={
        "alert_id": ["Alert ID"],
        "account_id": ["Account ID", "Subscription ID"],
        "account_name": ["Account Name", "Subscription Name"],
        "csp": ["CSP", "Cloud Provider", "Provider"],
        "asset_type": ["Asset Type"],
        "asset_id": ["Asset ID"],
        "alert_opened": ["Alert Opened", "First Seen"],
        "last_scan": ["Last Scan", "Last Seen"],
        "slo_date": ["SLO Date"],
        "severity": ["Severity"],
        "cve": ["CVE ID", "CVE", "Vulnerability ID"],
        "cve_description": ["CVE Description", "Description"],
        "cve_link": ["CVE Link", "Link"],
        "cluster": ["Cluster"],
        "instance": ["Instance"],
        "repository": ["Repository"],
        "registry": ["Registry"],
        "image": ["Image", "Image Tag"],
        "package": ["Package"],
        "current_version": ["Current Version", "Installed Version"],
        "fixed_version": ["Recommended Version", "Fixed Version"],
        "package_path": ["Package Path"],
        "layer_id": ["Layer ID"],
        "layer_instruction": ["Layer Instruction"],
        "os": ["OS"],
        "os_version": ["OS Version"],
        "os_end_of_life": ["End of Life", "OS End of Life"],
        "environment": ["Environment"],
        "app_id": ["App ID", "AppID"],
        "app_service": ["App Service", "Application Name"],
        "portfolio": ["Service Portfolio"],
        "service_area": ["Service Area"],
        "data_classification": ["Data Classification"],
        "csb_id": ["CSB ID"],
        "cms": ["CMS"],
        "function": ["Function"],
        "firm": ["Participating Firm"],
        "country": ["Country"],
        "contact_technical": ["OMNI Technical Contact", "Technical Contact"],
        "contact_group": ["OMNI Group Contact", "Group Contact"],
    },
    required=["alert_id", "account_id", "asset_id", "severity", "cve", "last_scan"],
)

MAX = {
    **{f: CloudFinding._meta.get_field(f).max_length for f in [*FINDING_FIELDS, "alert_id"]},
    "key": Vulnerability._meta.get_field("key").max_length,
    "account_id": CloudAccount._meta.get_field("account_id").max_length,
}

# Rows that leave their finding open once applied.
LIVE = [RowAction.NEW, RowAction.UPDATED, RowAction.UNCHANGED, RowAction.REOPENED]

PROVIDERS = {"aws": Provider.AWS, "amazon": Provider.AWS, "azure": Provider.AZURE, "gcp": Provider.GCP}


def provider_of(csp, account_id):
    name = (csp or "").strip().lower()
    for prefix, provider in PROVIDERS.items():
        if name.startswith(prefix):
            return provider
    if not name and account_id.isdigit() and len(account_id) == 12:
        return Provider.AWS
    return Provider.OTHER


def account_key(provider, account_id):
    return f"{provider}:{account_id}"


class Rejected(Exception):
    pass


def _date(mapped, field, label):
    try:
        return parse_date(mapped.get(field, ""))
    except BadValue as exc:
        raise Rejected(f"{label} '{exc}' isn't a date (expected e.g. 15 December 2026).") from None


def parse(mapped):
    """One file row -> the finding's data. Raises Rejected with the reason."""
    for field, label in [
        ("alert_id", "Alert ID"),
        ("account_id", "Account ID"),
        ("asset_id", "Asset ID"),
        ("cve", "CVE ID"),
    ]:
        if not mapped.get(field, "").strip():
            raise Rejected(f"The {label} is empty.")
    severity = SEVERITY_NAMES.get(mapped["severity"].strip().lower())
    if severity is None:
        raise Rejected(f"Severity '{mapped['severity']}' isn't one of Critical, High, Medium, Low or Info.")
    last_seen = _date(mapped, "last_scan", "Last Scan")
    if last_seen is None:
        raise Rejected("Last Scan is empty, so Herald can't tell how recent this row is.")
    first_seen = _date(mapped, "alert_opened", "Alert Opened") or last_seen
    slo_date = _date(mapped, "slo_date", "SLO Date")
    try:
        os_eol = parse_date(mapped.get("os_end_of_life", ""))
    except BadValue:
        os_eol = None  # Informational only; never a reason to drop a finding.
    app_id = mapped.get("app_id", "").strip()
    if app_id:
        try:
            validate_app_id(app_id)
        except Exception:
            raise Rejected(
                f"App ID '{app_id}' has more than one App ID or a '/'. A finding belongs to one App ID."
            ) from None
    alert_id = mapped["alert_id"].strip()
    if len(alert_id) > MAX["alert_id"]:
        raise Rejected(f"The Alert ID is longer than {MAX['alert_id']} characters.")
    cve = mapped["cve"].strip().upper()
    if len(cve) > MAX["key"]:
        raise Rejected(f"The CVE ID is longer than {MAX['key']} characters.")
    account_id = mapped["account_id"].strip()
    if len(account_id) > MAX["account_id"]:
        raise Rejected(f"The Account ID is longer than {MAX['account_id']} characters.")
    provider = provider_of(mapped.get("csp", ""), account_id)
    data = {f: mapped.get(f, "").strip()[: MAX[f]] for f in FINDING_FIELDS}
    data.update(
        alert_id=alert_id,
        account=account_key(provider, account_id),
        vulnerability=cve,
        severity=int(severity),
        salus_app_id=app_id,
        first_seen=iso(first_seen),
        last_seen=iso(last_seen),
        slo_date=iso(slo_date),
        os_end_of_life=iso(os_eol),
        details={f: mapped[f] for f in DETAIL_FIELDS if mapped.get(f)},
    )
    return data


def snapshot(finding):
    """An existing finding (a values() dict) in the same shape as parse() output."""
    return {
        **{f: finding[f] for f in FINDING_FIELDS},
        "account": account_key(finding["account__provider"], finding["account__account_id"]),
        "vulnerability": finding["vulnerability__key"],
        "severity": finding["severity"],
        "salus_app_id": finding["salus_app_id"],
        **{f: iso(finding[f]) for f in DATE_FIELDS},
        "details": finding["details"],
    }


SNAPSHOT_VALUES = [
    "id",
    "alert_id",
    "status",
    "last_seen",
    "remediated_on",
    "account__provider",
    "account__account_id",
    "vulnerability__key",
    "severity",
    "salus_app_id",
    "details",
    *FINDING_FIELDS,
    *DATE_FIELDS,
]


def agreed_app_ids(tags, minimum):
    """{account: Counter(App ID in capitals: open alerts)} -> {account: (App ID, alerts)} for the accounts whose
    alerts with an App ID all carry the same one, at least `minimum` of them. Alerts without an App ID don't count."""
    agreed = {}
    for account, counts in tags.items():
        if len(counts) == 1:
            ((app_id, n),) = counts.items()
            if n >= minimum:
                agreed[account] = (app_id, n)
    return agreed


def _open_tags(findings, key):
    """Open findings with an App ID of their own -> {key(account values): Counter(App ID in capitals)}."""
    tags = defaultdict(Counter)
    rows = (
        findings.filter(status=FindingStatus.OPEN)
        .exclude(salus_app_id="")
        .annotate(app=Upper("salus_app_id"))
        .values("account_id", "account__provider", "account__account_id", "app")
        .annotate(n=Count("id"))
        .order_by()
    )
    for row in rows:
        tags[key(row)][row["app"]] += row["n"]
    return tags


def _fingerprint(data):
    return hashlib.sha1(json.dumps(data, sort_keys=True).encode(), usedforsecurity=False).hexdigest()


class Collector:
    """Everything read from the file that isn't one row: accounts, applications, vulnerabilities, lifecycle scopes."""

    def __init__(self, located):
        self.located = located
        self.accounts = {}
        self.apps = {}
        self.vulns = {}
        self.scopes = {}  # (account key, asset id) -> newest Last Scan in the file
        self.blocked_scopes = set()  # assets with a rejected row whose alert is unknown
        self.severities = set()

    def add(self, mapped, data):
        account = data["account"]
        entry = self.accounts.setdefault(
            account,
            {
                "provider": account.split(":", 1)[0],
                "account_id": account.split(":", 1)[1],
                "name": "",
                "environment": "",
                "attributes": {},
            },
        )
        entry["name"] = entry["name"] or mapped.get("account_name", "").strip()
        entry["environment"] = entry["environment"] or mapped.get("environment", "").strip()
        for f in ORG_FIELDS:
            if mapped.get(f):
                entry["attributes"][f] = mapped[f]

        if data["salus_app_id"]:
            app = self.apps.setdefault(
                data["salus_app_id"].upper(),
                {
                    "app_id": data["salus_app_id"],
                    "fields": {},
                    "contacts": {role: [] for f, role in CONTACT_FIELDS.items() if f in self.located},
                },
            )
            for target, source in [*APP_FIELDS.items(), ("data_classification", "data_classification")]:
                if mapped.get(source) and not app["fields"].get(target):
                    app["fields"][target] = mapped[source]
            for field, role in CONTACT_FIELDS.items():
                if field in self.located:
                    for email in split_emails(mapped.get(field, "")):
                        if email not in app["contacts"][role]:
                            app["contacts"][role].append(email)

        vuln = self.vulns.setdefault(data["vulnerability"], {"description": "", "link": ""})
        vuln["description"] = vuln["description"] or mapped.get("cve_description", "")
        vuln["link"] = vuln["link"] or mapped.get("cve_link", "")[:500]

        scope = (account, data["asset_id"])
        if data["last_seen"] > self.scopes.get(scope, ""):
            self.scopes[scope] = data["last_seen"]
        self.severities.add(data["severity"])

    def block(self, mapped):
        """A rejected row: if its alert is unknown, nothing on its asset may be closed by this file."""
        if mapped.get("alert_id", "").strip():
            return  # Its own alert stays open because the file lists it.
        account_id = mapped.get("account_id", "").strip()
        asset_id = mapped.get("asset_id", "").strip()
        if account_id and asset_id:
            provider = provider_of(mapped.get("csp", ""), account_id)
            self.blocked_scopes.add((account_key(provider, account_id), asset_id))


class SalusAdapter(Adapter):
    kind = "salus"
    columns = COLUMNS
    rows_template = "ingest/_rows_salus.html"
    tabs = ["new", "reopened", "updated", "remediated", "rejected", "skipped", "unchanged"]

    # Reading -----------------------------------------------------------------------------------------------

    def stage(self, run, table):
        collector = Collector(set(table.positions))
        seen = {}  # alert id -> (row number, fingerprint)
        conflicts = {}  # alert id -> row numbers, for alerts on rows that disagree
        duplicates = 0
        batch = []
        for number, mapped, _raw in table.rows():
            alert_id = mapped.get("alert_id", "").strip()
            try:
                data = parse(mapped)
            except Rejected as exc:
                collector.block(mapped)
                self._reject(run, number, alert_id, str(exc))
                if alert_id:
                    seen.setdefault(alert_id, (number, None))
                continue
            fingerprint = _fingerprint(data)
            if alert_id in seen:
                first_number, first_print = seen[alert_id]
                if first_print == fingerprint:
                    duplicates += 1
                else:
                    conflicts.setdefault(alert_id, [first_number]).append(number)
                continue
            seen[alert_id] = (number, fingerprint)
            collector.add(mapped, data)
            batch.append((number, data))
            if len(batch) >= BATCH:
                self._stage_batch(run, batch)
                batch = []
        self._stage_batch(run, batch)

        for alert_id, numbers in conflicts.items():
            rows = ", ".join(str(n) for n in numbers)
            run.rows.filter(key=alert_id[:255]).update(
                action=RowAction.REJECTED,
                changes={},
                reason=f"Alert {alert_id} appears on rows {rows} with different details. Only one can be right.",
            )
            for number in numbers[1:]:
                StagedRow.objects.create(
                    run=run,
                    row_number=number,
                    action=RowAction.REJECTED,
                    key=alert_id[:255],
                    reason=f"Alert {alert_id} appears on rows {rows} with different details. Only one can be right.",
                )

        held = self._stage_remediations(run, collector, set(seen))
        self._stage_records(run, collector)
        counts = dict(run.rows.values_list("action").annotate(n=Count("id")).order_by())
        summary = {action: counts.get(action, 0) for action in self.tabs}
        summary.update(held)
        summary.update(self._preview_notes(run, collector))
        summary["duplicates_merged"] = duplicates
        summary["severities"] = [Severity(s).label for s in sorted(collector.severities, reverse=True)]
        return summary

    def _reject(self, run, number, key, reason):
        StagedRow.objects.create(
            run=run, row_number=number, action=RowAction.REJECTED, key=key[:255], reason=reason
        )

    def _stage_batch(self, run, batch):
        if not batch:
            return
        existing = {
            f["alert_id"]: f
            for f in CloudFinding.objects.filter(alert_id__in=[d["alert_id"] for _, d in batch]).values(
                *SNAPSHOT_VALUES
            )
        }
        staged = []
        for number, data in batch:
            finding = existing.get(data["alert_id"])
            changes, reason = {}, ""
            if finding is None:
                action = RowAction.NEW
            elif data["last_seen"] < iso(finding["last_seen"]):
                action = RowAction.SKIPPED
                reason = f"Last Scan {data['last_seen']} is older than Herald's {iso(finding['last_seen'])}."
            elif finding["status"] == FindingStatus.REMEDIATED:
                if data["last_seen"] >= iso(finding["remediated_on"]):
                    action = RowAction.REOPENED
                    changes = {"remediated_on": iso(finding["remediated_on"])}
                else:
                    action = RowAction.SKIPPED
                    reason = (
                        f"Herald has it remediated on {iso(finding['remediated_on'])}, "
                        f"after this row's Last Scan {data['last_seen']}."
                    )
            else:
                current = snapshot(finding)
                changes = {k: [current[k], data[k]] for k in COMPARED if current[k] != data[k]}
                action = RowAction.UPDATED if changes else RowAction.UNCHANGED
            staged.append(
                StagedRow(
                    run=run,
                    row_number=number,
                    action=action,
                    key=data["alert_id"][:255],
                    data=data,
                    changes=changes,
                    reason=reason,
                )
            )
        StagedRow.objects.bulk_create(staged, batch_size=BATCH)

    def _stage_remediations(self, run, collector, alerts_in_file):
        """Open findings on the scanned assets that the file no longer lists."""
        held = {"held_by_severity": 0, "held_by_rejected_row": 0}
        by_account = defaultdict(list)
        for account, asset_id in collector.scopes:
            by_account[account].append(asset_id)
        staged = []
        for account, assets in by_account.items():
            provider, account_id = account.split(":", 1)
            for start in range(0, len(assets), BATCH):
                open_findings = CloudFinding.objects.filter(
                    status=FindingStatus.OPEN,
                    account__provider=provider,
                    account__account_id=account_id,
                    asset_id__in=assets[start : start + BATCH],
                ).values(
                    "id",
                    "alert_id",
                    "asset_id",
                    "asset_type",
                    "severity",
                    "last_seen",
                    "package",
                    "vulnerability__key",
                    "application__app_id",
                )
                for f in open_findings.iterator(chunk_size=BATCH):
                    scope = (account, f["asset_id"])
                    scanned = collector.scopes[scope]
                    if f["alert_id"] in alerts_in_file or scanned <= iso(f["last_seen"]):
                        continue
                    if f["severity"] not in collector.severities:
                        held["held_by_severity"] += 1
                        continue
                    if scope in collector.blocked_scopes:
                        held["held_by_rejected_row"] += 1
                        continue
                    staged.append(
                        StagedRow(
                            run=run,
                            row_number=0,
                            action=RowAction.REMEDIATED,
                            key=f["alert_id"][:255],
                            data={
                                "finding_id": f["id"],
                                "remediated_on": scanned,
                                "last_seen": iso(f["last_seen"]),
                                "vulnerability": f["vulnerability__key"],
                                "severity": f["severity"],
                                "asset_type": f["asset_type"],
                                "asset_id": f["asset_id"],
                                "package": f["package"],
                                "app_id": f["application__app_id"] or "",
                            },
                        )
                    )
                    if len(staged) >= BATCH:
                        StagedRow.objects.bulk_create(staged)
                        staged = []
        StagedRow.objects.bulk_create(staged)
        return held

    def _stage_records(self, run, collector):
        records = [
            StagedRecord(run=run, kind="account", key=k, data=v) for k, v in collector.accounts.items()
        ]
        records += [StagedRecord(run=run, kind="app", key=k, data=v) for k, v in collector.apps.items()]
        records += [
            StagedRecord(run=run, kind="vulnerability", key=k, data=v) for k, v in collector.vulns.items()
        ]
        StagedRecord.objects.bulk_create(records, batch_size=BATCH)

    def _preview_notes(self, run, collector):
        """What the preview should point out besides the rows."""
        known_apps = {
            a["app_id"].upper(): a
            for a in Application.objects.filter(
                app_id__in=[a["app_id"] for a in collector.apps.values()]
            ).values("id", "app_id", "contacts_managed_in_herald")
        }
        # Exact-case lookups miss differently written App IDs; fall back to a full case-insensitive map.
        if len(known_apps) < len(collector.apps):
            known_apps = {
                a["app_id"].upper(): a
                for a in Application.objects.values("id", "app_id", "contacts_managed_in_herald")
            }
        new_app_ids = sorted(collector.apps[k]["app_id"] for k in collector.apps if k not in known_apps)

        in_herald = {
            account_key(p, a): (pk, app, assigned_at)
            for pk, p, a, app, assigned_at in CloudAccount.objects.values_list(
                "pk", "provider", "account_id", "application__app_id", "assigned_at"
            )
        }
        accounts = {k: app for k, (_, app, _) in in_herald.items()}
        new_accounts = sorted(k for k in collector.accounts if k not in accounts)
        site = SiteSettings.load()
        auto_assign = self._plan_auto_assign(run, collector, in_herald, site)

        differences = []
        managed = [
            known_apps[k]
            for k in collector.apps
            if k in known_apps and known_apps[k]["contacts_managed_in_herald"]
        ]
        herald_contacts = defaultdict(set)
        for app_id, role, email in Contact.objects.filter(
            application_id__in=[a["id"] for a in managed], role__in=SALUS_ROLES
        ).values_list("application__app_id", "role", "email"):
            herald_contacts[(app_id.upper(), role)].add(email)
        for app in managed:
            staged = collector.apps[app["app_id"].upper()]
            for role, emails in staged["contacts"].items():
                in_herald = herald_contacts[(app["app_id"].upper(), role)]
                if set(emails) != in_herald and len(differences) < LIST_LIMIT:
                    differences.append(
                        {
                            "app_id": app["app_id"],
                            "role": ContactRole(role).label,
                            "salus": sorted(emails),
                            "herald": sorted(in_herald),
                        }
                    )

        unassigned = (
            run.rows.filter(action__in=[RowAction.NEW, RowAction.REOPENED], data__salus_app_id="")
            .exclude(
                data__account__in=[k for k, app in accounts.items() if app]
                + [a["account"] for a in auto_assign]
            )
            .count()
        )
        return {
            "auto_assign": {"on": site.auto_assign_accounts, "min_alerts": site.auto_assign_min_alerts},
            "auto_assigned": auto_assign[:LIST_LIMIT],
            "auto_assigned_count": len(auto_assign),
            "new_app_ids": new_app_ids[:LIST_LIMIT],
            "new_app_count": len(new_app_ids),
            "new_accounts": new_accounts[:LIST_LIMIT],
            "new_account_count": len(new_accounts),
            "contact_differences": differences,
            "unassigned_new": unassigned,
        }

    def _plan_auto_assign(self, run, collector, in_herald, site):
        """The cloud accounts that applying this file will give an App ID (see agreed_app_ids), as a list of
        {account, name, app_id, alerts}. _apply_auto_assign does the same with the findings once applied."""
        if not site.auto_assign_accounts:
            return []
        # Only accounts that never had an App ID: new ones, and ones nobody has assigned or cleared.
        candidates = [
            k for k in collector.accounts if k not in in_herald or not (in_herald[k][1] or in_herald[k][2])
        ]
        if not candidates:
            return []
        # The alerts open once this file is applied: the file's own...
        tags = defaultdict(Counter)
        rows = run.rows.filter(action__in=LIVE, data__account__in=candidates).exclude(data__salus_app_id="")
        for account, app_id in rows.values_list("data__account", "data__salus_app_id").iterator(
            chunk_size=BATCH
        ):
            tags[account][app_id.upper()] += 1
        # ...and Herald's open findings that this file neither lists nor closes.
        untouched = CloudFinding.objects.filter(
            account_id__in=[in_herald[k][0] for k in candidates if k in in_herald]
        ).exclude(alert_id__in=run.rows.filter(action__in=[*LIVE, RowAction.REMEDIATED]).values("key"))
        for account, counts in _open_tags(
            untouched, lambda r: account_key(r["account__provider"], r["account__account_id"])
        ).items():
            tags[account].update(counts)

        agreed = agreed_app_ids(tags, site.auto_assign_min_alerts)
        spelled = {k: a["app_id"] for k, a in collector.apps.items()}
        spelled.update(
            Application.objects.annotate(key=Upper("app_id"))
            .filter(key__in={app_id for app_id, _ in agreed.values()})
            .values_list("key", "app_id")
        )
        return [
            {
                "account": account,
                "name": collector.accounts[account]["name"],
                "app_id": spelled[app_id],
                "alerts": n,
            }
            for account, (app_id, n) in sorted(agreed.items())
            # Not an App ID that was deleted from Herald and that this file doesn't register again.
            if app_id in spelled
        ]

    # Applying ----------------------------------------------------------------------------------------------

    def apply(self, run):
        summary = dict(run.summary)
        accounts = self._apply_accounts(run, summary)
        apps = self._apply_apps(run, summary)
        vulns = self._apply_vulnerabilities(run)
        self._apply_rows(run, accounts, apps, vulns)
        self._apply_remediations(run)
        self._apply_auto_assign(run, summary, accounts, apps)
        return summary

    def _apply_accounts(self, run, summary):
        existing = {account_key(a.provider, a.account_id): a for a in CloudAccount.objects.all()}
        created, changed = [], []
        for record in run.records.filter(kind="account"):
            data = record.data
            account = existing.get(record.key)
            if account is None:
                account = CloudAccount(
                    provider=data["provider"],
                    account_id=data["account_id"],
                    name=data["name"][:200],
                    environment=data["environment"][:50],
                    attributes=data["attributes"],
                    source=AppRecordSource.SALUS,
                )
                created.append(account)
                existing[record.key] = account
                continue
            before = (account.name, account.environment, account.attributes)
            account.name = account.name or data["name"][:200]
            account.environment = account.environment or data["environment"][:50]
            account.attributes = {**account.attributes, **data["attributes"]}
            if (account.name, account.environment, account.attributes) != before:
                account.updated_at = timezone.now()
                changed.append(account)
        CloudAccount.objects.bulk_create(created, batch_size=BATCH)
        CloudAccount.objects.bulk_update(
            changed, ["name", "environment", "attributes", "updated_at"], batch_size=BATCH
        )
        summary["accounts_created"] = len(created)
        return {k: (a.pk, a.application_id) for k, a in existing.items()}

    def _apply_apps(self, run, summary):
        apps = {a.app_id.upper(): a for a in Application.objects.all()}
        created, contacts_set = [], 0
        for record in run.records.filter(kind="app"):
            data = record.data
            app = apps.get(record.key)
            fields = {k: v[: Application._meta.get_field(k).max_length] for k, v in data["fields"].items()}
            if app is None:
                app = Application.objects.create(
                    app_id=data["app_id"], source=AppRecordSource.SALUS, **fields
                )
                apps[record.key] = app
                created.append(app.app_id)
            else:
                blanks = {k: v for k, v in fields.items() if not getattr(app, k)}
                if blanks:
                    for k, v in blanks.items():
                        setattr(app, k, v)
                    app.save(update_fields=[*blanks, "updated_at"])
            if not app.contacts_managed_in_herald:
                added, removed = self._sync_contacts(app, data["contacts"])
                contacts_set += added
                if added or removed:
                    # Contacts are part of the application in the API: a sync with updated_since must see it.
                    Application.objects.filter(pk=app.pk).update(updated_at=timezone.now())
        summary["applications_created"] = len(created)
        summary["created_app_ids"] = created[:LIST_LIMIT]
        summary["contacts_added"] = contacts_set
        return {k: a.pk for k, a in apps.items()}

    def _sync_contacts(self, app, contacts):
        """Make the Salus contacts of each role in the file match it. Contacts added in Herald stay.

        Returns how many contacts were (added, removed)."""
        added = removed = 0
        for role, emails in contacts.items():
            if role == ContactRole.SUPPORT and (
                app.contacts.filter(role=role).exclude(source=AppRecordSource.SALUS).exists()
            ):
                emails = []  # Salus only fills a missing Support team: one added in Herald gets the emails.
            current = {c.email: c for c in app.contacts.filter(role=role, source__in=[AppRecordSource.SALUS])}
            for email, contact in current.items():
                if email not in emails:
                    contact.delete()
                    removed += 1
            existing = set(app.contacts.filter(role=role).values_list("email", flat=True))
            new = [
                Contact(application=app, role=role, email=email, source=AppRecordSource.SALUS)
                for email in emails
                if email not in existing
            ]
            Contact.objects.bulk_create(new)
            added += len(new)
        return added, removed

    def _apply_vulnerabilities(self, run):
        records = list(run.records.filter(kind="vulnerability").values_list("key", "data"))
        described = [
            Vulnerability(key=k, description=d["description"], link=d["link"])
            for k, d in records
            if d["description"]
        ]
        bare = [Vulnerability(key=k, link=d["link"]) for k, d in records if not d["description"]]
        Vulnerability.objects.bulk_create(
            described,
            batch_size=BATCH,
            update_conflicts=True,
            unique_fields=["key"],
            update_fields=["description", "link"],
        )
        Vulnerability.objects.bulk_create(bare, batch_size=BATCH, ignore_conflicts=True)
        keys = [k for k, _ in records]
        found = {}
        for start in range(0, len(keys), BATCH):
            found.update(
                Vulnerability.objects.filter(key__in=keys[start : start + BATCH]).values_list("key", "pk")
            )
        return found

    def _apply_rows(self, run, accounts, apps, vulns):
        rows = run.rows.filter(
            action__in=[RowAction.NEW, RowAction.UPDATED, RowAction.UNCHANGED, RowAction.REOPENED]
        ).only("action", "data")
        chunk = []
        for row in rows.iterator(chunk_size=BATCH):
            chunk.append(row)
            if len(chunk) >= BATCH:
                self._apply_chunk(run, chunk, accounts, apps, vulns)
                chunk = []
        self._apply_chunk(run, chunk, accounts, apps, vulns)

    def _apply_chunk(self, run, chunk, accounts, apps, vulns):
        if not chunk:
            return
        existing = {
            f.alert_id: f
            for f in CloudFinding.objects.filter(alert_id__in=[r.data["alert_id"] for r in chunk])
        }
        to_create, to_update = [], []
        for row in chunk:
            data = row.data
            finding = existing.get(data["alert_id"])
            if finding is None:
                finding = CloudFinding(alert_id=data["alert_id"], first_import=run)
                to_create.append(finding)
            else:
                to_update.append(finding)
            account_pk, account_app = accounts[data["account"]]
            finding.account_id = account_pk
            finding.vulnerability_id = vulns[data["vulnerability"]]
            finding.severity = data["severity"]
            finding.salus_app_id = data["salus_app_id"]
            if data["salus_app_id"]:
                finding.application_id, finding.app_source = (
                    apps[data["salus_app_id"].upper()],
                    AppSource.FINDING,
                )
            elif account_app:
                finding.application_id, finding.app_source = account_app, AppSource.ACCOUNT
            else:
                finding.application_id, finding.app_source = None, AppSource.NONE
            for f in FINDING_FIELDS:
                setattr(finding, f, data[f])
            for f in DATE_FIELDS:
                setattr(finding, f, from_iso(data[f]))
            finding.details = data["details"]
            finding.last_seen = from_iso(data["last_seen"])
            finding.last_import = run
            finding.updated_at = timezone.now()
            if row.action == RowAction.REOPENED:
                finding.status = FindingStatus.OPEN
                finding.reopened_on = finding.last_seen
                finding.remediated_on = None
                finding.remediated_import = None
                # Fixed and found again: it counts again, whatever was approved before (Phase 9).
                finding.disposition = None
        CloudFinding.objects.bulk_create(to_create, batch_size=BATCH)
        CloudFinding.objects.bulk_update(
            to_update,
            [
                "account",
                "vulnerability",
                "severity",
                "salus_app_id",
                "application",
                "app_source",
                *FINDING_FIELDS,
                *DATE_FIELDS,
                "details",
                "last_seen",
                "last_import",
                "status",
                "reopened_on",
                "remediated_on",
                "remediated_import",
                "updated_at",
                "disposition",
            ],
            batch_size=BATCH,
        )

    def _apply_remediations(self, run):
        by_date = defaultdict(list)
        for data in run.rows.filter(action=RowAction.REMEDIATED).values_list("data", flat=True):
            by_date[data["remediated_on"]].append(data["finding_id"])
        for day, ids in by_date.items():
            for start in range(0, len(ids), BATCH):
                CloudFinding.objects.filter(
                    pk__in=ids[start : start + BATCH], status=FindingStatus.OPEN
                ).update(
                    status=FindingStatus.REMEDIATED,
                    remediated_on=from_iso(day),
                    remediated_import=run,
                    updated_at=timezone.now(),
                )

    def _apply_auto_assign(self, run, summary, accounts, apps):
        """Give App IDs to the accounts whose open alerts now agree on one. Settings are read again, and the
        findings as they are now applied, so this does what the preview says unless something changed since."""
        site = SiteSettings.load()
        summary["auto_assign"] = {"on": site.auto_assign_accounts, "min_alerts": site.auto_assign_min_alerts}
        summary["auto_assigned"], summary["auto_assigned_count"] = [], 0
        if not site.auto_assign_accounts:
            return
        in_file = [accounts[k][0] for k in run.records.filter(kind="account").values_list("key", flat=True)]
        candidates = {
            a.pk: a
            for a in CloudAccount.objects.filter(
                pk__in=in_file, application__isnull=True, assigned_at__isnull=True
            )
        }
        tags = _open_tags(
            CloudFinding.objects.filter(account_id__in=list(candidates)), lambda r: r["account_id"]
        )
        agreed = agreed_app_ids(tags, site.auto_assign_min_alerts)
        applications = {
            a.pk: a for a in Application.objects.filter(pk__in=[apps.get(a) for a, _ in agreed.values()])
        }
        assigned = []
        for pk, (app_id, n) in sorted(agreed.items()):
            application = applications.get(apps.get(app_id))
            if application is None:
                continue
            account = candidates[pk]
            if auto_assign_cloud_account(account=account, application=application, run=run, alerts=n):
                assigned.append(
                    {
                        "pk": account.pk,
                        "account": account_key(account.provider, account.account_id),
                        "name": account.name,
                        "app_id": application.app_id,
                        "alerts": n,
                    }
                )
        assigned.sort(key=lambda a: a["account"])
        summary["auto_assigned"] = assigned[:LIST_LIMIT]
        summary["auto_assigned_count"] = len(assigned)
