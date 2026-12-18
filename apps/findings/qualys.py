"""Qualys "Asset Vuln Datalist" report -> QualysHost and ServerFinding.

Rules:
- One finding per Qualys host (Asset Id) and QID. When the report lists a QID on several ports, the rows are
  combined into one finding with all its ports ("443/TCP, 3389/TCP"); the other columns come from the most recent row.
- Hosts are matched to CMDB servers by name (ignoring capitals and any domain suffix), else by IPv4 when exactly one
  CMDB server has it. Unmatched hosts wait in the Unmatched queue, where staff can match them by hand; a match made
  in Herald is kept by later imports.
- Lifecycle: Qualys's own Status is used (FIXED closes, REOPENED / NEW / ACTIVE are open). A host scanned again
  without a QID also closes it, but only for severities and detection types present in the file, so a filtered
  export never closes what it left out. A rejected row is never proof of a fix. Older rows are skipped.
"""

from collections import defaultdict

from django.db.models import Count
from django.utils import timezone

from apps.ingest.adapters import Adapter
from apps.ingest.models import RowAction, StagedRecord, StagedRow
from apps.ingest.reader import Columns, open_table
from apps.ingest.values import BadValue, clean, from_stamp, parse_date, parse_datetime, stamp
from apps.inventory.models import Server

from .models import (
    DetectionType,
    FindingStatus,
    MatchMethod,
    QualysHost,
    ServerFinding,
    Severity,
    Vulnerability,
)

BATCH = 2000
LIST_LIMIT = 100
RESULTS_MAX = 4000
ASSET_ID_MAX = QualysHost._meta.get_field("qualys_id").max_length
NOTE_NAMES = 3  # CMDB server names listed in a match note

COLUMNS = Columns(
    aliases={
        "qid": ["QID"],
        "title": ["Title"],
        "severity": ["Severity"],
        "detection_type": ["Type Detected", "Type"],
        "last_detected": ["Last Detected"],
        "first_detected": ["First Detected"],
        "protocol": ["Protocol"],
        "port": ["Port"],
        "status": ["Status", "Vuln Status"],
        "asset_id": ["Asset Id", "Host ID"],
        "asset_name": ["Asset Name", "DNS", "NetBIOS"],
        "ipv4": ["Asset IPV4", "IP"],
        "ipv6": ["Asset IPV6"],
        "solution": ["Solution"],
        "tags": ["Asset Tags"],
        "disabled": ["Disabled"],
        "ignored": ["Ignored"],
        "qds": ["QDS"],
        "published": ["Published Date"],
        "patch_released": ["Patch Released"],
        "category": ["Category"],
        "rti": ["RTI"],
        "os": ["Operating System", "OS"],
        "last_fixed": ["Last Fixed"],
        "last_reopened": ["Last Reopened"],
        "times_detected": ["Times Detected"],
        "threat": ["Threat"],
        "patchable": ["Vuln Patchable"],
        "critical_score": ["Asset Critical Score"],
        "trurisk": ["TruRisk Score"],
        "results": ["Results"],
        "tactic_id": ["MITRE ATT&CK TACTIC ID"],
        "tactic_name": ["MITRE ATT&CK TACTIC NAME"],
        "technique_id": ["MITRE ATT&CK TECHNIQUE ID"],
        "technique_name": ["MITRE ATT&CK TECHNIQUE NAME"],
    },
    required=["qid", "severity", "last_detected", "asset_id"],
)

STATUSES = {"NEW", "ACTIVE", "REOPENED", "FIXED"}
DETECTION_TYPES = {
    "confirmed": DetectionType.CONFIRMED,
    "potential": DetectionType.POTENTIAL,
    "information gathered": DetectionType.INFORMATION,
    "info": DetectionType.INFORMATION,
    "ig": DetectionType.INFORMATION,
}
# Compared to decide between Updated and Unchanged. Scores and detection counts move on every scan.
COMPARED = ["severity", "detection_type", "ports"]


class Rejected(Exception):
    pass


def _int(text):
    text = clean(text)
    try:
        return int(float(text)) if text else None
    except ValueError:
        return None


def _when(mapped, field, label):
    try:
        return parse_datetime(mapped.get(field, ""))
    except BadValue as exc:
        raise Rejected(f"{label} '{exc}' isn't a date (expected e.g. Dec 16, 2026 12:51 PM).") from None


def _port(mapped):
    port, protocol = clean(mapped.get("port", "")), clean(mapped.get("protocol", ""))
    if not port or port == "0":
        return ""
    return f"{port}/{protocol.upper()}" if protocol else port


def parse(mapped):
    """One file row -> (finding data, host data, vulnerability data). Raises Rejected."""
    asset_id = clean(mapped.get("asset_id", ""))
    if not asset_id:
        raise Rejected("The Asset Id is empty.")
    if len(asset_id) > ASSET_ID_MAX:
        raise Rejected(f"The Asset Id is longer than {ASSET_ID_MAX} characters.")
    qid = _int(mapped.get("qid", ""))
    if qid is None:
        raise Rejected(f"QID '{mapped.get('qid', '')}' isn't a number.")
    severity = _int(mapped.get("severity", ""))
    if severity not in Severity.values:
        raise Rejected(f"Severity '{mapped.get('severity', '')}' isn't 1 to 5.")
    status = clean(mapped.get("status", "")).upper() or "ACTIVE"
    if status not in STATUSES:
        raise Rejected(f"Status '{status}' isn't one of NEW, ACTIVE, REOPENED or FIXED.")
    type_text = clean(mapped.get("detection_type", "")).lower()
    detection_type = DETECTION_TYPES.get(type_text or "confirmed")
    if detection_type is None:
        raise Rejected(
            f"Type Detected '{mapped['detection_type']}' isn't Confirmed, Potential or Information."
        )
    last_seen = _when(mapped, "last_detected", "Last Detected")
    if last_seen is None:
        raise Rejected("Last Detected is empty, so Herald can't tell how recent this row is.")
    first_seen = _when(mapped, "first_detected", "First Detected") or last_seen
    last_fixed = _when(mapped, "last_fixed", "Last Fixed")
    last_reopened = _when(mapped, "last_reopened", "Last Reopened")
    if status == "FIXED" and last_fixed is None:
        last_fixed = last_seen
    name = clean(mapped.get("asset_name", "")) or clean(mapped.get("ipv4", "")) or asset_id

    finding = {
        "host": asset_id,
        "host_name": name[:255],
        "vulnerability": f"QID-{qid}",
        "severity": severity,
        "status": status,
        "detection_type": str(detection_type),
        "ports": _port(mapped),
        "qds": _int(mapped.get("qds", "")),
        "trurisk": _int(mapped.get("trurisk", "")),
        "times_detected": _int(mapped.get("times_detected", "")),
        "results": clean(mapped.get("results", ""))[:RESULTS_MAX],
        "ignored": clean(mapped.get("ignored", "")).lower() == "yes",
        "disabled": clean(mapped.get("disabled", "")).lower() == "yes",
        "first_seen": stamp(first_seen),
        "last_seen": stamp(last_seen),
        "last_fixed": stamp(last_fixed),
        "last_reopened": stamp(last_reopened),
    }
    host = {
        "name": name[:255],
        "ipv4": clean(mapped.get("ipv4", "")).split(",")[0].strip()[:64],
        "ipv6": clean(mapped.get("ipv6", "")).split(",")[0].strip()[:128],
        "os": clean(mapped.get("os", ""))[:255],
        "tags": clean(mapped.get("tags", "")),
        "critical_score": _int(mapped.get("critical_score", "")),
    }
    rti = clean(mapped.get("rti", ""))
    patchable = clean(mapped.get("patchable", "")).lower()

    def _day(field):
        try:
            day = parse_date(clean(mapped.get(field, "")))
        except BadValue:
            return ""
        return day.isoformat() if day else ""

    vuln = {
        "title": clean(mapped.get("title", ""))[:500],
        "description": clean(mapped.get("threat", "")),
        "solution": clean(mapped.get("solution", "")),
        "category": clean(mapped.get("category", ""))[:100],
        "published_on": _day("published"),
        "patch_released_on": _day("patch_released"),
        "patchable": {"yes": True, "no": False}.get(patchable),
        "threat_flags": rti[:500],
        "kev": "cisa" in rti.lower() or "known exploited" in rti.lower(),
        "attributes": {
            k: clean(mapped.get(k, ""))
            for k in ["tactic_id", "tactic_name", "technique_id", "technique_name"]
            if clean(mapped.get(k, ""))
        },
    }
    return finding, host, vuln


def evidence(data):
    """How recent a row's information is: when it was last detected or, if later, last fixed."""
    return max(data["last_seen"], data["last_fixed"])


# Matching Qualys hosts to CMDB servers ------------------------------------------------------------------------


def short_name(name):
    return (name or "").strip().lower().split(".")[0]


class ServerIndex:
    """CMDB servers by short name and by IPv4, built once per import."""

    def __init__(self):
        self.by_name = defaultdict(set)
        self.by_ip = defaultdict(set)
        self.names = {}
        for pk, name, fqdn, ips in Server.objects.values_list("id", "name", "fqdn", "ip_addresses"):
            self.names[pk] = name
            self.by_name[short_name(name)].add(pk)
            if fqdn:
                self.by_name[short_name(fqdn)].add(pk)
            for ip in ips or []:
                if ":" not in ip:
                    self.by_ip[ip].add(pk)

    def match(self, name, ipv4):
        """-> (server id or None, method, note)."""
        by_name = self.by_name.get(short_name(name), set())
        if len(by_name) == 1:
            return next(iter(by_name)), MatchMethod.NAME, ""
        if len(by_name) > 1:
            return None, MatchMethod.NONE, _fit(f"{len(by_name)} CMDB servers are called {short_name(name)}.")
        by_ip = self.by_ip.get(ipv4, set()) if ipv4 else set()
        if len(by_ip) == 1:
            return next(iter(by_ip)), MatchMethod.IP, ""
        if len(by_ip) > 1:
            return None, MatchMethod.NONE, _shared_ip_note(ipv4, sorted(self.names[pk] for pk in by_ip))
        return None, MatchMethod.NONE, "No CMDB server has this name or IPv4."


def _shared_ip_note(ipv4, names):
    """'IP x belongs to N CMDB servers (a, b, c and 5 more).', within the match note's column."""
    listed = ", ".join(names[:NOTE_NAMES])
    if len(names) > NOTE_NAMES:
        listed += f" and {len(names) - NOTE_NAMES} more"
    return _fit(f"IP {ipv4} belongs to {len(names)} CMDB servers ({listed}).")


def _fit(note):
    """Cut a match note to its column, marking the cut."""
    limit = QualysHost._meta.get_field("match_note").max_length
    return note if len(note) <= limit else note[: limit - 1] + "…"


def rematch_hosts():
    """Match every host not matched by hand again, e.g. after a CMDB import. Returns how many changed."""
    index = ServerIndex()
    changed = []
    for host in QualysHost.objects.exclude(match_method=MatchMethod.MANUAL):
        server_id, method, note = index.match(host.name, host.ipv4)
        if (host.server_id, host.match_method, host.match_note) != (server_id, method, note):
            host.server_id, host.match_method, host.match_note = server_id, method, note
            changed.append(host)
    QualysHost.objects.bulk_update(changed, ["server", "match_method", "match_note"], batch_size=BATCH)
    from .services import touch_server_findings

    touch_server_findings(host_ids=[h.pk for h in changed])
    return len(changed)


# The adapter ---------------------------------------------------------------------------------------------------


class Pass1:
    """First read of the file: which row wins for each host + QID, their ports, and what each host's scan covers."""

    def __init__(self):
        self.winners = {}  # (host, qid) -> (row number, evidence)
        self.ports = defaultdict(set)
        self.rows_per_key = defaultdict(int)
        self.hosts = {}  # host -> (evidence, host data)
        self.vulns = {}
        self.scans = {}  # host -> newest evidence in the file
        self.present = set()  # (host, qid) listed in the file, rejected rows included
        self.blocked_hosts = set()  # hosts with a rejected row whose QID is unknown
        self.severities = set()
        self.types = set()

    def add(self, number, finding, host, vuln):
        key = (finding["host"], finding["vulnerability"])
        when = evidence(finding)
        self.present.add(key)
        self.rows_per_key[key] += 1
        if finding["ports"]:
            self.ports[key].add(finding["ports"])
        if key not in self.winners or when > self.winners[key][1]:
            self.winners[key] = (number, when)
        if finding["host"] not in self.hosts or when > self.hosts[finding["host"]][0]:
            self.hosts[finding["host"]] = (when, host)
        if vuln["title"] or finding["vulnerability"] not in self.vulns:
            self.vulns[finding["vulnerability"]] = vuln
        if when > self.scans.get(finding["host"], ""):
            self.scans[finding["host"]] = when
        self.severities.add(finding["severity"])
        self.types.add(finding["detection_type"])

    def reject(self, mapped):
        asset_id = clean(mapped.get("asset_id", ""))
        qid = _int(mapped.get("qid", ""))
        if asset_id and qid is not None:
            self.present.add((asset_id, f"QID-{qid}"))
        elif asset_id:
            self.blocked_hosts.add(asset_id)


SNAPSHOT_VALUES = [
    "id",
    "host__qualys_id",
    "vulnerability__key",
    "status",
    "last_seen",
    "remediated_on",
    *COMPARED,
]


class QualysAdapter(Adapter):
    kind = "qualys"
    columns = COLUMNS
    rows_template = "ingest/_rows_qualys.html"
    tabs = ["new", "reopened", "updated", "remediated", "rejected", "skipped", "unchanged"]

    def stage(self, run, table):
        first = Pass1()
        rejected = []
        for number, mapped, _raw in table.rows():
            try:
                finding, host, vuln = parse(mapped)
            except Rejected as exc:
                first.reject(mapped)
                key = f"{clean(mapped.get('asset_name', ''))} QID {clean(mapped.get('qid', ''))}".strip()
                rejected.append(
                    StagedRow(
                        run=run, row_number=number, action=RowAction.REJECTED, key=key[:255], reason=str(exc)
                    )
                )
                continue
            first.add(number, finding, host, vuln)
        StagedRow.objects.bulk_create(rejected, batch_size=BATCH)

        # Second read: stage the winning row of each host + QID, with every port.
        batch = []
        with open_table(run.file.path, COLUMNS, run.original_name) as again:
            for number, mapped, _raw in again.rows():
                try:
                    finding, _host, _vuln = parse(mapped)
                except Rejected:
                    continue
                key = (finding["host"], finding["vulnerability"])
                if first.winners[key][0] != number:
                    continue
                finding["ports"] = ", ".join(sorted(first.ports[key], key=_port_order))
                finding["rows"] = first.rows_per_key[key]
                batch.append((number, finding))
                if len(batch) >= BATCH:
                    self._stage_batch(run, batch)
                    batch = []
        self._stage_batch(run, batch)

        held = self._stage_absent(run, first)
        notes = self._stage_records(run, first)
        counts = dict(run.rows.values_list("action").annotate(n=Count("id")).order_by())
        summary = {action: counts.get(action, 0) for action in self.tabs}
        summary.update(held)
        summary.update(notes)
        summary["ports_combined"] = sum(n - 1 for n in first.rows_per_key.values() if n > 1)
        summary["severities"] = [Severity(s).label for s in sorted(first.severities, reverse=True)]
        summary["types"] = sorted(DetectionType(t).label for t in first.types)
        return summary

    def _existing(self, keys):
        hosts = {h for h, _ in keys}
        vulns = {v for _, v in keys}
        found = {}
        for f in ServerFinding.objects.filter(host__qualys_id__in=hosts, vulnerability__key__in=vulns).values(
            *SNAPSHOT_VALUES
        ):
            found[(f["host__qualys_id"], f["vulnerability__key"])] = f
        return found

    def _stage_batch(self, run, batch):
        if not batch:
            return
        existing = self._existing([(d["host"], d["vulnerability"]) for _, d in batch])
        staged = []
        for number, data in batch:
            finding = existing.get((data["host"], data["vulnerability"]))
            action, changes, reason = self._classify(data, finding)
            if finding is not None:
                data["finding_id"] = finding["id"]
            if action == RowAction.REMEDIATED:
                data["remediated_on"] = data["last_fixed"]
            staged.append(
                StagedRow(
                    run=run,
                    row_number=number,
                    action=action,
                    key=f"{data['host']} {data['vulnerability']}"[:255],
                    data=data,
                    changes=changes,
                    reason=reason,
                )
            )
        StagedRow.objects.bulk_create(staged, batch_size=BATCH)

    def _classify(self, data, finding):
        """-> (action, changes, reason) for one host + QID."""
        fixed = data["status"] == "FIXED"
        if finding is None:
            if fixed:
                return RowAction.SKIPPED, {}, "Qualys has it fixed already and Herald never had it open."
            return RowAction.NEW, {}, ""
        herald_when = max(stamp(finding["last_seen"]), stamp(finding["remediated_on"]))
        if evidence(data) < herald_when:
            local = timezone.localtime(from_stamp(herald_when)).strftime("%d %b %Y %H:%M")
            return RowAction.SKIPPED, {}, f"This row is older than what Herald has ({local})."
        is_open = finding["status"] == FindingStatus.OPEN
        if fixed:
            return (RowAction.REMEDIATED, {}, "") if is_open else (RowAction.UNCHANGED, {}, "")
        if not is_open:
            return RowAction.REOPENED, {"remediated_on": stamp(finding["remediated_on"])}, ""
        changes = {k: [finding[k], data[k]] for k in COMPARED if finding[k] != data[k]}
        return (RowAction.UPDATED if changes else RowAction.UNCHANGED), changes, ""

    def _stage_absent(self, run, first):
        """Open findings on scanned hosts that the file no longer lists."""
        held = {"held_by_severity": 0, "held_by_type": 0, "held_by_rejected_row": 0}
        hosts = list(first.scans)
        staged = []
        for start in range(0, len(hosts), BATCH):
            open_findings = ServerFinding.objects.filter(
                status=FindingStatus.OPEN, host__qualys_id__in=hosts[start : start + BATCH]
            ).values(
                "id",
                "host__qualys_id",
                "host__name",
                "vulnerability__key",
                "vulnerability__title",
                "severity",
                "detection_type",
                "last_seen",
                "ports",
            )
            for f in open_findings.iterator(chunk_size=BATCH):
                host = f["host__qualys_id"]
                scanned = first.scans[host]
                if (host, f["vulnerability__key"]) in first.present or scanned <= stamp(f["last_seen"]):
                    continue
                if f["severity"] not in first.severities:
                    held["held_by_severity"] += 1
                    continue
                if f["detection_type"] not in first.types:
                    held["held_by_type"] += 1
                    continue
                if host in first.blocked_hosts:
                    held["held_by_rejected_row"] += 1
                    continue
                staged.append(
                    StagedRow(
                        run=run,
                        row_number=0,
                        action=RowAction.REMEDIATED,
                        key=f"{host} {f['vulnerability__key']}"[:255],
                        data={
                            "finding_id": f["id"],
                            "absent": True,
                            "remediated_on": scanned,
                            "last_seen": stamp(f["last_seen"]),
                            "host": host,
                            "host_name": f["host__name"],
                            "vulnerability": f["vulnerability__key"],
                            "title": f["vulnerability__title"],
                            "severity": f["severity"],
                            "detection_type": f["detection_type"],
                            "ports": f["ports"],
                        },
                    )
                )
        StagedRow.objects.bulk_create(staged, batch_size=BATCH)
        return held

    def _stage_records(self, run, first):
        index = ServerIndex()
        known = {
            h["qualys_id"]: h
            for h in QualysHost.objects.filter(qualys_id__in=list(first.hosts)).values(
                "qualys_id", "server_id", "match_method"
            )
        }
        records, unmatched = [], []
        counts = defaultdict(int)
        for qualys_id, (_when, host) in first.hosts.items():
            current = known.get(qualys_id)
            if current and current["match_method"] == MatchMethod.MANUAL:
                server_id, method, note = current["server_id"], MatchMethod.MANUAL, ""
            else:
                server_id, method, note = index.match(host["name"], host["ipv4"])
            counts[method or "none"] += 1
            if current is None:
                counts["new_hosts"] += 1
            if server_id is None and len(unmatched) < LIST_LIMIT:
                unmatched.append({"name": host["name"], "ipv4": host["ipv4"], "note": note})
            data = {**host, "last_seen": first.scans[qualys_id], "match": [server_id, method, note]}
            records.append(StagedRecord(run=run, kind="host", key=qualys_id[:255], data=data))
        records += [
            StagedRecord(run=run, kind="vulnerability", key=k, data=v) for k, v in first.vulns.items()
        ]
        StagedRecord.objects.bulk_create(records, batch_size=BATCH)
        return {
            "hosts": len(first.hosts),
            "new_hosts": counts["new_hosts"],
            "matched_by_name": counts[MatchMethod.NAME],
            "matched_by_ip": counts[MatchMethod.IP],
            "matched_by_hand": counts[MatchMethod.MANUAL],
            "unmatched": counts["none"],
            "unmatched_hosts": unmatched,
        }

    # Applying ----------------------------------------------------------------------------------------------

    def apply(self, run):
        summary = dict(run.summary)
        hosts = self._apply_hosts(run)
        vulns = self._apply_vulnerabilities(run)
        self._apply_rows(run, hosts, vulns)
        self._apply_remediations(run)
        return summary

    def _apply_hosts(self, run):
        index = ServerIndex()  # CMDB may have changed since the preview
        existing = {
            h.qualys_id: h
            for h in QualysHost.objects.filter(qualys_id__in=run.records.filter(kind="host").values("key"))
        }
        created, changed, moved = [], [], []
        for record in run.records.filter(kind="host"):
            data = record.data
            host = existing.get(record.key)
            if host is None:
                host = QualysHost(qualys_id=record.key)
                created.append(host)
            else:
                changed.append(host)
            server_before = host.server_id
            for f in ["name", "ipv4", "ipv6", "os", "tags", "critical_score"]:
                setattr(host, f, data[f])
            seen = from_stamp(data["last_seen"])
            host.last_seen = max(filter(None, [host.last_seen, seen]))
            if host.match_method != MatchMethod.MANUAL:
                host.server_id, host.match_method, host.match_note = index.match(host.name, host.ipv4)
            if host.pk and host.server_id != server_before:
                moved.append(host.pk)
            existing[record.key] = host
        QualysHost.objects.bulk_create(created, batch_size=BATCH)
        QualysHost.objects.bulk_update(
            changed,
            [
                "name",
                "ipv4",
                "ipv6",
                "os",
                "tags",
                "critical_score",
                "last_seen",
                "server",
                "match_method",
                "match_note",
            ],
            batch_size=BATCH,
        )
        from .services import touch_server_findings

        touch_server_findings(host_ids=moved)
        return {k: h.pk for k, h in existing.items()}

    def _apply_vulnerabilities(self, run):
        records = list(run.records.filter(kind="vulnerability").values_list("key", "data"))
        objs = []
        for key, d in records:
            objs.append(
                Vulnerability(
                    key=key,
                    title=d["title"],
                    description=d["description"],
                    solution=d["solution"],
                    category=d["category"],
                    published_on=d["published_on"] or None,
                    patch_released_on=d["patch_released_on"] or None,
                    patchable=d["patchable"],
                    threat_flags=d["threat_flags"],
                    kev=d["kev"],
                    attributes=d["attributes"],
                )
            )
        Vulnerability.objects.bulk_create(
            objs,
            batch_size=BATCH,
            update_conflicts=True,
            unique_fields=["key"],
            update_fields=[
                "title",
                "description",
                "solution",
                "category",
                "published_on",
                "patch_released_on",
                "patchable",
                "threat_flags",
                "kev",
                "attributes",
            ],
        )
        keys = [k for k, _ in records]
        found = {}
        for start in range(0, len(keys), BATCH):
            found.update(
                Vulnerability.objects.filter(key__in=keys[start : start + BATCH]).values_list("key", "pk")
            )
        return found

    def _apply_rows(self, run, hosts, vulns):
        rows = run.rows.filter(
            action__in=[RowAction.NEW, RowAction.UPDATED, RowAction.UNCHANGED, RowAction.REOPENED]
        ).only("action", "data")
        chunk = []
        for row in rows.iterator(chunk_size=BATCH):
            chunk.append(row)
            if len(chunk) >= BATCH:
                self._apply_chunk(run, chunk, hosts, vulns)
                chunk = []
        self._apply_chunk(run, chunk, hosts, vulns)

    def _apply_chunk(self, run, chunk, hosts, vulns):
        if not chunk:
            return
        existing = ServerFinding.objects.in_bulk(
            [r.data["finding_id"] for r in chunk if "finding_id" in r.data]
        )
        to_create, to_update = [], []
        now = timezone.now()
        for row in chunk:
            data = row.data
            finding = existing.get(data.get("finding_id"))
            if finding is None:
                finding = ServerFinding(
                    host_id=hosts[data["host"]],
                    vulnerability_id=vulns[data["vulnerability"]],
                    first_import=run,
                )
                to_create.append(finding)
            else:
                to_update.append(finding)
            for f in ["severity", "detection_type", "ports", "qds", "trurisk", "times_detected", "results"]:
                setattr(finding, f, data[f])
            finding.ignored, finding.disabled = data["ignored"], data["disabled"]
            finding.qualys_status = data["status"]
            finding.first_seen = from_stamp(data["first_seen"])
            finding.last_seen = from_stamp(data["last_seen"])
            finding.last_fixed = from_stamp(data["last_fixed"])
            finding.last_reopened = from_stamp(data["last_reopened"])
            finding.last_import = run
            finding.updated_at = now
            if row.action == RowAction.REOPENED:
                finding.status = FindingStatus.OPEN
                finding.reopened_on = finding.last_reopened or finding.last_seen
                finding.remediated_on = None
                finding.remediated_import = None
                # Fixed and found again: it counts again, whatever was approved before (Phase 9).
                finding.disposition = None
        ServerFinding.objects.bulk_create(to_create, batch_size=BATCH)
        ServerFinding.objects.bulk_update(
            to_update,
            [
                "severity",
                "detection_type",
                "ports",
                "qds",
                "trurisk",
                "times_detected",
                "results",
                "ignored",
                "disabled",
                "qualys_status",
                "first_seen",
                "last_seen",
                "last_fixed",
                "last_reopened",
                "last_import",
                "updated_at",
                "status",
                "reopened_on",
                "remediated_on",
                "remediated_import",
                "disposition",
            ],
            batch_size=BATCH,
        )

    def _apply_remediations(self, run):
        rows = run.rows.filter(action=RowAction.REMEDIATED).values_list("data", flat=True)
        chunk = []
        for data in rows.iterator(chunk_size=BATCH):
            chunk.append(data)
            if len(chunk) >= BATCH:
                self._remediate(run, chunk)
                chunk = []
        self._remediate(run, chunk)

    def _remediate(self, run, chunk):
        if not chunk:
            return
        findings = ServerFinding.objects.in_bulk([d["finding_id"] for d in chunk])
        now = timezone.now()
        changed = []
        for data in chunk:
            finding = findings.get(data["finding_id"])
            if finding is None or finding.status != FindingStatus.OPEN:
                continue
            finding.status = FindingStatus.REMEDIATED
            finding.remediated_on = from_stamp(data["remediated_on"])
            finding.remediated_import = run
            finding.updated_at = now
            if not data.get("absent"):
                finding.qualys_status = "FIXED"
                finding.last_fixed = from_stamp(data["last_fixed"])
                finding.last_import = run
            changed.append(finding)
        ServerFinding.objects.bulk_update(
            changed,
            [
                "status",
                "remediated_on",
                "remediated_import",
                "updated_at",
                "qualys_status",
                "last_fixed",
                "last_import",
            ],
            batch_size=BATCH,
        )


def _port_order(port):
    number = port.split("/")[0]
    return (0, int(number), port) if number.isdigit() else (1, 0, port)
