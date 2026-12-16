"""Builders for test data and upload files."""

import csv
import io
from datetime import date, timedelta

import openpyxl
from django.core.files.uploadedfile import SimpleUploadedFile
from django.utils import timezone

from apps.applications.models import Application, CloudAccount, Contact
from apps.findings.models import CloudFinding, QualysHost, ServerFinding, Vulnerability
from apps.ingest import services as ingest
from apps.ingest.models import ImportRun
from apps.inventory.models import Server

CMDB_HEADERS = [
    "name",
    "u_id",
    "company",
    "sys_class_name",
    "operational_status",
    "install_status",
    "u_hosting_model",
    "location",
    "u_environment",
    "os",
    "assignment_group",
    "os_version",
    "ip_address",
    "owned_by",
    "managed_by",
    "u_ci_global_id",
]


def cmdb_row(name, app_id="APP-0001", **overrides):
    row = {
        "name": name,
        "u_id": app_id,
        "company": "Example Ltd",
        "sys_class_name": "Windows Server",
        "operational_status": "Operational",
        "install_status": "Installed",
        "u_hosting_model": "Cloud | Microsoft Azure",
        "location": "Site 1",
        "u_environment": "Production",
        "os": "Windows Server 2022 Datacenter",
        "assignment_group": "Infra Team 1",
        "os_version": "10.0 (20348)",
        "ip_address": "192.0.2.10",
        "owned_by": "Person 1",
        "managed_by": "Person 2",
        "u_ci_global_id": f"CI-{name}",
    }
    row.update(overrides)
    return row


def xlsx_upload(rows, headers=CMDB_HEADERS, name="cmdb.xlsx", preamble=()):
    workbook = openpyxl.Workbook()
    sheet = workbook.active
    for line in preamble:
        sheet.append(list(line))
    sheet.append(headers)
    for row in rows:
        sheet.append([row.get(h) for h in headers])
    buffer = io.BytesIO()
    workbook.save(buffer)
    return SimpleUploadedFile(name, buffer.getvalue())


def csv_upload(rows, headers=CMDB_HEADERS, name="cmdb.csv", delimiter=",", encoding="utf-8-sig"):
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=delimiter)
    writer.writerow(headers)
    for row in rows:
        writer.writerow([row.get(h, "") for h in headers])
    return SimpleUploadedFile(name, buffer.getvalue().encode(encoding))


def read(upload, user, kind="cmdb"):
    """Upload and read a file the way the worker would. Returns the run in preview."""
    run = ingest.start_import(kind=kind, upload=upload, user=user)
    ingest.read_run(run.pk)
    return ImportRun.objects.get(pk=run.pk)


def apply(run, user):
    ingest.request_apply(run=run, user=user)
    ingest.apply_run(run.pk)
    return ImportRun.objects.get(pk=run.pk)


def import_cmdb(rows, user):
    return apply(read(xlsx_upload(rows), user), user)


def make_app(app_id="APP-0001", name="", **fields):
    return Application.objects.create(app_id=app_id, name=name, **fields)


def make_contact(app, email, role="support"):
    return Contact.objects.create(application=app, email=email, role=role)


def make_account(account_id="111122223333", provider="aws", app=None, **fields):
    return CloudAccount.objects.create(provider=provider, account_id=account_id, application=app, **fields)


def make_server(name, app=None, **fields):
    return Server.objects.create(name=name, application=app, **fields)


SALUS_HEADERS = [
    "CSB ID",
    "Account ID",
    "Account Name",
    "Asset Type",
    "Asset ID",
    "Alert Opened",
    "Last Scan",
    "Days Open",
    "SLO Date",
    "Severity",
    "CVE ID",
    "CVE Description",
    "CVE Link",
    "Cluster",
    "Instance",
    "Repository",
    "Registry",
    "Image",
    "Package",
    "Current Version",
    "Recommended Version",
    "Package Path",
    "Layer ID",
    "Layer Instruction",
    "OS",
    "OS Version",
    "End of Life",
    "Participating Firm",
    "Country",
    "CMS",
    "Function",
    "CSP",
    "Environment",
    "App ID",
    "App Service",
    "Service Portfolio",
    "Service Area",
    "Data Classification",
    "Data Qualification",
    "OMNI Technical Contact",
    "OMNI Business Contact",
    "OMNI CMS Contact",
    "OMNI Group Contact",
    "OMNI Financial Contact",
    "Alert ID",
]


def salus_row(alert_id, **overrides):
    """One Salus row. Override columns by their header with spaces as underscores, e.g. Last_Scan=..."""
    row = {
        "CSB ID": "CSB_1",
        "Account ID": "111122223333",
        "Account Name": "svc-prd",
        "Asset Type": "Host",
        "Asset ID": "i-0001",
        "Alert Opened": "01 December 2026",
        "Last Scan": "14 December 2026",
        "Days Open": "13",
        "SLO Date": "30 December 2026",
        "Severity": "High",
        "CVE ID": "CVE-2026-0001",
        "CVE Description": 'A "quoted" problem,\nover two lines.',
        "CVE Link": "https://example.com/CVE-2026-0001",
        "Package": "openssl",
        "Current Version": "3.0.1",
        "Recommended Version": "fixed in 3.0.2",
        "Package Path": "/var/lib/dpkg/status",
        "OS": "Ubuntu",
        "OS Version": "24.04",
        "End of Life": "31 May 2029",
        "Participating Firm": "Example Org",
        "Country": "Example Region",
        "CMS": "DEMO-IT",
        "Function": "IT",
        "CSP": "AWS",
        "Environment": "PRD",
        "App ID": "APP-1",
        "App Service": "Portal",
        "Service Portfolio": "Operations",
        "Service Area": "Tech",
        "Data Classification": "Public",
        "OMNI Technical Contact": "tech@example.com",
        "OMNI Business Contact": "",
        "OMNI CMS Contact": "",
        "OMNI Group Contact": "group@example.com",
        "OMNI Financial Contact": "finance@example.com",
        "Alert ID": alert_id,
    }
    row.update({k.replace("_", " "): v for k, v in overrides.items()})
    return row


def salus_upload(rows, name="salus.csv"):
    return csv_upload(rows, headers=SALUS_HEADERS, name=name)


def import_salus(rows, user):
    return apply(read(salus_upload(rows), user, kind="salus"), user)


QUALYS_HEADERS = [
    "QID",
    "Title",
    "Severity",
    "KB Severity",
    "Type Detected",
    "Last Detected",
    "First Detected",
    "Protocol",
    "Port",
    "Status",
    "Asset Id",
    "Asset Name",
    "Asset IPV4",
    "Asset IPV6",
    "Solution",
    "Asset Tags",
    "Disabled",
    "Ignored",
    "QDS",
    "QDS Severity",
    "Detection AGE",
    "Published Date",
    "Patch Released",
    "Category",
    "RTI",
    "Operating System",
    "Last Fixed",
    "Last Reopened",
    "Times Detected",
    "Threat",
    "Vuln Patchable",
    "Asset Critical Score",
    "TruRisk Score",
    "Vulnerability Tags",
    "Results",
    "Deep Scan Result",
    "MITRE ATT&CK TACTIC ID",
    "MITRE ATT&CK TACTIC NAME",
    "MITRE ATT&CK TECHNIQUE ID",
    "MITRE ATT&CK TECHNIQUE NAME",
]
QUALYS_PREAMBLE = [
    ("Asset Vuln Datalist Report", "16 Dec 2026 01:47PM GMT+0800"),
    ("Example Technology Ltd", "0"),
    ("Demo Analyst", "demo_analyst"),
]


def qualys_row(asset_id, qid, **overrides):
    """One Qualys row. Override columns by header with spaces as underscores, e.g. Last_Detected=..."""
    row = {
        "QID": str(qid),
        "Title": f"Vulnerability {qid}",
        "Severity": "4",
        "KB Severity": "4",
        "Type Detected": "Confirmed",
        "Last Detected": "Dec 16, 2026 12:51 PM",
        "First Detected": "Dec 01, 2026 09:00 AM",
        "Protocol": "'-",
        "Port": "0",
        "Status": "ACTIVE",
        "Asset Id": asset_id,
        "Asset Name": f"HOST-{asset_id}",
        "Asset IPV4": "192.0.2.10",
        "Asset IPV6": "None",
        "Solution": "Patch it.",
        "Asset Tags": "Cloud Agent",
        "Disabled": "No",
        "Ignored": "No",
        "QDS": "50",
        "QDS Severity": "MEDIUM",
        "Published Date": "Jan 30, 2003 04:37 AM",
        "Patch Released": "'-",
        "Category": "Windows",
        "RTI": "Easy Exploit",
        "Operating System": "Windows Server 2022",
        "Last Fixed": "'-",
        "Last Reopened": "'-",
        "Times Detected": "3",
        "Threat": "Bad things.",
        "Vuln Patchable": "Yes",
        "Asset Critical Score": "4",
        "TruRisk Score": "500",
        "Results": "found it",
        "MITRE ATT&CK TACTIC ID": "None",
        "MITRE ATT&CK TACTIC NAME": "None",
        "MITRE ATT&CK TECHNIQUE ID": "None",
        "MITRE ATT&CK TECHNIQUE NAME": "None",
    }
    row.update({k.replace("_", " "): v for k, v in overrides.items()})
    return row


def qualys_upload(rows, name="qualys.xlsx"):
    return xlsx_upload(rows, headers=QUALYS_HEADERS, name=name, preamble=QUALYS_PREAMBLE)


def import_qualys(rows, user):
    return apply(read(qualys_upload(rows), user, kind="qualys"), user)


def make_token(created_by=None, scopes=None, account=None, **account_fields):
    """A service account (made unless given) and a token for it. Returns the raw key; all scopes unless given."""
    from apps.api.models import ApiToken, ServiceAccount

    if account is None:
        account_fields.setdefault("name", f"System {ServiceAccount.objects.count() + 1}")
        account = ServiceAccount.objects.create(created_by=created_by, **account_fields)
    return ApiToken.issue(service_account=account, name="sync", created_by=created_by, scopes=scopes)[1]


def cloud_finding(alert_id, account, app=None, **fields):
    vuln, _ = Vulnerability.objects.get_or_create(key=fields.pop("cve", "CVE-2026-0001"))
    defaults = dict(
        severity=4,
        asset_type="Host",
        asset_id=f"i-{alert_id}",
        first_seen=date(2026, 12, 1),
        last_seen=date(2026, 12, 14),
    )
    return CloudFinding.objects.create(
        alert_id=alert_id,
        account=account,
        vulnerability=vuln,
        application=app,
        app_source="finding" if app else "",
        **{**defaults, **fields},
    )


def qualys_host(qualys_id, server=None, **fields):
    return QualysHost.objects.create(
        qualys_id=qualys_id, name=fields.pop("name", f"QH-{qualys_id}"), server=server, **fields
    )


def server_finding(host, qid=100, **fields):
    vuln, _ = Vulnerability.objects.get_or_create(key=f"QID-{qid}", defaults={"title": f"Vuln {qid}"})
    now = timezone.now()
    return ServerFinding.objects.create(
        host=host,
        vulnerability=vuln,
        severity=fields.pop("severity", 4),
        detection_type="confirmed",
        first_seen=now - timedelta(days=3),
        last_seen=now,
        **fields,
    )
