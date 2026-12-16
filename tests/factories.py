"""Builders for test data and upload files."""

import csv
import io

import openpyxl
from django.core.files.uploadedfile import SimpleUploadedFile

from apps.applications.models import Application, CloudAccount, Contact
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
