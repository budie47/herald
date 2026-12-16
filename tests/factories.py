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
