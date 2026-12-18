"""Bulk import of applications and their notification contacts from a CSV or Excel file.

Every row goes through ApplicationForm, the same checks as Add application, and is written by the same services, so
the audit log shows each change as if it had been made by hand. Nothing is written unless every row is valid.

App IDs already in Herald are updated or skipped, as the person importing chooses. An update only changes what the
row fills in: an empty cell keeps the current value, so a file of contacts alone doesn't wipe names or notes.

The file reading, the plan and the pages are shared with the other imports: see apps.core.bulk_import.
"""

from django.core.exceptions import ValidationError
from django.db import transaction
from django.urls import reverse

from apps.core import audit
from apps.core import bulk_import as bulk
from apps.core.bulk_import import MAX_MB, MAX_ROWS, Action, Column, Existing, Plan, RowPlan  # noqa: F401
from apps.core.text import same

from . import services
from .forms import ApplicationForm, changed_contact_fields, contact_initial
from .models import Application
from .selectors import find_application

COLUMNS = bulk.ColumnSet(
    [
        Column(
            "app_id",
            "App ID",
            ["AppID", "Application ID"],
            "Required. The application's App ID, e.g. APP-0001.",
        ),
        Column("name", "Name", ["Application name"], "The application's name."),
        Column("service", "Business service", ["Service"], "The business service it supports."),
        Column("department", "Department", [], "The department that owns it."),
        Column(
            "support_name", "Support team name", ["Support team"], "Name of the team that fixes its findings."
        ),
        Column(
            "support_emails",
            "Support team email",
            ["Support team emails", "Support email"],
            "Receives the notification emails. Separate several with commas.",
        ),
        Column("owner_name", "Application owner", ["Owner"], "Name of the application owner."),
        Column(
            "owner_emails",
            "Application owner email",
            ["Application owner emails", "Owner email"],
            "Receives escalations. Separate several with commas.",
        ),
        Column(
            "extra_emails",
            "Additional emails",
            ["Also notify", "Additional email"],
            "Also notify: copied on every email. Separate several with commas or semicolons.",
        ),
        Column("notes", "Notes", [], "Internal only, never emailed."),
    ],
    key="app_id",
)
HEADERS = COLUMNS.headers
LABELS = COLUMNS.labels
EDITABLE = COLUMNS.editable
DETAIL_FIELDS = ["name", "service", "department", "notes"]
EMAIL_COLUMNS = ["support_emails", "owner_emails", "extra_emails"]
TEMPLATE_NOTES = [
    "Herald reads the first worksheet (Applications). One row per App ID; only App ID is required.",
    "App IDs already in Herald are updated or skipped, as you choose when you upload the file.",
    "When updating, an empty cell keeps the current value: fill in only what should change.",
    "A filled email cell replaces that role's emails. To remove a contact, edit the application in Herald.",
    "A Support team name or Application owner needs an email: in its own cell, or already in Herald.",
    "Herald checks every row first and imports nothing until the whole file is valid.",
]
NO_SUPPORT_EMAIL = "No Support team email: notifications can't be sent until there is one."


def read_file(upload):
    """The rows of an uploaded CSV or Excel file, as [{"row": number in the file, field: text}]."""
    return bulk.read_file(
        upload,
        COLUMNS,
        nothing_message="The file has a header row but no applications under it.",
        max_rows=MAX_ROWS,
        max_mb=MAX_MB,
    )


def plan(rows, *, existing=Existing.UPDATE):
    """What importing these rows would do. Writes nothing."""
    out = []
    seen = {}
    find = bulk.matcher(
        Application.objects.prefetch_related("contacts"),
        "app_id",
        [(row.get("app_id") or "").strip() for row in rows],
        find_application,
    )
    for row in rows:
        app_id = (row.get("app_id") or "").strip()
        result = RowPlan(number=row["row"], key=app_id)
        out.append(result)
        if bulk.duplicate_of(seen, result, app_id, "App ID"):
            continue
        app = find(app_id)
        if app is not None:
            result.key = app.app_id
            result.url = reverse("applications:detail", args=[app.app_id])
            if existing == Existing.SKIP:
                result.action = Action.SKIP
                continue
            _plan_update(result, row, app)
        else:
            _plan_new(result, row)
    return Plan(out)


def _plan_new(result, row):
    form = ApplicationForm({"app_id": row.get("app_id", ""), **{k: row.get(k, "") for k in EDITABLE}})
    if not form.is_valid():
        result.fail(bulk.form_errors(form, LABELS))
        return
    data = form.cleaned_data
    result.key = data["app_id"].strip()
    result.data = {
        "fields": {k: data[k] for k in services.APP_FIELDS if k in data},
        "contacts": form.contact_data(),
    }
    result.changes = [(LABELS[k], bulk.shown(data[k])) for k in EDITABLE if data.get(k)]
    if not result.data["contacts"]["support_emails"]:
        result.warnings.append(NO_SUPPORT_EMAIL)


def _plan_update(result, row, app):
    filled = bulk.filled(row, EDITABLE, email_columns=EMAIL_COLUMNS)
    current = {k: getattr(app, k) for k in DETAIL_FIELDS} | contact_initial(app)
    result.state = current
    data = {k: (row[k] if k in filled else current[k]) for k in EDITABLE}
    form = ApplicationForm(data, instance=app, editing=True)
    if not form.is_valid():
        result.fail(bulk.form_errors(form, LABELS))
        return
    cleaned = form.cleaned_data
    fields = {k: cleaned[k] for k in DETAIL_FIELDS if k in filled and not same(cleaned[k], current[k])}
    contacts = form.contact_data()
    changed_contacts = changed_contact_fields(app, contacts)
    if not changed_contacts:
        contacts = None
    result.data = {"fields": fields, "contacts": contacts}
    result.changes = [(LABELS[k], bulk.shown(cleaned[k])) for k in DETAIL_FIELDS if k in fields]
    if contacts is not None:
        result.changes += [(LABELS[k], bulk.shown(contacts[k]) or "(none)") for k in changed_contacts]
        if not contacts["support_emails"]:
            result.warnings.append(NO_SUPPORT_EMAIL)
    result.action = Action.UPDATE if fields or contacts is not None else Action.UNCHANGED


@transaction.atomic
def apply(import_plan, *, actor, request=None, file_name="", existing=Existing.UPDATE):
    """Make the planned changes with the usual services. Refuses a plan with errors; all or nothing."""
    if import_plan.has_errors:
        raise ValidationError("Fix the rows with errors first.")
    for row in import_plan.rows:
        fields, contacts = row.data.get("fields") or {}, row.data.get("contacts")
        if row.action == Action.NEW:
            services.create_application(
                actor=actor, request=request, app_id=row.key, contacts=contacts, **fields
            )
        elif row.action == Action.UPDATE:
            app = find_application(row.key)
            if fields:
                services.update_application(actor=actor, application=app, request=request, **fields)
            if contacts is not None:
                services.set_contacts(actor=actor, application=app, request=request, **contacts)
    audit.record(
        "applications.imported",
        actor=actor,
        request=request,
        file=file_name,
        existing=str(existing),
        **import_plan.audit_counts(),
    )
    return import_plan.summary
