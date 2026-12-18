"""Bulk import of resolver teams and their notification contacts from a CSV or Excel file.

Works like the application import (apps.core.bulk_import holds what they share): every row is checked by TeamForm,
the same checks as Add team, and written by the same services, so the audit log shows each change as if made by hand.
Nothing is written unless every row is valid.

A row is matched to a team by its name, ignoring capitals. Teams already in Herald are updated or skipped, as the
person importing chooses. An update only changes what the row fills in: an empty cell keeps the current value. The
name itself is never changed by an import: rename a team on its edit page.
"""

from django.core.exceptions import ValidationError
from django.db import transaction
from django.urls import reverse

from apps.core import audit
from apps.core import bulk_import as bulk
from apps.core.bulk_import import MAX_MB, MAX_ROWS, Action, Column, Existing, Plan, RowPlan
from apps.core.text import same

from . import services
from .forms import TeamForm
from .models import ResolverTeam
from .selectors import name_taken

COLUMNS = bulk.ColumnSet(
    [
        Column(
            "name",
            "Team name",
            ["Team", "Name", "Resolver team"],
            "Required. Unique, ignoring capitals. Matches the team to update.",
        ),
        Column(
            "description",
            "Description",
            ["What they handle", "Handles"],
            "What the team handles, for example the agents it runs on every server.",
        ),
        Column(
            "emails",
            "Team email",
            ["Team emails", "Email"],
            "Receives the team's notifications. Separate several with commas.",
        ),
        Column(
            "escalation_name",
            "Escalation contact name",
            ["Escalation contact", "Escalation name"],
            "Name of the escalation contact, usually the team lead.",
        ),
        Column(
            "escalation_email",
            "Escalation contact email",
            ["Escalation email"],
            "Receives escalations, with the team copied. One address.",
        ),
        Column(
            "extra_emails",
            "Also notify",
            ["Additional emails", "Additional email"],
            "Additional emails, copied on every email. Separate several with commas or semicolons.",
        ),
    ],
    key="name",
)
HEADERS = COLUMNS.headers
LABELS = COLUMNS.labels
EDITABLE = COLUMNS.editable
EMAIL_COLUMNS = ["emails", "escalation_email", "extra_emails"]
TEMPLATE_NOTES = [
    "Herald reads the first worksheet (Resolver teams). One row per team; only Team name is required.",
    "Teams already in Herald (same name, ignoring capitals) are updated or skipped, as you choose when you upload.",
    "When updating, an empty cell keeps the current value: fill in only what should change.",
    "A filled email cell replaces that field's emails. To remove an email, edit the team in Herald.",
    "Herald checks every row first and imports nothing until the whole file is valid.",
]
NO_TEAM_EMAIL = "No Team email: Herald can't email the team until there is one."


def read_file(upload):
    """The rows of an uploaded CSV or Excel file, as [{"row": number in the file, field: text}]."""
    return bulk.read_file(
        upload,
        COLUMNS,
        nothing_message="The file has a header row but no teams under it.",
        max_rows=MAX_ROWS,
        max_mb=MAX_MB,
    )


def plan(rows, *, existing=Existing.UPDATE):
    """What importing these rows would do. Writes nothing."""
    out = []
    seen = {}
    find = bulk.matcher(
        ResolverTeam.objects.all(), "name", [(row.get("name") or "").strip() for row in rows], name_taken
    )
    for row in rows:
        name = (row.get("name") or "").strip()
        result = RowPlan(number=row["row"], key=name)
        out.append(result)
        if bulk.duplicate_of(seen, result, name, "Team name"):
            continue
        team = find(name)
        if team is not None:
            result.key = team.name
            result.url = reverse("teams:detail", args=[team.pk])
            if existing == Existing.SKIP:
                result.action = Action.SKIP
                continue
            _plan_update(result, row, team)
        else:
            _plan_new(result, row)
    return Plan(out)


def _plan_new(result, row):
    form = TeamForm({"name": row.get("name", ""), **{k: row.get(k, "") for k in EDITABLE}})
    if not form.is_valid():
        result.fail(bulk.form_errors(form, LABELS))
        return
    data = form.cleaned_data
    result.key = data["name"]
    result.data = {k: data[k] for k in services.TEAM_FIELDS}
    result.changes = [(LABELS[k], data[k]) for k in EDITABLE if data.get(k)]
    if not data["emails"]:
        result.warnings.append(NO_TEAM_EMAIL)


def _plan_update(result, row, team):
    filled = bulk.filled(row, EDITABLE, email_columns=EMAIL_COLUMNS)
    # Read before validating: a valid ModelForm copies its values onto the instance. Compared with the cleaned
    # values, so the same emails typed differently aren't a change.
    current = {k: getattr(team, k) for k in EDITABLE}
    result.state = {"name": team.name, **current}
    data = {"name": team.name} | {k: (row[k] if k in filled else current[k]) for k in EDITABLE}
    form = TeamForm(data, instance=team)
    if not form.is_valid():
        result.fail(bulk.form_errors(form, LABELS))
        return
    cleaned = form.cleaned_data
    result.data = {k: cleaned[k] for k in EDITABLE if k in filled and not same(cleaned[k], current[k])}
    result.changes = [(LABELS[k], v or "(none)") for k, v in result.data.items()]
    if "emails" in result.data and not result.data["emails"]:
        result.warnings.append(NO_TEAM_EMAIL)
    result.action = Action.UPDATE if result.data else Action.UNCHANGED


@transaction.atomic
def apply(import_plan, *, actor, request=None, file_name="", existing=Existing.UPDATE):
    """Make the planned changes with the usual services. Refuses a plan with errors; all or nothing."""
    if import_plan.has_errors:
        raise ValidationError("Fix the rows with errors first.")
    for row in import_plan.rows:
        if row.action == Action.NEW:
            services.create_team(actor=actor, request=request, **row.data)
        elif row.action == Action.UPDATE:
            services.update_team(actor=actor, team=name_taken(row.key), request=request, **row.data)
    audit.record(
        "teams.imported",
        actor=actor,
        request=request,
        file=file_name,
        existing=str(existing),
        **import_plan.audit_counts(),
    )
    return import_plan.summary
