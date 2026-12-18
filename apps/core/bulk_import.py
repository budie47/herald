"""What every bulk import from a CSV or Excel file shares: reading the file, the check (a plan of what each row would
do), the check-then-confirm pages, and the downloadable templates.

An importer (applications, resolver teams) describes its columns and knows how to plan and apply one kind of row.
Everything here is the same for all of them, so the pages, limits and rules stay the same:

- Every row is checked first and nothing is written until the person confirms.
- Nothing is imported if any row has an error.
- Rows for records already in Herald are updated or skipped, as the person importing chooses.
- The check is kept in the session under a one-time token, and checked again before it is applied: if any row
  would now do something else, or a record it touches has changed since, the check is shown again instead.
"""

import hashlib
import io
import json
import secrets
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from django import forms
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db import models, transaction
from django.db.models.functions import Upper
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse

from apps.core.csvsafe import csv_response
from apps.core.locks import advisory_lock
from apps.core.text import has_content
from apps.ingest.reader import Columns, FileProblem, open_table

MAX_ROWS = 5000
MAX_MB = 10
# What the page asks for. (The CMDB, Salus and Qualys imports also read .txt as CSV.)
ALLOWED_SUFFIXES = {".csv", ".xlsx", ".xlsm"}


class Existing(models.TextChoices):
    """What an import does with rows for records that are already in Herald."""

    UPDATE = "update", "Update them"
    SKIP = "skip", "Skip them"


class Action(models.TextChoices):
    NEW = "new", "New"
    UPDATE = "update", "Update"
    UNCHANGED = "unchanged", "No change"
    SKIP = "skip", "Skipped"
    ERROR = "error", "Error"


class ImportForm(forms.Form):
    file = forms.FileField(
        widget=forms.ClearableFileInput(attrs={"class": "form-control", "accept": ".csv,.xlsx,.xlsm"})
    )
    existing = forms.ChoiceField(choices=Existing.choices, initial=Existing.UPDATE)

    def __init__(self, *args, existing_label="Already in Herald", **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["existing"].label = existing_label


@dataclass
class Column:
    """One column of an import: the field it fills, its header in the template, other headers that are accepted,
    and what goes in it (shown on the page and in the Excel template)."""

    name: str
    header: str
    aliases: list[str] = field(default_factory=list)
    help: str = ""


class ColumnSet:
    def __init__(self, columns, *, key):
        self.columns = columns
        self.key = key
        self.headers = [c.header for c in columns]
        self.labels = {c.name: c.header for c in columns}
        self.table = Columns({c.name: [c.header, *c.aliases] for c in columns}, required=[key])
        self.editable = [c.name for c in columns if c.name != key]

    def __iter__(self):
        return iter(self.columns)


@dataclass
class RowPlan:
    number: int
    key: str
    action: str = Action.NEW
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # What the row will set, as (column, value) for the preview.
    changes: list[tuple[str, str]] = field(default_factory=list)
    # What the importer's apply() needs for this row.
    data: dict = field(default_factory=dict)
    # The record's page, for rows about a record already in Herald.
    url: str = ""
    # The record's values when the row was planned, for rows about a record already in Herald. Part of the
    # fingerprint, so a record changed by someone else between the check and Import is noticed.
    state: dict = field(default_factory=dict)

    @property
    def action_label(self):
        return Action(self.action).label

    def fail(self, errors):
        self.action = Action.ERROR
        self.errors = list(errors)
        return self


@dataclass
class Plan:
    rows: list[RowPlan]

    def count(self, action):
        return sum(1 for row in self.rows if row.action == action)

    @property
    def has_errors(self):
        return any(row.action == Action.ERROR for row in self.rows)

    @property
    def errors(self):
        return [row for row in self.rows if row.action == Action.ERROR]

    @property
    def summary(self):
        return {action.value: self.count(action) for action in Action}

    @property
    def will_change(self):
        return self.count(Action.NEW) + self.count(Action.UPDATE)

    def audit_counts(self):
        return {k: v for k, v in self.summary.items() if k != Action.ERROR}

    @property
    def fingerprint(self):
        """A digest of what every row would do and of the records it would change. Import compares it with the
        check's: equal counts aren't enough, as someone may have edited a record the file updates."""
        rows = [[r.number, r.key, str(r.action), r.errors, r.changes, r.data, r.state] for r in self.rows]
        text = json.dumps(rows, sort_keys=True, default=str)
        return hashlib.sha256(text.encode()).hexdigest()


def read_file(upload, columns, *, nothing_message, max_rows=None, max_mb=None):
    """The rows of an uploaded CSV or Excel file, as [{"row": number in the file, field: text}]."""
    max_rows = MAX_ROWS if max_rows is None else max_rows
    max_mb = MAX_MB if max_mb is None else max_mb
    suffix = Path(upload.name).suffix.lower()
    if suffix not in ALLOWED_SUFFIXES:
        raise FileProblem("Upload a CSV, .xlsx or .xlsm file.")
    if upload.size > max_mb * 1024 * 1024:
        raise FileProblem(f"The file is larger than {max_mb} MB.")
    with tempfile.NamedTemporaryFile(suffix=suffix) as tmp:
        for chunk in upload.chunks():
            tmp.write(chunk)
        tmp.flush()
        with open_table(tmp.name, columns.table, original_name=upload.name) as table:
            rows = []
            for number, mapped, _raw in table.rows():
                if len(rows) == max_rows:
                    raise FileProblem(f"The file has more than {max_rows} rows. Split it into smaller files.")
                rows.append({"row": number, **{name: mapped.get(name, "") for name in columns.labels}})
    if not rows:
        raise FileProblem(nothing_message)
    return rows


def filled(row, columns, *, email_columns=()):
    """The columns a row fills in. An email cell with nothing but separators (a lone comma, say) is empty: when
    updating, it keeps the current emails instead of wiping them."""
    return {
        k for k in columns if (has_content(row.get(k)) if k in email_columns else (row.get(k) or "").strip())
    }


def matcher(queryset, field, keys, fallback):
    """A function key -> record (ignoring capitals), loading every record the keys name with one query instead of
    one per row. `fallback(key)` looks one up the usual way; it is used only for keys with letters beyond ASCII,
    where Python's and PostgreSQL's capitals could differ."""
    folded = {k.upper() for k in keys if k}
    found = {
        r._match_key: r for r in queryset.annotate(_match_key=Upper(field)).filter(_match_key__in=folded)
    }

    def match(key):
        if not key:
            return None
        record = found.get(key.upper())
        if record is None and not key.isascii():
            record = fallback(key)
        return record

    return match


def form_errors(form, labels):
    """A form's errors as 'Column: message' lines, named by the file's columns."""
    out = []
    for name, errors in form.errors.items():
        label = labels.get(name)
        for error in errors:
            out.append(f"{label}: {error}" if label else error)
    return out


def shown(value):
    return ", ".join(value) if isinstance(value, list) else value


def duplicate_of(seen, row_plan, key, what):
    """Error a row whose key (ignoring capitals) was on an earlier row; remember it otherwise."""
    folded = key.upper()
    if folded and folded in seen:
        row_plan.fail([f"{what} {key} is also on row {seen[folded]}. Keep one row per {what}."])
        return True
    if folded:
        seen[folded] = row_plan.number
    return False


# Templates --------------------------------------------------------------------------------------------------------


def template_response(fmt, *, file_stem, columns, sheet_title, notes):
    """An empty file with the import's columns, as CSV or Excel (with a sheet saying how to fill it in)."""
    if fmt == "csv":
        return csv_response(f"{file_stem}.csv", columns.headers, [])
    if fmt != "xlsx":
        raise Http404("No such template.")
    response = HttpResponse(
        excel_template(columns, sheet_title=sheet_title, notes=notes),
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    response["Content-Disposition"] = f'attachment; filename="{file_stem}.xlsx"'
    return response


def excel_template(columns, *, sheet_title, notes):
    import openpyxl
    from openpyxl.styles import Alignment, Font, PatternFill

    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet.title = sheet_title
    sheet.append(columns.headers)
    bold = Font(bold=True)
    for cell in sheet[1]:
        cell.font = bold
        cell.fill = PatternFill("solid", fgColor="E7EEF8")
        sheet.column_dimensions[cell.column_letter].width = 30
    sheet.freeze_panes = "A2"
    # Text cells, so IDs and long numbers stay as typed.
    for column in range(1, len(columns.headers) + 1):
        for row in range(2, 502):
            sheet.cell(row=row, column=column).number_format = "@"

    guide = workbook.create_sheet("How to fill it in")
    guide.append(["Column", "What goes in it"])
    for cell in guide[1]:
        cell.font = bold
    for column in columns:
        guide.append([column.header, column.help])
    guide.append([])
    for line in notes:
        guide.append([line])
    guide.column_dimensions["A"].width = 26
    guide.column_dimensions["B"].width = 80
    for row in guide.iter_rows():
        for cell in row:
            cell.alignment = Alignment(wrap_text=False, vertical="top")
    out = io.BytesIO()
    workbook.save(out)
    return out.getvalue()


# Pages ------------------------------------------------------------------------------------------------------------


class ImportPages:
    """The upload-check-import pages of one importer. `importer` is a module or object with COLUMNS (a ColumnSet),
    read_file(upload), plan(rows, existing=...) and apply(plan, actor=, request=, file_name=, existing=)."""

    def __init__(
        self,
        *,
        importer,
        session_key,
        template,
        urls,
        noun,
        nouns,
        key_label,
        existing_label,
        key_class="",
        done_url,
        changed_notice,
    ):
        self.importer = importer
        self.session_key = session_key
        self.template = template
        # {"upload", "apply", "template"}: URL names.
        self.urls = urls
        self.noun, self.nouns = noun, nouns
        self.key_label, self.key_class = key_label, key_class
        self.existing_label = existing_label
        self.done_url = done_url
        self.changed_notice = changed_notice

    def form(self, *args, **kwargs):
        return ImportForm(*args, existing_label=self.existing_label, **kwargs)

    def _page(self, request, form, plan=None, **extra):
        context = {
            "form": form,
            "columns": self.importer.COLUMNS,
            "max_rows": MAX_ROWS,
            "max_mb": MAX_MB,
            "plan": plan,
            "noun": self.noun,
            "nouns": self.nouns,
            "key_label": self.key_label,
            "key_class": self.key_class,
            "existing_label": self.existing_label,
            "upload_url": reverse(self.urls["upload"]),
            "apply_url": reverse(self.urls["apply"]),
            "template_xlsx": reverse(self.urls["template"], args=["xlsx"]),
            "template_csv": reverse(self.urls["template"], args=["csv"]),
            **extra,
        }
        return render(request, self.template, context)

    def _preview(self, request, form, rows, *, existing, file_name, notice=""):
        """Check the rows, keep them in the session for Import, and show what importing them would do."""
        plan = self.importer.plan(rows, existing=existing)
        token = ""
        if plan.has_errors or not plan.will_change:
            request.session.pop(self.session_key, None)
        else:
            token = secrets.token_urlsafe(16)
            request.session[self.session_key] = {
                "token": token,
                "rows": rows,
                "existing": existing,
                "file": file_name,
                "fingerprint": plan.fingerprint,
            }
        return self._page(
            request,
            form,
            plan,
            token=token,
            file_name=file_name,
            existing=Existing(existing),
            notice=notice,
        )

    def upload(self, request):
        """Upload a file and see what importing it would do."""
        if request.method == "GET" and "cancel" in request.GET:
            # Cancel on the check: its Import button stops working, even from the browser's Back button.
            request.session.pop(self.session_key, None)
            return redirect(self.urls["upload"])
        form = self.form(request.POST or None, request.FILES or None)
        if request.method == "POST" and form.is_valid():
            upload = form.cleaned_data["file"]
            try:
                rows = self.importer.read_file(upload)
            except FileProblem as exc:
                form.add_error("file", str(exc))
            else:
                existing = form.cleaned_data["existing"]
                return self._preview(
                    request,
                    self.form(initial={"existing": existing}),
                    rows,
                    existing=existing,
                    file_name=upload.name,
                )
        return self._page(request, form)

    def apply(self, request):
        stored = request.session.get(self.session_key)
        if not stored or not secrets.compare_digest(stored["token"], request.POST.get("token", "")):
            messages.error(
                request, "That check has expired or was replaced by another one. Upload the file again."
            )
            return redirect(self.urls["upload"])
        rows, existing, file_name = stored["rows"], stored["existing"], stored["file"]
        form = self.form(initial={"existing": existing})
        summary = None
        try:
            with transaction.atomic():
                # One import of this kind at a time, so a double click or two people importing can't both apply
                # the same check: the second waits, then sees the first one's changes below.
                advisory_lock(f"bulk-import:{self.session_key}")
                # Check again against Herald as it is now: someone may have changed something since.
                plan = self.importer.plan(rows, existing=existing)
                if not plan.has_errors and plan.fingerprint == stored.get("fingerprint"):
                    summary = self.importer.apply(
                        plan, actor=request.user, request=request, file_name=file_name, existing=existing
                    )
        except ValidationError as exc:
            request.session.pop(self.session_key, None)
            messages.error(request, " ".join(exc.messages) + " Nothing was imported. Upload the file again.")
            return redirect(self.urls["upload"])
        if summary is None:
            return self._preview(
                request, form, rows, existing=existing, file_name=file_name, notice=self.changed_notice
            )
        request.session.pop(self.session_key, None)
        messages.success(
            request,
            f"{file_name} imported: {summary['new']} added, {summary['update']} updated, "
            f"{summary['unchanged']} unchanged, {summary['skip']} skipped.",
        )
        return redirect(self.done_url)
