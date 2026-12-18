import csv
import io

import openpyxl
import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse

from apps.applications import importer
from apps.applications.models import Application, Contact, ContactRole, Source
from apps.core.models import AuditEvent

from .conftest import signed_in
from .factories import make_app, make_contact

pytestmark = pytest.mark.django_db

HEADER = importer.HEADERS


def _csv(*rows, header=HEADER):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(header)
    for row in rows:
        writer.writerow([row.get(h, "") for h in header])
    return SimpleUploadedFile("apps.csv", out.getvalue().encode(), content_type="text/csv")


def _xlsx(*rows):
    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet.append(HEADER)
    for row in rows:
        sheet.append([row.get(h, "") for h in HEADER])
    out = io.BytesIO()
    workbook.save(out)
    return SimpleUploadedFile("apps.xlsx", out.getvalue())


def _upload(client, upload, existing="update"):
    return client.post(reverse("applications:import"), {"file": upload, "existing": existing})


def _apply(client, response):
    return client.post(reverse("applications:import_apply"), {"token": response.context["token"]})


def test_import_button_sits_left_of_add_application_for_managers_only(administrator, operation):
    page = signed_in(administrator).get(reverse("applications:list")).content.decode()
    assert reverse("applications:import") in page
    assert page.index(reverse("applications:import")) < page.index(reverse("applications:create"))
    assert (
        reverse("applications:import")
        not in signed_in(operation).get(reverse("applications:list")).content.decode()
    )


@pytest.mark.parametrize("who", ["operation", "plain_user"])
def test_import_needs_applications_manage(who, request):
    client = signed_in(request.getfixturevalue(who))
    assert client.get(reverse("applications:import")).status_code == 403
    assert _upload(client, _csv({"App ID": "APP-1"})).status_code == 403
    assert client.post(reverse("applications:import_apply"), {"token": "x"}).status_code == 403
    assert client.get(reverse("applications:import_template", args=["csv"])).status_code == 403
    assert not Application.objects.exists()


def test_templates_have_the_form_columns(administrator):
    client = signed_in(administrator)
    assert HEADER == [
        "App ID",
        "Name",
        "Business service",
        "Department",
        "Support team name",
        "Support team email",
        "Application owner",
        "Application owner email",
        "Additional emails",
        "Notes",
    ]
    response = client.get(reverse("applications:import_template", args=["csv"]))
    text = b"".join(response.streaming_content).decode("utf-8-sig")
    assert next(csv.reader(io.StringIO(text))) == HEADER

    response = client.get(reverse("applications:import_template", args=["xlsx"]))
    assert response["Content-Type"].startswith("application/vnd.openxmlformats")
    workbook = openpyxl.load_workbook(io.BytesIO(response.content))
    assert [c.value for c in workbook.worksheets[0][1]] == HEADER
    assert "How to fill it in" in workbook.sheetnames
    assert client.get(reverse("applications:import_template", args=["pdf"])).status_code == 404

    # The empty template is understood, and says there is nothing under the header.
    upload = SimpleUploadedFile("template.xlsx", response.content)
    body = _upload(client, upload).content.decode()
    assert "no applications under it" in body


def test_new_and_existing_applications_are_checked_then_imported(administrator):
    existing = make_app("APP-OLD", name="Old name", service="Payments", notes="Keep me")
    make_contact(existing, "team@example.com", ContactRole.SUPPORT)
    client = signed_in(administrator)
    response = _upload(
        client,
        _csv(
            {
                "App ID": " APP-NEW ",
                "Name": "Portal",
                "Business service": "Docs",
                "Department": "Finance",
                "Support team name": "Portal Support",
                "Support team email": "Support@Example.com, ops@example.com",
                "Application owner": "Alex Tan",
                "Application owner email": "alex@example.com",
                "Additional emails": "sec@example.com; audit@example.com",
                "Notes": "From the import",
            },
            # Only the name and owner change; empty cells keep what Herald has.
            {"App ID": "app-old", "Name": "New name", "Application owner email": "boss@example.com"},
        ),
    )
    assert response.status_code == 200
    plan = response.context["plan"]
    assert plan.summary == {"new": 1, "update": 1, "unchanged": 0, "skip": 0, "error": 0}
    body = response.content.decode()
    assert "Import 2 applications" in body and "Nothing has changed yet" in body
    # Nothing is written by the check.
    assert not Application.objects.filter(app_id="APP-NEW").exists()
    assert Application.objects.get(app_id="APP-OLD").name == "Old name"

    done = _apply(client, response)
    assert done.url == reverse("applications:list")
    new = Application.objects.get(app_id="APP-NEW")
    assert (new.name, new.service, new.department, new.notes, new.source) == (
        "Portal",
        "Docs",
        "Finance",
        "From the import",
        Source.MANUAL,
    )
    contacts = {(c.role, c.email, c.name) for c in new.contacts.all()}
    assert contacts == {
        (ContactRole.SUPPORT, "support@example.com", "Portal Support"),
        (ContactRole.SUPPORT, "ops@example.com", "Portal Support"),
        (ContactRole.OWNER, "alex@example.com", "Alex Tan"),
        (ContactRole.OTHER, "sec@example.com", ""),
        (ContactRole.OTHER, "audit@example.com", ""),
    }
    old = Application.objects.get(app_id="APP-OLD")
    assert (old.name, old.service, old.notes) == ("New name", "Payments", "Keep me")
    assert set(old.contacts.values_list("role", "email")) == {
        (ContactRole.SUPPORT, "team@example.com"),
        (ContactRole.OWNER, "boss@example.com"),
    }
    assert old.contacts_managed_in_herald

    # The usual audit events, plus one for the import.
    actions = list(AuditEvent.objects.values_list("action", flat=True))
    assert actions.count("application.created") == 1
    assert actions.count("application.updated") == 1
    assert actions.count("contact.added") == 6
    event = AuditEvent.objects.get(action="applications.imported")
    assert event.actor == administrator
    assert event.details == {
        "file": "apps.csv",
        "existing": "update",
        "new": 1,
        "update": 1,
        "unchanged": 0,
        "skip": 0,
    }

    # The check can't be applied twice.
    again = client.post(
        reverse("applications:import_apply"), {"token": response.context["token"]}, follow=True
    )
    assert "has expired" in again.content.decode()
    assert Application.objects.count() == 2


def test_rows_with_errors_are_listed_and_nothing_is_imported(administrator):
    make_app("APP-OLD")
    client = signed_in(administrator)
    response = _upload(
        client,
        _csv(
            {"App ID": "APP-1", "Name": "Fine"},
            {"App ID": "", "Name": "No App ID"},
            {"App ID": "APP 2", "Name": "Space in the App ID"},
            {"App ID": "APP-3", "Support team email": "not-an-email"},
            {"App ID": "APP-4", "Application owner email": "a@example.com, nope@"},
            {"App ID": "app-1", "Name": "Same App ID, other capitals"},
            {"App ID": "APP-OLD", "Additional emails": "bad"},
            {"App ID": "APP-5", "Name": "x" * 201},
        ),
    )
    plan = response.context["plan"]
    assert plan.summary["error"] == 7 and plan.summary["new"] == 1
    errors = {row.number: row.errors for row in plan.errors}
    assert errors[3] == ["App ID: This field is required."]
    assert "can't contain" in errors[4][0]
    assert errors[5] == ["Support team email: not-an-email isn't an email address."]
    assert errors[6] == ["Application owner email: nope@ isn't an email address."]
    assert errors[7] == ["App ID app-1 is also on row 2. Keep one row per App ID."]
    assert errors[8] == ["Additional emails: bad isn't an email address."]
    assert errors[9][0].startswith("Name: Ensure this value has at most 200 characters")
    body = response.content.decode()
    assert "Nothing was imported." in body and "7 rows have errors" in body
    assert reverse("applications:import_apply") not in body
    assert "token" not in response.context or not response.context["token"]
    # Without a valid check there is nothing to apply.
    refused = client.post(reverse("applications:import_apply"), {"token": ""}, follow=True)
    assert "has expired" in refused.content.decode()
    assert list(Application.objects.values_list("app_id", flat=True)) == ["APP-OLD"]


def test_skip_leaves_existing_app_ids_alone(administrator):
    old = make_app("APP-OLD", name="Old")
    client = signed_in(administrator)
    response = _upload(
        client,
        _csv(
            {"App ID": "APP-OLD", "Name": "Changed", "Support team email": "x@example.com"},
            {"App ID": "APP-N"},
        ),
        existing="skip",
    )
    plan = response.context["plan"]
    assert [(r.key, r.action) for r in plan.rows] == [("APP-OLD", "skip"), ("APP-N", "new")]
    assert "No Support team email" in response.content.decode()
    _apply(client, response)
    old.refresh_from_db()
    assert old.name == "Old" and not old.contacts.exists()
    assert Application.objects.filter(app_id="APP-N").exists()
    assert AuditEvent.objects.get(action="applications.imported").details["skip"] == 1


def test_unchanged_rows_leave_salus_contacts_alone(administrator):
    app = make_app("APP-S", name="Payments", source=Source.SALUS)
    Contact.objects.create(
        application=app, role=ContactRole.SUPPORT, email="t@example.com", source=Source.SALUS
    )
    client = signed_in(administrator)
    response = _upload(
        client, _csv({"App ID": "APP-S", "Name": "Payments", "Support team email": "T@example.com"})
    )
    plan = response.context["plan"]
    assert plan.summary["unchanged"] == 1 and not plan.will_change
    assert "Nothing to import" in response.content.decode()
    assert "token" not in response.context or not response.context["token"]

    # Changing only the name doesn't take the contacts over from Salus either.
    response = _upload(client, _csv({"App ID": "APP-S", "Name": "Pay"}))
    _apply(client, response)
    app.refresh_from_db()
    assert app.name == "Pay" and not app.contacts_managed_in_herald
    assert app.contacts.get().source == Source.SALUS


def test_excel_upload_with_numbers_and_other_header_names(administrator):
    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet.append(["Report of applications"])  # a title line above the header
    sheet.append(["application id", "application name", "support email", "also notify"])
    sheet.append([1234, "Numbers", "a@example.com", "b@example.com"])
    out = io.BytesIO()
    workbook.save(out)
    client = signed_in(administrator)
    response = _upload(client, SimpleUploadedFile("apps.xlsx", out.getvalue()))
    assert response.context["plan"].summary["new"] == 1
    _apply(client, response)
    app = Application.objects.get(app_id="1234")
    assert app.name == "Numbers"
    assert set(app.contacts.values_list("role", "email")) == {
        (ContactRole.SUPPORT, "a@example.com"),
        (ContactRole.OTHER, "b@example.com"),
    }


def test_xlsx_round_trip(administrator):
    client = signed_in(administrator)
    response = _upload(client, _xlsx({"App ID": "APP-X", "Name": "From Excel"}))
    _apply(client, response)
    assert Application.objects.get(app_id="APP-X").name == "From Excel"


def test_file_problems_are_shown_on_the_form(administrator):
    client = signed_in(administrator)
    body = _upload(client, SimpleUploadedFile("apps.pdf", b"%PDF")).content.decode()
    assert "Upload a CSV, .xlsx or .xlsm file." in body
    body = _upload(client, _csv({"Name": "x"}, header=["Name", "Department"])).content.decode()
    assert "No header row with the required columns (App ID)" in body
    body = _upload(client, SimpleUploadedFile("apps.xlsx", b"not a workbook")).content.decode()
    assert "Excel couldn" in body
    assert (
        "Choose a CSV" in client.post(reverse("applications:import"), {"existing": "update"}).content.decode()
    )


def test_a_change_after_the_check_shows_the_check_again(administrator):
    client = signed_in(administrator)
    response = _upload(client, _csv({"App ID": "APP-1", "Name": "One"}))
    make_app("APP-1", name="Someone else added it")
    again = _apply(client, response)
    assert again.status_code == 200
    assert "Applications changed since the file was checked" in again.content.decode()
    assert again.context["plan"].summary["update"] == 1
    assert Application.objects.get().name == "Someone else added it"
    # Importing from the new check goes ahead.
    _apply(client, again)
    assert Application.objects.get().name == "One"


def test_too_many_rows(administrator, monkeypatch):
    monkeypatch.setattr(importer, "MAX_ROWS", 2)
    client = signed_in(administrator)
    body = _upload(client, _csv({"App ID": "A"}, {"App ID": "B"}, {"App ID": "C"})).content.decode()
    assert "more than 2 rows" in body


# Fixes from QA (docs/qa/02-application-import-remark.md, 01 and 03) -------------------------------------------------

LONG_EMAIL = "a" * 60 + "@" + ".".join(["b" * 50] * 4) + ".com"  # a valid address, 268 characters


def test_an_email_too_long_to_store_is_a_row_error_not_a_crash(administrator):
    response = _upload(signed_in(administrator), _csv({"App ID": "APP-1", "Support team email": LONG_EMAIL}))
    plan = response.context["plan"]
    assert plan.has_errors and "too long for an email address" in plan.rows[0].errors[0]
    assert not response.context["token"]


def test_utf16_csv_is_read_and_nul_bytes_are_refused(administrator):
    client = signed_in(administrator)
    text = "App ID,Name\r\nAPP-U16,Hello\r\n"
    response = _upload(
        client, SimpleUploadedFile("apps.csv", text.encode("utf-16"))
    )  # Excel's "Unicode text"
    assert response.context["plan"].summary["new"] == 1
    _apply(client, response)
    assert Application.objects.get().name == "Hello"
    for data in (text.encode("utf-16-le"), b"App ID,Name\r\nAPP-\x00NUL,x\r\n"):  # no byte order mark; a NUL
        response = _upload(client, SimpleUploadedFile("apps.csv", data))
        assert response.status_code == 200
        assert "isn&#x27;t readable text" in response.content.decode()
    assert Application.objects.count() == 1


def test_txt_files_are_refused_like_the_page_says(administrator):
    body = _upload(
        signed_in(administrator), SimpleUploadedFile("apps.txt", b"App ID\nAPP-1\n")
    ).content.decode()
    assert "Upload a CSV, .xlsx or .xlsm file." in body
    assert not Application.objects.exists()


def test_an_edit_after_the_check_shows_the_check_again_even_with_the_same_counts(administrator):
    make_app("APP-EXIST", name="Updated Portal Name")
    client = signed_in(administrator)
    response = _upload(client, _csv({"App ID": "APP-EXIST", "Name": "Import Target"}))
    assert response.context["plan"].summary["update"] == 1
    Application.objects.filter(app_id="APP-EXIST").update(name="Urgent Manual Edit")
    again = _apply(client, response)
    assert again.status_code == 200
    assert "Applications changed since the file was checked" in again.content.decode()
    assert Application.objects.get().name == "Urgent Manual Edit"  # not overwritten without a look
    _apply(client, again)
    assert Application.objects.get().name == "Import Target"


def test_a_contact_change_after_the_check_shows_the_check_again(administrator):
    app = make_app("APP-1", name="Portal")
    client = signed_in(administrator)
    response = _upload(client, _csv({"App ID": "APP-1", "Name": "Portal 2"}))
    make_contact(app, "new@example.com")
    assert "changed since the file was checked" in _apply(client, response).content.decode()


def test_the_same_check_cannot_be_imported_twice(administrator):
    client = signed_in(administrator)
    response = _upload(client, _csv({"App ID": "APP-1", "Name": "One"}))
    token = response.context["token"]
    _apply(client, response)
    second = client.post(reverse("applications:import_apply"), {"token": token}, follow=True)
    assert "That check has expired" in second.content.decode()
    assert AuditEvent.objects.filter(action="applications.imported").count() == 1


def test_cancel_ends_the_check(administrator):
    client = signed_in(administrator)
    response = _upload(client, _csv({"App ID": "APP-1"}))
    assert f'href="{reverse("applications:import")}?cancel=1"' in response.content.decode()
    assert "data-submit-once" in response.content.decode()
    assert client.get(reverse("applications:import"), {"cancel": "1"}).status_code == 302
    after = _apply(client, response)  # Back, then Import
    assert after.status_code == 302 and not Application.objects.exists()


def test_emails_in_another_order_and_crlf_notes_are_no_change(administrator):
    app = make_app("APP-S", notes="Line 1\nLine 2", source=Source.SALUS)
    for email in ("salus-b@example.com", "salus-support@example.com"):
        Contact.objects.create(application=app, role=ContactRole.SUPPORT, email=email, source=Source.SALUS)
    response = _upload(
        signed_in(administrator),
        _csv(
            {
                "App ID": "APP-S",
                "Support team email": "salus-support@example.com, salus-b@example.com",
                "Notes": "Line 1\r\nLine 2",
            }
        ),
    )
    plan = response.context["plan"]
    assert plan.summary["unchanged"] == 1 and plan.summary["update"] == 0, plan.rows[0].changes


def test_a_contact_name_without_an_email_is_a_row_error(administrator):
    make_app("APP-NOEMAIL")
    with_email = make_app("APP-EMAIL")
    make_contact(with_email, "team@example.com")
    response = _upload(
        signed_in(administrator),
        _csv(
            {"App ID": "APP-NOEMAIL", "Support team name": "Ghost Support"},
            # An email already in Herald is enough: the name goes on it.
            {"App ID": "APP-EMAIL", "Support team name": "Real Support"},
            {"App ID": "APP-NEW", "Application owner": "Ghost Owner"},
        ),
    )
    rows = response.context["plan"].rows
    assert rows[0].errors == [
        "Support team email: Enter the Support team email too, or leave Support team name empty."
    ]
    assert rows[1].action == "update" and not rows[1].errors
    assert rows[2].errors and rows[2].errors[0].startswith("Application owner email:")


def test_cells_with_only_separators_keep_the_current_emails(administrator):
    app = make_app("APP-1")
    make_contact(app, "team@example.com")
    make_contact(app, "also@example.com", role=ContactRole.OTHER)
    client = signed_in(administrator)
    response = _upload(
        client, _csv({"App ID": "APP-1", "Support team email": ",", "Additional emails": " ; "})
    )
    assert response.context["plan"].summary["unchanged"] == 1
    assert app.contacts.count() == 2


def test_checking_existing_applications_doesnt_query_each_row(administrator, django_assert_max_num_queries):
    for n in range(30):
        make_contact(make_app(f"APP-{n}", name="Old"), f"t{n}@example.com")
    rows = [{"row": n + 2, "app_id": f"app-{n}", "name": "New"} for n in range(30)]
    with django_assert_max_num_queries(4):
        plan = importer.plan(rows)
    assert plan.summary["update"] == 30
