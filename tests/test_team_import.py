import csv
import io

import openpyxl
import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse

from apps.core import bulk_import
from apps.core.models import AuditEvent
from apps.notifications.content import recipients
from apps.teams import importer
from apps.teams.models import ResolverTeam

from .conftest import signed_in

pytestmark = pytest.mark.django_db

HEADER = importer.HEADERS


def _csv(*rows, header=HEADER):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(header)
    for row in rows:
        writer.writerow([row.get(h, "") for h in header])
    return SimpleUploadedFile("teams.csv", out.getvalue().encode(), content_type="text/csv")


def _upload(client, upload, existing="update"):
    return client.post(reverse("teams:import"), {"file": upload, "existing": existing})


def _apply(client, response):
    return client.post(reverse("teams:import_apply"), {"token": response.context["token"]})


@pytest.fixture
def agents():
    return ResolverTeam.objects.create(
        name="Security Agents",
        description="CrowdStrike on every server",
        emails="agents@example.com",
        escalation_name="Agent Lead",
        escalation_email="lead@example.com",
        extra_emails="watch@example.com",
    )


def test_import_button_sits_left_of_add_team_for_managers_only(administrator, operation):
    page = signed_in(administrator).get(reverse("teams:list")).content.decode()
    assert page.index(reverse("teams:import")) < page.index(reverse("teams:new"))
    assert reverse("teams:import") not in signed_in(operation).get(reverse("teams:list")).content.decode()


@pytest.mark.parametrize("who", ["operation", "plain_user"])
def test_import_needs_teams_manage(who, request):
    client = signed_in(request.getfixturevalue(who))
    assert client.get(reverse("teams:import")).status_code == 403
    assert _upload(client, _csv({"Team name": "Network"})).status_code == 403
    assert client.post(reverse("teams:import_apply"), {"token": "x"}).status_code == 403
    assert client.get(reverse("teams:import_template", args=["xlsx"])).status_code == 403
    assert not ResolverTeam.objects.exists()


def test_templates_have_the_form_columns(administrator):
    client = signed_in(administrator)
    assert HEADER == [
        "Team name",
        "Description",
        "Team email",
        "Escalation contact name",
        "Escalation contact email",
        "Also notify",
    ]
    response = client.get(reverse("teams:import_template", args=["csv"]))
    assert 'filename="herald-resolver-teams-template.csv"' in response["Content-Disposition"]
    text = b"".join(response.streaming_content).decode("utf-8-sig")
    assert next(csv.reader(io.StringIO(text))) == HEADER

    response = client.get(reverse("teams:import_template", args=["xlsx"]))
    assert response["Content-Type"].startswith("application/vnd.openxmlformats")
    workbook = openpyxl.load_workbook(io.BytesIO(response.content))
    assert workbook.sheetnames == ["Resolver teams", "How to fill it in"]
    assert [c.value for c in workbook.worksheets[0][1]] == HEADER
    assert client.get(reverse("teams:import_template", args=["pdf"])).status_code == 404

    page = client.get(reverse("teams:import")).content.decode()
    assert "Teams already in Herald" in page and "Up to 5000 rows and 10 MB" in page
    body = _upload(client, SimpleUploadedFile("template.xlsx", response.content)).content.decode()
    assert "no teams under it" in body


def test_new_and_existing_teams_are_checked_then_imported(administrator, agents):
    client = signed_in(administrator)
    response = _upload(
        client,
        _csv(
            {
                "Team name": " Network ",
                "Description": "Load balancers and firewalls",
                "Team email": "Net@Example.com, net2@example.com",
                "Escalation contact name": "Nora Lim",
                "Escalation contact email": "Nora@Example.com",
                "Also notify": "noc@example.com; soc@example.com",
            },
            # Matched ignoring capitals. Only the escalation contact changes; empty cells keep what Herald has.
            {"Team name": "security AGENTS", "Escalation contact email": "boss@example.com"},
        ),
    )
    assert response.status_code == 200
    plan = response.context["plan"]
    assert plan.summary == {"new": 1, "update": 1, "unchanged": 0, "skip": 0, "error": 0}
    assert [r.key for r in plan.rows] == ["Network", "Security Agents"]
    body = response.content.decode()
    assert "Import 2 teams" in body and "Nothing has changed yet" in body
    assert reverse("teams:detail", args=[agents.pk]) in body
    assert not ResolverTeam.objects.filter(name="Network").exists()

    done = _apply(client, response)
    assert done.url == reverse("teams:list")
    network = ResolverTeam.objects.get(name="Network")
    assert (
        network.description,
        network.emails,
        network.escalation_name,
        network.escalation_email,
        network.extra_emails,
        network.created_by,
    ) == (
        "Load balancers and firewalls",
        "net@example.com, net2@example.com",
        "Nora Lim",
        "nora@example.com",
        "noc@example.com, soc@example.com",
        administrator,
    )
    agents.refresh_from_db()
    assert (agents.name, agents.emails, agents.escalation_name, agents.escalation_email) == (
        "Security Agents",
        "agents@example.com",
        "Agent Lead",
        "boss@example.com",
    )
    assert agents.description == "CrowdStrike on every server" and agents.extra_emails == "watch@example.com"

    # Notifications and escalations go to the imported addresses.
    assert recipients(network) == (
        ["net@example.com", "net2@example.com"],
        ["noc@example.com", "soc@example.com"],
    )
    assert recipients(network, to_owner=True) == (
        ["nora@example.com"],
        ["net@example.com", "net2@example.com", "noc@example.com", "soc@example.com"],
    )

    actions = list(AuditEvent.objects.values_list("action", flat=True))
    assert actions.count("team.created") == 1 and actions.count("team.updated") == 1
    event = AuditEvent.objects.get(action="teams.imported")
    assert event.actor == administrator
    assert event.details == {
        "file": "teams.csv",
        "existing": "update",
        "new": 1,
        "update": 1,
        "unchanged": 0,
        "skip": 0,
    }

    again = client.post(reverse("teams:import_apply"), {"token": response.context["token"]}, follow=True)
    assert "has expired" in again.content.decode()
    assert ResolverTeam.objects.count() == 2


def test_rows_with_errors_are_listed_and_nothing_is_imported(administrator, agents):
    client = signed_in(administrator)
    response = _upload(
        client,
        _csv(
            {"Team name": "Network", "Team email": "net@example.com"},
            {"Team name": "", "Team email": "x@example.com"},
            {"Team name": "Cloud", "Team email": "not-an-email"},
            {"Team name": "DB", "Escalation contact email": "a@example.com, b@example.com"},
            {"Team name": "NETWORK", "Description": "Same name, other capitals"},
            {"Team name": "Security Agents", "Also notify": "bad"},
            {"Team name": "x" * 101},
        ),
    )
    plan = response.context["plan"]
    assert plan.summary["error"] == 6 and plan.summary["new"] == 1
    errors = {row.number: row.errors for row in plan.errors}
    assert errors[3] == ["Team name: This field is required."]
    assert errors[4] == ["Team email: not-an-email isn't an email address."]
    assert errors[5] == ["Escalation contact email: Enter a valid email address."]
    assert errors[6] == ["Team name NETWORK is also on row 2. Keep one row per Team name."]
    assert errors[7] == ["Also notify: bad isn't an email address."]
    assert errors[8][0].startswith("Team name: Ensure this value has at most 100 characters")
    body = response.content.decode()
    assert "Nothing was imported." in body and "6 rows have errors" in body
    assert reverse("teams:import_apply") not in body
    assert not response.context["token"]
    refused = client.post(reverse("teams:import_apply"), {"token": ""}, follow=True)
    assert "has expired" in refused.content.decode()
    assert list(ResolverTeam.objects.values_list("name", flat=True)) == ["Security Agents"]


def test_skip_leaves_existing_teams_alone(administrator, agents):
    client = signed_in(administrator)
    response = _upload(
        client,
        _csv(
            {"Team name": "Security Agents", "Team email": "changed@example.com"},
            {"Team name": "Mute"},
        ),
        existing="skip",
    )
    plan = response.context["plan"]
    assert [(r.key, r.action) for r in plan.rows] == [("Security Agents", "skip"), ("Mute", "new")]
    body = response.content.decode()
    assert "No Team email" in body and "Teams already in Herald are skipped" in body
    _apply(client, response)
    agents.refresh_from_db()
    assert agents.emails == "agents@example.com"
    assert ResolverTeam.objects.filter(name="Mute").exists()
    assert AuditEvent.objects.get(action="teams.imported").details["skip"] == 1


def test_same_values_typed_differently_are_unchanged(administrator, agents):
    client = signed_in(administrator)
    response = _upload(
        client,
        _csv(
            {
                "Team name": "Security Agents",
                "Team email": "AGENTS@example.com",
                "Escalation contact email": "Lead@Example.com",
                "Also notify": "watch@example.com;",
            }
        ),
    )
    plan = response.context["plan"]
    assert plan.summary["unchanged"] == 1 and not plan.will_change
    assert "Nothing to import" in response.content.decode()


def test_excel_upload_with_other_header_names(administrator):
    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet.append(["Resolver teams export"])  # a title line above the header
    sheet.append(["team", "email", "escalation contact", "escalation email", "additional emails"])
    sheet.append(["Network", "net@example.com", "Nora", "nora@example.com", "noc@example.com"])
    out = io.BytesIO()
    workbook.save(out)
    client = signed_in(administrator)
    response = _upload(client, SimpleUploadedFile("teams.xlsx", out.getvalue()))
    assert response.context["plan"].summary["new"] == 1
    _apply(client, response)
    team = ResolverTeam.objects.get()
    assert (team.name, team.emails, team.escalation_name, team.escalation_email, team.extra_emails) == (
        "Network",
        "net@example.com",
        "Nora",
        "nora@example.com",
        "noc@example.com",
    )


def test_file_problems_are_shown_on_the_form(administrator):
    client = signed_in(administrator)
    assert (
        "Upload a CSV, .xlsx or .xlsm file."
        in _upload(client, SimpleUploadedFile("t.pdf", b"%PDF")).content.decode()
    )
    body = _upload(client, _csv({"Description": "x"}, header=["Description"])).content.decode()
    assert "No header row with the required columns (Team name)" in body


def test_a_change_after_the_check_shows_the_check_again(administrator):
    client = signed_in(administrator)
    response = _upload(client, _csv({"Team name": "Network", "Team email": "net@example.com"}))
    ResolverTeam.objects.create(name="NETWORK", emails="other@example.com")
    again = _apply(client, response)
    assert again.status_code == 200
    assert "Resolver teams changed since the file was checked" in again.content.decode()
    assert again.context["plan"].summary["update"] == 1
    _apply(client, again)
    team = ResolverTeam.objects.get()
    assert (team.name, team.emails) == ("NETWORK", "net@example.com")


def test_too_many_rows_and_too_large(administrator, monkeypatch):
    monkeypatch.setattr(importer, "MAX_ROWS", 2)
    client = signed_in(administrator)
    rows = [{"Team name": n} for n in "ABC"]
    assert "more than 2 rows" in _upload(client, _csv(*rows)).content.decode()
    monkeypatch.setattr(importer, "MAX_MB", 0)
    assert "larger than 0 MB" in _upload(client, _csv({"Team name": "A"})).content.decode()
    assert bulk_import.MAX_ROWS == 5000 and bulk_import.MAX_MB == 10


# Fixes from QA (docs/qa/03-resolver-teams.md and the shared ones from 02) -------------------------------------------


def test_cells_with_only_separators_keep_the_current_emails(administrator, agents):
    client = signed_in(administrator)
    response = _upload(client, _csv({"Team name": "Security Agents", "Team email": ",", "Also notify": ";"}))
    plan = response.context["plan"]
    assert plan.summary["unchanged"] == 1, plan.rows[0].changes
    agents.refresh_from_db()
    assert (agents.emails, agents.extra_emails) == ("agents@example.com", "watch@example.com")


def test_an_email_too_long_to_store_is_a_row_error(administrator):
    long_email = "a" * 60 + "@" + ".".join(["b" * 50] * 4) + ".com"
    response = _upload(signed_in(administrator), _csv({"Team name": "Long", "Also notify": long_email}))
    row = response.context["plan"].rows[0]
    assert row.action == "error" and "too long for an email address" in row.errors[0]


def test_an_edit_after_the_check_shows_the_check_again_even_with_the_same_counts(administrator, agents):
    client = signed_in(administrator)
    response = _upload(client, _csv({"Team name": "Security Agents", "Description": "From the file"}))
    assert response.context["plan"].summary["update"] == 1
    ResolverTeam.objects.filter(pk=agents.pk).update(description="Changed by hand meanwhile")
    again = _apply(client, response)
    assert again.status_code == 200 and "changed since the file was checked" in again.content.decode()
    agents.refresh_from_db()
    assert agents.description == "Changed by hand meanwhile"


def test_crlf_description_is_no_change(administrator, agents):
    ResolverTeam.objects.filter(pk=agents.pk).update(description="Line 1\nLine 2")
    response = _upload(
        signed_in(administrator), _csv({"Team name": "Security Agents", "Description": "Line 1\r\nLine 2"})
    )
    assert response.context["plan"].summary["unchanged"] == 1


def test_nul_bytes_are_refused_not_a_crash(administrator):
    data = "Team name\r\nAgents\r\n".encode("utf-16-le")  # UTF-16 without a byte order mark
    response = _upload(signed_in(administrator), SimpleUploadedFile("teams.csv", data))
    assert response.status_code == 200 and "isn&#x27;t readable text" in response.content.decode()
    assert not ResolverTeam.objects.exists()


def test_checking_existing_teams_doesnt_look_each_one_up_again(administrator, django_assert_max_num_queries):
    for n in range(30):
        ResolverTeam.objects.create(name=f"Team {n}")
    rows = [{"row": n + 2, "name": f"team {n}", "description": "New"} for n in range(30)]
    # One query finds every team; TeamForm's own name checks remain (two per row). It was three per row.
    with django_assert_max_num_queries(61):
        plan = importer.plan(rows)
    assert plan.summary["update"] == 30
