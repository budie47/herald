from datetime import date

import pytest

from apps.applications.models import Application, CloudAccount, ContactRole, Source
from apps.applications.services import assign_cloud_account, create_application, delete_application
from apps.findings.models import AppSource, CloudFinding, FindingStatus, Severity, Vulnerability
from apps.ingest.models import ImportStatus, RowAction

from .factories import apply, import_salus, make_app, make_contact, read, salus_row, salus_upload

pytestmark = pytest.mark.django_db


def finding(alert_id):
    return CloudFinding.objects.select_related("application", "account", "vulnerability").get(
        alert_id=alert_id
    )


def test_first_import_registers_findings_apps_contacts_and_accounts(administrator):
    run = read(
        salus_upload([salus_row("A1"), salus_row("A2", CVE_ID="cve-2026-0002", Severity="Critical")]),
        administrator,
        kind="salus",
    )
    assert run.status == ImportStatus.PREVIEW
    assert (run.summary["new"], run.summary["rejected"]) == (2, 0)
    assert run.summary["new_app_ids"] == ["APP-1"]
    assert run.summary["new_accounts"] == ["aws:111122223333"]
    assert run.summary["severities"] == ["Critical", "High"]
    assert not CloudFinding.objects.exists()

    run = apply(run, administrator)
    assert run.status == ImportStatus.APPLIED, run.error
    f = finding("A1")
    assert f.status == FindingStatus.OPEN
    assert (f.severity, f.vulnerability.key, f.package, f.fixed_version) == (
        Severity.HIGH,
        "CVE-2026-0001",
        "openssl",
        "fixed in 3.0.2",
    )
    assert (f.first_seen, f.last_seen, f.slo_date, f.os_end_of_life) == (
        date(2026, 12, 1),
        date(2026, 12, 14),
        date(2026, 12, 30),
        date(2029, 5, 31),
    )
    assert f.application.app_id == "APP-1" and f.app_source == AppSource.FINDING
    assert f.vulnerability.description == 'A "quoted" problem,\nover two lines.'
    assert finding("A2").vulnerability.key == "CVE-2026-0002"

    app = Application.objects.get()
    assert (app.name, app.portfolio, app.service_area, app.data_classification, app.source) == (
        "Portal",
        "Operations",
        "Tech",
        "Public",
        Source.SALUS,
    )
    # OMNI Technical is the Support team, Group stays; Business, CMS and Financial aren't read.
    assert {(c.role, c.email, c.source) for c in app.contacts.all()} == {
        ("support", "tech@example.com", "salus"),
        ("group", "group@example.com", "salus"),
    }
    account = CloudAccount.objects.get()
    assert (account.provider, account.account_id, account.name, account.environment) == (
        "aws",
        "111122223333",
        "svc-prd",
        "PRD",
    )
    assert account.attributes["cms"] == "DEMO-IT"
    assert (
        account.application is None
    )  # two alerts: fewer than needed to assign the account (see auto assign)


def test_findings_without_app_id_follow_their_account(administrator):
    import_salus([salus_row("A1", App_ID=""), salus_row("A2")], administrator)
    assert finding("A1").application is None and finding("A1").app_source == AppSource.NONE

    account = CloudAccount.objects.get()
    other = make_app("APP-OTHER")
    assign_cloud_account(actor=administrator, account=account, app_id="APP-OTHER")
    assert finding("A1").application == other and finding("A1").app_source == AppSource.ACCOUNT
    assert finding("A2").application.app_id == "APP-1"  # its own App ID wins

    run = read(
        salus_upload([salus_row("A3", App_ID="", Last_Scan="15 December 2026")]), administrator, kind="salus"
    )
    assert run.summary["unassigned_new"] == 0
    apply(run, administrator)
    assert finding("A3").application == other

    assign_cloud_account(actor=administrator, account=account, app_id="")
    assert finding("A1").application is None and finding("A3").app_source == AppSource.NONE


def test_newer_scan_without_the_alert_remediates_it(administrator):
    import_salus([salus_row("A1"), salus_row("A2"), salus_row("B1", Asset_ID="i-0002")], administrator)
    run = read(salus_upload([salus_row("A1", Last_Scan="20 December 2026")]), administrator, kind="salus")
    assert run.summary["remediated"] == 1
    gone = run.rows.get(action=RowAction.REMEDIATED)
    assert gone.key == "A2" and gone.data["remediated_on"] == "2026-12-20"
    apply(run, administrator)
    a2 = finding("A2")
    assert a2.status == FindingStatus.REMEDIATED and a2.remediated_on == date(2026, 12, 20)
    assert a2.remediated_import == run
    assert finding("A1").last_seen == date(2026, 12, 20)
    # Another asset, not in the file, is left alone.
    assert finding("B1").status == FindingStatus.OPEN


def test_a_file_without_a_severity_never_closes_that_severity(administrator):
    """D1: a High-only export can't close Critical findings."""
    import_salus(
        [salus_row("H1"), salus_row("C1", Severity="Critical", CVE_ID="CVE-2026-0009")], administrator
    )
    run = read(salus_upload([salus_row("H2", Last_Scan="20 December 2026")]), administrator, kind="salus")
    assert run.summary["remediated"] == 1  # H1
    assert run.summary["held_by_severity"] == 1  # C1
    apply(run, administrator)
    assert finding("H1").status == FindingStatus.REMEDIATED
    assert finding("C1").status == FindingStatus.OPEN


def test_older_file_changes_nothing(administrator):
    import_salus(
        [salus_row("A1", Last_Scan="20 December 2026"), salus_row("A2", Last_Scan="20 December 2026")],
        administrator,
    )
    run = read(
        salus_upload([salus_row("A1", Last_Scan="10 December 2026", Severity="Low")]),
        administrator,
        kind="salus",
    )
    assert (run.summary["skipped"], run.summary["remediated"]) == (1, 0)
    assert "older than Herald's 2026-12-20" in run.rows.get(action=RowAction.SKIPPED).reason
    apply(run, administrator)
    assert finding("A1").severity == Severity.HIGH
    assert finding("A2").status == FindingStatus.OPEN


def test_remediated_finding_seen_again_is_reopened(administrator):
    import_salus([salus_row("A1"), salus_row("A2")], administrator)
    import_salus([salus_row("A1", Last_Scan="20 December 2026")], administrator)
    assert finding("A2").status == FindingStatus.REMEDIATED
    run = read(salus_upload([salus_row("A2", Last_Scan="22 December 2026")]), administrator, kind="salus")
    assert run.summary["reopened"] == 1
    apply(run, administrator)
    a2 = finding("A2")
    assert a2.status == FindingStatus.OPEN and a2.reopened_on == date(2026, 12, 22)
    assert a2.remediated_on is None


def test_rejected_rows_are_never_proof_of_a_fix(administrator):
    import_salus(
        [
            salus_row("A1"),
            salus_row("A2"),
            salus_row("B1", Asset_ID="i-0002"),
            salus_row("B2", Asset_ID="i-0002"),
        ],
        administrator,
    )
    newer = "20 December 2026"
    run = read(
        salus_upload(
            [
                salus_row("A1", Last_Scan=newer),
                salus_row("A2", Last_Scan=newer, Severity="Severe"),  # rejected, but its alert is known
                salus_row("B1", Last_Scan=newer, Asset_ID="i-0002"),
                salus_row(
                    "", Last_Scan=newer, Asset_ID="i-0002"
                ),  # rejected, alert unknown: blocks asset i-0002
            ]
        ),
        administrator,
        kind="salus",
    )
    assert run.summary["rejected"] == 2
    assert run.summary["remediated"] == 0
    assert run.summary["held_by_rejected_row"] == 1  # B2
    reasons = set(run.rows.filter(action=RowAction.REJECTED).values_list("reason", flat=True))
    assert "Severity 'Severe' isn't one of Critical, High, Medium, Low or Info." in reasons
    assert "The Alert ID is empty." in reasons


def test_duplicate_alerts(administrator):
    run = read(
        salus_upload(
            [
                salus_row("A1"),
                salus_row("A1"),
                salus_row("A2"),
                salus_row("A2", Recommended_Version="fixed in 9"),
            ]
        ),
        administrator,
        kind="salus",
    )
    assert run.summary["new"] == 1
    assert run.summary["duplicates_merged"] == 1
    assert run.summary["rejected"] == 2
    assert all("rows 4, 5" in r.reason for r in run.rows.filter(action=RowAction.REJECTED))


def test_bad_dates_and_long_values_are_explained(administrator):
    run = read(
        salus_upload(
            [
                salus_row("A1", Last_Scan="yesterday"),
                salus_row("A2", Last_Scan=""),
                salus_row("A3", CVE_ID="C" * 70),
                salus_row("A4", App_ID="APP-1/APP-2"),
            ]
        ),
        administrator,
        kind="salus",
    )
    reasons = list(
        run.rows.filter(action=RowAction.REJECTED).order_by("row_number").values_list("reason", flat=True)
    )
    assert reasons[0] == "Last Scan 'yesterday' isn't a date (expected e.g. 15 December 2026)."
    assert reasons[1].startswith("Last Scan is empty")
    assert reasons[2] == "The CVE ID is longer than 64 characters."
    assert "one App ID" in reasons[3]


def test_updates_are_listed_and_seen_again_is_unchanged(administrator):
    import_salus([salus_row("A1"), salus_row("A2")], administrator)
    run = read(
        salus_upload(
            [
                salus_row("A1", Last_Scan="20 December 2026", Recommended_Version="fixed in 3.0.3"),
                salus_row("A2", Last_Scan="20 December 2026"),
            ]
        ),
        administrator,
        kind="salus",
    )
    assert (run.summary["updated"], run.summary["unchanged"]) == (1, 1)
    assert run.rows.get(action=RowAction.UPDATED).changes == {
        "fixed_version": ["fixed in 3.0.2", "fixed in 3.0.3"]
    }
    apply(run, administrator)
    assert finding("A1").fixed_version == "fixed in 3.0.3"
    assert finding("A2").last_seen == date(2026, 12, 20)
    assert finding("A2").last_import == run


def test_salus_contacts_follow_salus_until_edited_in_herald(administrator):
    import_salus([salus_row("A1")], administrator)
    app = Application.objects.get()
    later = "20 December 2026"
    import_salus(
        [salus_row("A1", Last_Scan=later, OMNI_Technical_Contact="new.tech@example.com")], administrator
    )
    assert set(app.contacts.filter(role=ContactRole.SUPPORT).values_list("email", flat=True)) == {
        "new.tech@example.com"
    }

    from apps.applications.services import set_contacts

    set_contacts(
        actor=administrator,
        application=app,
        support_emails=["new.tech@example.com"],
        extra_emails=["also@example.com"],
    )
    run = read(
        salus_upload([salus_row("A1", Last_Scan="22 December 2026", OMNI_Technical_Contact="x@example.com")]),
        administrator,
        kind="salus",
    )
    assert run.summary["contact_differences"] == [
        {
            "app_id": "APP-1",
            "role": "Support team",
            "salus": ["x@example.com"],
            "herald": ["new.tech@example.com"],
        }
    ]
    apply(run, administrator)
    assert set(app.contacts.filter(role=ContactRole.SUPPORT).values_list("email", flat=True)) == {
        "new.tech@example.com"
    }


def test_existing_application_details_are_kept_and_blanks_filled(administrator):
    app = make_app("APP-1", "Herald name")
    make_contact(app, "mine@example.com", "other")
    import_salus([salus_row("A1")], administrator)
    app.refresh_from_db()
    assert (app.name, app.portfolio) == ("Herald name", "Operations")
    # Not edited in Herald (contacts_managed_in_herald is off), so Salus contacts are added beside it.
    assert set(app.contacts.values_list("email", flat=True)) >= {"mine@example.com", "tech@example.com"}


def test_salus_only_fills_a_missing_support_team(administrator):
    """The OMNI Technical contact used to be emailed only when there was no Support team. It still is."""
    app = make_app("APP-1")
    make_contact(app, "team@example.com", "support")
    import_salus([salus_row("A1")], administrator)
    assert set(app.contacts.filter(role=ContactRole.SUPPORT).values_list("email", flat=True)) == {
        "team@example.com"
    }
    app.contacts.filter(email="team@example.com").delete()
    import_salus([salus_row("A1", Last_Scan="20 December 2026")], administrator)
    assert set(app.contacts.filter(role=ContactRole.SUPPORT).values_list("email", flat=True)) == {
        "tech@example.com"
    }


def test_deleting_and_registering_an_app_again_moves_its_findings(administrator):
    import_salus([salus_row("A1")], administrator)
    delete_application(actor=administrator, application=Application.objects.get())
    assert finding("A1").application is None
    app = create_application(actor=administrator, app_id="app-1")
    assert finding("A1").application == app


def test_vulnerability_text_stored_once(administrator):
    import_salus([salus_row("A1"), salus_row("A2", Asset_ID="i-0002")], administrator)
    assert Vulnerability.objects.count() == 1
