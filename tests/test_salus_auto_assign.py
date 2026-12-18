"""A Salus import gives a cloud account the App ID all its open alerts agree on."""

import pytest
from django.urls import reverse

from apps.applications.models import CloudAccount
from apps.applications.services import assign_cloud_account
from apps.core.models import AuditEvent, SiteSettings
from apps.findings.models import AppSource, CloudFinding, FindingStatus

from .conftest import signed_in
from .factories import apply, import_salus, make_app, read, salus_row, salus_upload

pytestmark = pytest.mark.django_db

ACCOUNT = "aws:111122223333"


def tagged(n, app_id="APP-1", prefix="A", **overrides):
    return [salus_row(f"{prefix}{i}", App_ID=app_id, **overrides) for i in range(1, n + 1)]


def account():
    return CloudAccount.objects.select_related("application", "assigned_import").get()


def settings(**fields):
    site = SiteSettings.load()
    for name, value in fields.items():
        setattr(site, name, value)
    site.save()


def test_an_account_whose_alerts_all_agree_is_assigned_and_its_untagged_findings_follow(administrator):
    run = read(salus_upload([*tagged(3), salus_row("U1", App_ID="")]), administrator, kind="salus")
    assert run.summary["auto_assigned"] == [
        {"account": ACCOUNT, "name": "svc-prd", "app_id": "APP-1", "alerts": 3}
    ]
    assert run.summary["auto_assigned_count"] == 1
    assert run.summary["unassigned_new"] == 0  # U1 will follow the account
    assert (
        "Will assign"
        in signed_in(administrator).get(reverse("ingest:detail", args=[run.pk])).content.decode()
    )

    run = apply(run, administrator)
    a = account()
    assert a.application.app_id == "APP-1"
    assert (a.assigned_by, a.assigned_import, a.assigned_at is not None) == (None, run, True)
    u1 = CloudFinding.objects.get(alert_id="U1")
    assert (u1.application, u1.app_source) == (a.application, AppSource.ACCOUNT)
    assert CloudFinding.objects.get(alert_id="A1").app_source == AppSource.FINDING
    assert run.summary["auto_assigned_count"] == 1
    assert run.summary["auto_assigned"][0]["pk"] == a.pk

    event = AuditEvent.objects.get(action="cloud_account.assigned")
    assert (event.actor, event.actor_label, event.target_id) == (None, f"Salus import {run.pk}", str(a.pk))
    assert event.details == {"app_id": [None, "APP-1"], "findings": 1, "import_id": run.pk, "alerts": 3}
    assert AuditEvent.objects.get(action="import.applied").details["auto_assigned_count"] == 1


def test_app_ids_written_differently_still_agree(administrator):
    import_salus([*tagged(2), salus_row("A3", App_ID="app-1")], administrator)
    assert account().application.app_id == "APP-1"


def test_mixed_app_ids_stay_manual(administrator):
    run = read(salus_upload([*tagged(3), salus_row("B1", App_ID="APP-2")]), administrator, kind="salus")
    assert run.summary["auto_assigned_count"] == 0
    apply(run, administrator)
    assert account().application is None
    assert not AuditEvent.objects.filter(action="cloud_account.assigned").exists()


def test_too_few_alerts_stay_manual_until_the_minimum_is_lowered(administrator):
    import_salus(tagged(2), administrator)
    assert account().application is None
    settings(auto_assign_min_alerts=2)
    # The same two alerts, seen again: now enough.
    import_salus(tagged(2, Last_Scan="15 December 2026"), administrator)
    assert account().application.app_id == "APP-1"


def test_untagged_alerts_neither_count_nor_block(administrator):
    rows = [*tagged(2), *[salus_row(f"U{i}", App_ID="") for i in range(5)]]
    import_salus(rows, administrator)
    assert account().application is None


def test_herald_s_open_findings_count_with_the_file(administrator):
    import_salus(tagged(2), administrator)
    assert account().application is None
    # A newer scan of another asset adds a third alert with the same App ID.
    run = read(
        salus_upload([salus_row("C1", Asset_ID="i-0002", Last_Scan="15 December 2026")]),
        administrator,
        kind="salus",
    )
    assert run.summary["auto_assigned"][0]["alerts"] == 3
    apply(run, administrator)
    assert account().application.app_id == "APP-1"


def test_an_open_finding_for_another_app_id_blocks(administrator):
    import_salus([salus_row("B1", App_ID="APP-2")], administrator)
    run = read(
        salus_upload(tagged(3, Asset_ID="i-0002", Last_Scan="15 December 2026")), administrator, kind="salus"
    )
    assert run.summary["auto_assigned_count"] == 0
    apply(run, administrator)
    assert account().application is None


def test_a_remediated_finding_for_another_app_id_doesnt_block(administrator):
    """Only open alerts count: what was fixed says who owned the account before, not now."""
    import_salus([salus_row("B1", App_ID="APP-2")], administrator)
    # A newer scan of the same asset no longer lists B1, so this import closes it.
    run = read(salus_upload(tagged(3, Last_Scan="15 December 2026")), administrator, kind="salus")
    assert run.summary["remediated"] == 1
    assert run.summary["auto_assigned_count"] == 1
    apply(run, administrator)
    assert CloudFinding.objects.get(alert_id="B1").status == FindingStatus.REMEDIATED
    assert account().application.app_id == "APP-1"


def test_an_assigned_account_is_never_changed(administrator):
    import_salus([salus_row("U1", App_ID="")], administrator)
    other = make_app("APP-OTHER")
    assign_cloud_account(actor=administrator, account=account(), app_id="APP-OTHER")
    run = read(salus_upload(tagged(3, Asset_ID="i-0002")), administrator, kind="salus")
    assert run.summary["auto_assigned_count"] == 0
    apply(run, administrator)
    a = account()
    assert (a.application, a.assigned_by, a.assigned_import) == (other, administrator, None)


def test_an_account_someone_cleared_is_never_assigned_again(administrator):
    import_salus([salus_row("U1", App_ID="")], administrator)
    make_app("APP-OTHER")
    assign_cloud_account(actor=administrator, account=account(), app_id="APP-OTHER")
    assign_cloud_account(actor=administrator, account=account(), app_id="")
    run = read(salus_upload(tagged(3, Asset_ID="i-0002")), administrator, kind="salus")
    assert run.summary["auto_assigned_count"] == 0
    apply(run, administrator)
    assert account().application is None


def test_an_assignment_made_after_the_preview_wins(administrator):
    run = read(salus_upload([salus_row("U1", App_ID="")]), administrator, kind="salus")
    apply(run, administrator)
    run = read(salus_upload(tagged(3, Asset_ID="i-0002")), administrator, kind="salus")
    assert run.summary["auto_assigned_count"] == 1
    other = make_app("APP-OTHER")
    assign_cloud_account(actor=administrator, account=account(), app_id="APP-OTHER")
    run = apply(run, administrator)
    assert account().application == other
    assert run.summary["auto_assigned_count"] == 0


def test_turned_off_in_settings(administrator):
    settings(auto_assign_accounts=False)
    run = read(salus_upload(tagged(3)), administrator, kind="salus")
    assert run.summary["auto_assigned_count"] == 0
    page = signed_in(administrator).get(reverse("ingest:detail", args=[run.pk])).content.decode()
    assert "Assigning cloud accounts from Salus is off" in page
    apply(run, administrator)
    assert account().application is None


def test_settings_page_saves_the_switch_and_the_minimum(administrator):
    site = SiteSettings.load()
    assert (site.auto_assign_accounts, site.auto_assign_min_alerts) == (True, 3)
    form = {
        "slo_critical_days": 15,
        "slo_high_days": 30,
        "slo_medium_days": 90,
        "slo_low_days": 180,
        "not_seen_days": 90,
        "follow_up_overdue_days": 7,
        "show_handed_over": "on",
        "auto_assign_min_alerts": 5,
    }  # the switch left out: off
    client = signed_in(administrator)
    client.post(reverse("settings:policy"), form)
    site.refresh_from_db()
    assert (site.auto_assign_accounts, site.auto_assign_min_alerts) == (False, 5)
    response = client.post(reverse("settings:policy"), {**form, "auto_assign_min_alerts": 0})
    assert "Enter a number of alerts from 1 to 1000." in response.content.decode()


def test_account_page_says_an_import_assigned_it_and_people_can_still_change_it(operation, administrator):
    run = import_salus(tagged(3), administrator)
    a = account()
    client = signed_in(operation)
    page = client.get(reverse("cloud_accounts:detail", args=[a.pk])).content.decode()
    assert "assigned automatically by" in page and f"Salus import {run.pk}" in page
    assert "by Salus import" in client.get(reverse("cloud_accounts:list")).content.decode()

    make_app("APP-OTHER")
    client.post(reverse("cloud_accounts:assign", args=[a.pk]), {"app_id": "APP-OTHER"})
    a = account()
    assert (a.application.app_id, a.assigned_by, a.assigned_import) == ("APP-OTHER", operation, None)
    assert (
        "assigned automatically"
        not in client.get(reverse("cloud_accounts:detail", args=[a.pk])).content.decode()
    )

    client.post(reverse("cloud_accounts:assign", args=[a.pk]), {"app_id": ""})
    import_salus(tagged(3, Last_Scan="15 December 2026"), administrator)
    assert account().application is None  # cleared by a person: left alone
