import pytest
from django.urls import reverse

from apps.applications.models import CloudAccount

from .conftest import make_user, signed_in
from .factories import import_salus, make_contact, make_token, salus_row

pytestmark = pytest.mark.django_db


@pytest.fixture
def findings(administrator):
    import_salus(
        [
            salus_row("A1", Severity="Critical", SLO_Date="01 January 2020"),
            salus_row("A2", App_ID="APP-2", Package="=cmd|' /C calc'!A0"),
            salus_row("U1", App_ID="", Account_ID="999999999999", Asset_ID="i-9"),
        ],
        administrator,
    )


def body(client, url, **params):
    return client.get(url, params).content.decode()


def test_staff_see_all_and_the_unassigned(operation, findings):
    page = body(signed_in(operation), reverse("cloud_findings:list"))
    assert "3 open" in page
    assert "1 past SLO" in page
    unassigned = body(signed_in(operation), reverse("cloud_findings:list"), owner="unassigned")
    assert "/cloud-findings/U1/" in unassigned and "/cloud-findings/A1/" not in unassigned


def test_users_see_only_their_applications_findings(findings):
    from apps.applications.models import Application

    make_contact(Application.objects.get(app_id="APP-2"), "me@example.com")
    client = signed_in(make_user(email="me@example.com"))
    page = body(client, reverse("cloud_findings:list"))
    assert (
        "/cloud-findings/A2/" in page
        and "/cloud-findings/A1/" not in page
        and "/cloud-findings/U1/" not in page
    )
    assert client.get(reverse("cloud_findings:detail", args=["A1"])).status_code == 404
    assert client.get(reverse("cloud_findings:detail", args=["A2"])).status_code == 200
    csv_text = b"".join(client.get(reverse("cloud_findings:export")).streaming_content).decode()
    assert "A2" in csv_text and "A1" not in csv_text


def test_filters(operation, findings):
    client = signed_in(operation)
    page = body(client, reverse("cloud_findings:list"), severity="5")
    assert "/A1/" in page and "/A2/" not in page
    page = body(client, reverse("cloud_findings:list"), slo="overdue")
    assert "/A1/" in page and "/A2/" not in page
    page = body(client, reverse("cloud_findings:list"), app_id="app-2")
    assert "/A2/" in page and "/A1/" not in page
    page = body(client, reverse("cloud_findings:list"), q="CVE-2026-0001", status="all")
    assert page.count("/cloud-findings/A") == 2


def test_csv_export_is_formula_safe(operation, findings):
    response = signed_in(operation).get(reverse("cloud_findings:export"), {"app_id": "APP-2"})
    text = b"".join(response.streaming_content).decode()
    header, row = text.lstrip("﻿").splitlines()[:2]
    assert header.startswith("Alert ID,Status,Severity,CVE,App ID")
    assert row.startswith("A2,Open,High,CVE-2026-0001,APP-2")
    assert "'=cmd" in row


def test_detail_explains_ownership(operation, findings):
    page = body(signed_in(operation), reverse("cloud_findings:detail", args=["U1"]))
    assert "Unassigned" in page and "Give the account an App ID" in page
    page = body(signed_in(operation), reverse("cloud_findings:detail", args=["A1"]))
    assert "From the App ID on the Salus alert" in page
    assert "A &quot;quoted&quot; problem,<br>over two lines." in page


def test_application_and_account_pages_show_counts(operation, findings):
    page = body(signed_in(operation), reverse("applications:detail", args=["APP-1"]))
    assert "1 open" in page and "1 Critical" in page
    account = CloudAccount.objects.get(account_id="999999999999")
    page = body(signed_in(operation), reverse("cloud_accounts:detail", args=[account.pk]))
    assert "1 open" in page and "Example Org" in page


def test_salus_preview_page(administrator):
    from .factories import read, salus_upload

    import_salus([salus_row("A1"), salus_row("A2"), salus_row("C1", Severity="Critical")], administrator)
    run = read(salus_upload([salus_row("A1", Last_Scan="20 December 2026")]), administrator, kind="salus")
    client = signed_in(administrator)
    page = body(client, reverse("ingest:detail", args=[run.pk]))
    assert "Severities in this file:</strong> High" in page
    assert "1</strong> open finding of other severities" in page
    page = body(client, reverse("ingest:detail", args=[run.pk]), tab="remediated")
    assert "/cloud-findings/A2/" in page and "2026-12-20" in page


@pytest.fixture
def token(superadmin):
    return make_token(superadmin)


def api(client, path, token, **params):
    return client.get(f"/api/v1{path}", params, headers={"Authorization": f"Bearer {token}"})


def test_api_lists_filters_and_summarises(client, token, findings):
    data = api(client, "/cloud-findings", token).json()
    assert len(data["items"]) == 3 and data["has_more"] is False
    first = next(f for f in data["items"] if f["alert_id"] == "A1")
    assert (first["alert_id"], first["severity"], first["cve"], first["app_id"], first["app_id_from"]) == (
        "A1",
        "Critical",
        "CVE-2026-0001",
        "APP-1",
        "finding",
    )
    assert api(client, "/cloud-findings", token, owner="unassigned").json()["items"][0]["alert_id"] == "U1"
    summary = api(client, "/cloud-findings/summary", token, app_id="APP-1").json()
    assert summary["open"] == 1 and summary["past_slo"] == 1
    assert {"severity": "Critical", "open": 1} in summary["by_severity"]
    detail = api(client, "/cloud-findings/A2", token).json()
    assert detail["description"].startswith('A "quoted"') and detail["package"] == "=cmd|' /C calc'!A0"
    assert api(client, "/cloud-findings/NOPE", token).status_code == 404


def test_api_scopes_signed_in_users(findings):
    client = signed_in(make_user(email="nobody@example.com"))
    assert client.get("/api/v1/cloud-findings").json()["items"] == []
    assert client.get("/api/v1/cloud-findings/A1").status_code == 404
