import pytest
from django.urls import reverse

from apps.api.models import ApiToken
from apps.findings.models import QualysHost, ServerFinding

from .conftest import make_user, signed_in
from .factories import import_qualys, make_app, make_contact, make_server, qualys_row

pytestmark = pytest.mark.django_db


@pytest.fixture
def findings(administrator):
    mine = make_app("APP-MINE")
    make_app("APP-OTHER")
    make_server("srv-mine", mine, ip_addresses=["192.0.2.1"])
    make_server("srv-other", make_app("APP-X"), ip_addresses=["192.0.2.2"])
    import_qualys(
        [
            qualys_row("1", 100, Asset_Name="srv-mine", Severity="5", RTI="Cisa Known Exploited Vulns"),
            qualys_row("2", 200, Asset_Name="srv-other", Results="@SUM(1+1)"),
            qualys_row("3", 300, Asset_Name="lost", Asset_IPV4="203.0.113.5"),
        ],
        administrator,
    )


def body(client, url, **params):
    return client.get(url, params).content.decode()


def detail_url(asset_id):
    return reverse("server_findings:detail", args=[ServerFinding.objects.get(host__qualys_id=asset_id).pk])


def test_staff_list_and_unmatched_warning(operation, findings):
    page = body(signed_in(operation), reverse("server_findings:list"))
    assert "3 open" in page and "1 Critical" in page
    assert "1 open finding is on Qualys hosts that aren't matched" in page
    page = body(signed_in(operation), reverse("server_findings:list"), owner="unmatched")
    assert detail_url("3") in page and detail_url("1") not in page
    page = body(signed_in(operation), reverse("server_findings:list"), kev="1")
    assert detail_url("1") in page and detail_url("2") not in page
    page = body(signed_in(operation), reverse("server_findings:list"), q="200")
    assert detail_url("2") in page and detail_url("1") not in page


def test_users_see_findings_on_their_applications_servers(findings):
    from apps.applications.models import Application

    make_contact(Application.objects.get(app_id="APP-MINE"), "me@example.com")
    client = signed_in(make_user(email="me@example.com"))
    page = body(client, reverse("server_findings:list"))
    assert detail_url("1") in page and detail_url("2") not in page and detail_url("3") not in page
    assert "Unmatched" not in page
    assert client.get(detail_url("2")).status_code == 404
    assert client.get(reverse("server_findings:hosts")).status_code == 403
    csv_text = b"".join(client.get(reverse("server_findings:export")).streaming_content).decode()
    assert "srv-mine" in csv_text and "srv-other" not in csv_text


def test_csv_export(operation, findings):
    response = signed_in(operation).get(reverse("server_findings:export"), {"server": "srv-other"})
    text = b"".join(response.streaming_content).decode().lstrip("﻿")
    header, row = text.splitlines()[:2]
    assert header.startswith("QID,Title,Status,Qualys status,Severity,Type,App ID,CMDB server")
    assert row.startswith("QID-200,Vulnerability 200,Open,ACTIVE,High,Confirmed,APP-X,srv-other")
    assert "'@SUM(1+1)" in row


def test_unmatched_queue_and_manual_match(operation, findings):
    client = signed_in(operation)
    page = body(client, reverse("server_findings:hosts"))
    assert "lost" in page and "No CMDB server has this name or IPv4." in page
    host = QualysHost.objects.get(qualys_id="3")
    response = client.post(
        reverse("server_findings:host_match", args=[host.pk]), {"server": "srv-mine"}, follow=True
    )
    assert "lost is now srv-mine." in response.content.decode()
    page = body(client, reverse("server_findings:hosts"))
    assert "Every Qualys host is matched" in page and "Matched by hand" in page
    response = client.post(
        reverse("server_findings:host_match", args=[host.pk]), {"server": "nope"}, follow=True
    )
    assert "nope isn&#x27;t a CMDB server in Herald." in response.content.decode()


def test_server_lookup(operation, findings):
    page = body(signed_in(operation), reverse("inventory:lookup"), server="srv-m")
    assert '<option value="srv-mine">192.0.2.1</option>' in page


def test_detail_server_and_application_pages(operation, findings):
    client = signed_in(operation)
    page = body(client, detail_url("1"))
    assert "CISA known exploited" in page and "srv-mine" in page and "Bad things." in page
    page = body(client, detail_url("3"))
    assert "Unmatched" in page and "Match it" in page
    from apps.inventory.models import Server

    page = body(client, reverse("inventory:detail", args=[Server.objects.get(name="srv-mine").pk]))
    assert "1 open" in page and "Vulnerability 100" in page
    page = body(client, reverse("applications:detail", args=["APP-MINE"]))
    assert "No open server findings" not in page and "1 Critical" in page


@pytest.fixture
def token(superadmin):
    return ApiToken.issue(name="EoL", created_by=superadmin)[1]


def api(client, path, token, **params):
    return client.get(f"/api/v1{path}", params, headers={"Authorization": f"Bearer {token}"})


def test_api(client, token, findings):
    data = api(client, "/server-findings", token).json()
    assert data["count"] == 3
    first = data["items"][0]
    assert (first["qid"], first["severity"], first["app_id"], first["server"], first["kev"]) == (
        100,
        "Critical",
        "APP-MINE",
        "srv-mine",
        True,
    )
    assert api(client, "/server-findings", token, owner="unmatched").json()["items"][0]["server"] is None
    assert api(client, "/server-findings", token, os="2022").json()["count"] == 3
    summary = api(client, "/server-findings/summary", token, app_id="APP-MINE").json()
    assert summary["open"] == 1
    detail = api(client, f"/server-findings/{first['id']}", token).json()
    assert detail["threat"] == "Bad things." and detail["solution"] == "Patch it."


def test_api_scopes_signed_in_users(findings):
    client = signed_in(make_user(email="nobody@example.com"))
    assert client.get("/api/v1/server-findings").json()["count"] == 0
