"""API v1 for the End of Life application: paging, incremental sync, look-ups by every ID, filters, query counts."""

from datetime import date, datetime, timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from apps.applications import services as app_services
from apps.applications.models import Application, CloudAccount
from apps.findings import services as finding_services
from apps.findings.models import CloudFinding, QualysHost, ServerFinding, Vulnerability
from apps.inventory import services as server_services
from apps.inventory.models import Server

from .conftest import make_user, signed_in
from .factories import (
    import_salus,
    make_account,
    make_app,
    make_contact,
    make_server,
    make_token,
    salus_row,
)

pytestmark = pytest.mark.django_db


@pytest.fixture
def token(superadmin):
    return make_token(superadmin)


@pytest.fixture
def api(client, token):
    def get(path, **params):
        return client.get(f"/api/v1{path}", params, headers={"Authorization": f"Bearer {token}"})

    return get


def cloud_finding(alert_id, account, app=None, **fields):
    vuln, _ = Vulnerability.objects.get_or_create(key=fields.pop("cve", "CVE-2026-0001"))
    defaults = dict(
        severity=4,
        asset_type="Host",
        asset_id=f"i-{alert_id}",
        first_seen=date(2026, 12, 1),
        last_seen=date(2026, 12, 14),
    )
    return CloudFinding.objects.create(
        alert_id=alert_id,
        account=account,
        vulnerability=vuln,
        application=app,
        app_source="finding" if app else "",
        **{**defaults, **fields},
    )


def qualys_host(qualys_id, server=None, **fields):
    return QualysHost.objects.create(
        qualys_id=qualys_id, name=fields.pop("name", f"QH-{qualys_id}"), server=server, **fields
    )


def server_finding(host, qid=100, **fields):
    vuln, _ = Vulnerability.objects.get_or_create(key=f"QID-{qid}", defaults={"title": f"Vuln {qid}"})
    now = timezone.now()
    return ServerFinding.objects.create(
        host=host,
        vulnerability=vuln,
        severity=fields.pop("severity", 4),
        detection_type="confirmed",
        first_seen=now - timedelta(days=3),
        last_seen=now,
        **fields,
    )


def all_pages(api, path, cursor="", **params):
    """Follow next_cursor to the end. Returns every item and the number of pages."""
    items, pages = [], 0
    while True:
        data = api(path, cursor=cursor, **params).json()
        items += data["items"]
        pages += 1
        if not data["has_more"]:
            assert data["next_cursor"] is None
            return items, pages
        cursor = data["next_cursor"]


# Paging ---------------------------------------------------------------------------------------------------------


def test_cursor_pages_return_every_row_once(api):
    for n in range(7):
        make_app(f"APP-{n}")
    items, pages = all_pages(api, "/applications", limit=3)
    assert [i["app_id"] for i in items] == [f"APP-{n}" for n in range(7)]
    assert pages == 3
    first = api("/applications", limit=3).json()
    assert first["has_more"] is True and len(first["items"]) == 3


def test_rows_added_while_paging_are_not_skipped_or_repeated(api):
    for n in range(4):
        make_app(f"APP-{n}")
    first = api("/applications", limit=2).json()
    Application.objects.filter(app_id="APP-0").delete()
    make_app("APP-NEW")
    rest, _ = all_pages(api, "/applications", limit=2, cursor=first["next_cursor"])
    assert [i["app_id"] for i in first["items"] + rest] == ["APP-0", "APP-1", "APP-2", "APP-3", "APP-NEW"]


@pytest.mark.parametrize("cursor", ["garbage", "e30", "eyJpZCI6ICJ4In0"])
def test_bad_cursor(api, cursor):
    response = api("/applications", cursor=cursor)
    assert response.status_code == 400 and response.json()["error"]["code"] == "invalid_cursor"


def test_cursor_must_match_updated_since(api):
    make_app("APP-1")
    make_app("APP-2")
    cursor = api("/applications", limit=1).json()["next_cursor"]
    response = api("/applications", limit=1, cursor=cursor, updated_since="2020-01-01T00:00:00Z")
    assert response.status_code == 400 and response.json()["error"]["code"] == "invalid_cursor"


def test_limit_bounds(api):
    assert api("/applications", limit=1000).status_code == 200
    assert api("/applications", limit=1001).status_code == 422
    assert api("/applications", limit=0).status_code == 422


# Incremental sync -----------------------------------------------------------------------------------------------


def test_updated_since_returns_changes_oldest_first(api):
    old, middle, new = make_app("APP-OLD"), make_app("APP-MID"), make_app("APP-NEW")
    base = timezone.now() - timedelta(days=10)
    Application.objects.filter(pk=old.pk).update(updated_at=base)
    Application.objects.filter(pk=new.pk).update(updated_at=base + timedelta(days=2))
    Application.objects.filter(pk=middle.pk).update(updated_at=base + timedelta(days=1))
    since = (base + timedelta(hours=1)).isoformat()
    items = api("/applications", updated_since=since).json()["items"]
    assert [i["app_id"] for i in items] == ["APP-MID", "APP-NEW"]
    # JSON times have millisecond precision; rounding down keeps `updated_since=<largest seen>` from skipping rows.
    sent = datetime.fromisoformat(items[0]["updated_at"])
    assert timedelta(0) <= base + timedelta(days=1) - sent < timedelta(milliseconds=1)


def test_updated_since_pages_through_rows_changed_at_the_same_time(api):
    stamp = timezone.now() - timedelta(days=1)
    for n in range(5):
        make_app(f"APP-{n}")
    Application.objects.update(updated_at=stamp)
    items, pages = all_pages(api, "/applications", limit=2, updated_since=stamp.isoformat())
    assert sorted(i["app_id"] for i in items) == [f"APP-{n}" for n in range(5)] and pages == 3


def test_updated_since_without_offset_is_utc(api):
    make_app("APP-1")
    assert len(api("/applications", updated_since="2020-01-01T00:00:00").json()["items"]) == 1
    assert api("/applications", updated_since="not a date").status_code == 422


def _ago(model, **filters):
    model.objects.filter(**filters).update(updated_at=timezone.now() - timedelta(days=30))


def _since():
    return (timezone.now() - timedelta(days=1)).isoformat()


def test_cloud_account_assignment_marks_its_findings_changed(api, operation):
    account = make_account("111122223333")
    cloud_finding("A1", account)
    make_app("APP-1")
    _ago(CloudFinding)
    _ago(CloudAccount)
    app_services.assign_cloud_account(actor=operation, account=account, app_id="APP-1")
    findings = api("/cloud-findings", updated_since=_since()).json()["items"]
    assert [(f["alert_id"], f["app_id"]) for f in findings] == [("A1", "APP-1")]
    assert api("/cloud-accounts", updated_since=_since()).json()["items"][0]["app_id"] == "APP-1"


def test_salus_remediation_and_contacts_mark_rows_changed(api, administrator):
    import_salus([salus_row("A1"), salus_row("A2", Asset_ID="i-0001", CVE_ID="CVE-2026-0002")], administrator)
    _ago(CloudFinding)
    _ago(Application)
    # A newer scan of the same asset without A2 remediates it; a new technical contact changes the application.
    import_salus(
        [salus_row("A1", Last_Scan="15 December 2026", OMNI_Technical_Contact="new@example.com")],
        administrator,
    )
    changed = api("/cloud-findings", status="all", updated_since=_since()).json()["items"]
    assert {(f["alert_id"], f["status"]) for f in changed} == {("A1", "open"), ("A2", "remediated")}
    apps = api("/applications", updated_since=_since()).json()["items"]
    assert [a["app_id"] for a in apps] == ["APP-1"]
    assert "new@example.com" in [c["email"] for c in apps[0]["contacts"]]


def test_server_owner_changes_mark_server_findings_changed(api, operation):
    server = make_server("srv-1")
    host = qualys_host("Q1", server=server, match_method="name")
    loose = qualys_host("Q2", name="lost-host")
    server_finding(host)
    server_finding(loose, qid=200)
    make_app("APP-1")
    _ago(ServerFinding)
    server_services.assign_server(actor=operation, server=server, app_id="APP-1")
    items = api("/server-findings", updated_since=_since()).json()["items"]
    assert [(f["qid"], f["app_id"]) for f in items] == [(100, "APP-1")]
    _ago(ServerFinding)
    finding_services.match_host(actor=operation, host=loose, server_name="srv-1")
    items = api("/server-findings", updated_since=_since()).json()["items"]
    assert [(f["qid"], f["server"]) for f in items] == [(200, "srv-1")]


def test_deleting_an_application_marks_what_it_owned_changed(api, administrator):
    app = make_app("APP-1")
    server = make_server("srv-1", app)
    server_finding(qualys_host("Q1", server=server))
    cloud_finding("A1", make_account("1", app=app), app)
    for model in (Server, ServerFinding, CloudFinding, CloudAccount):
        _ago(model)
    app_services.delete_application(actor=administrator, application=app)
    assert api("/servers", updated_since=_since()).json()["items"][0]["app_id"] is None
    assert api("/server-findings", updated_since=_since()).json()["items"][0]["app_id"] is None
    assert api("/cloud-findings", updated_since=_since()).json()["items"][0]["app_id"] is None
    assert api("/cloud-accounts", updated_since=_since()).json()["items"][0]["app_id"] is None


# Look-ups by every ID -------------------------------------------------------------------------------------------


@pytest.fixture
def estate():
    app = make_app("APP-1", "Portal")
    make_contact(app, "team@example.com")
    web = make_server(
        "WEB01", app, fqdn="web01.corp.example.com", ci_id="CI-100", os="Windows Server 2012 R2"
    )
    qualys_host("Q1", server=web, name="web01-scan", os="Windows 2012", match_method="manual")
    make_server("db01.corp.example.com", ci_id="CI-200")
    make_account("111122223333", app=app)
    make_account("aaaa-bbbb", provider="azure")
    return app


@pytest.mark.parametrize(
    "params, matched_by, server, account",
    [
        ({"app_id": "app-1"}, "app_id", None, None),
        ({"hostname": "web01"}, "hostname", "WEB01", None),
        ({"hostname": "WEB01.corp.example.com"}, "hostname", "WEB01", None),
        ({"hostname": "web01.other-domain.net"}, "hostname", "WEB01", None),
        ({"hostname": "web01-scan"}, "hostname", "WEB01", None),
        ({"ci_id": "ci-100"}, "ci_id", "WEB01", None),
        ({"account_id": "111122223333"}, "account_id", None, "111122223333"),
    ],
)
def test_lookup_finds_the_owner(api, estate, params, matched_by, server, account):
    data = api("/lookup", **params).json()
    assert data["matched_by"] == matched_by
    assert data["application"]["app_id"] == "APP-1"
    assert data["application"]["contacts"][0]["email"] == "team@example.com"
    assert (data["server"] or {}).get("name") == server
    assert (data["cloud_account"] or {}).get("account_id") == account


def test_lookup_of_things_without_an_owner(api, estate):
    by_host = api("/lookup", hostname="db01").json()
    assert by_host["server"]["name"] == "db01.corp.example.com" and by_host["application"] is None
    by_account = api("/lookup", account_id="aaaa-bbbb").json()
    assert by_account["cloud_account"]["provider"] == "azure" and by_account["application"] is None


@pytest.mark.parametrize(
    "params", [{"app_id": "NOPE"}, {"hostname": "nope"}, {"ci_id": "CI-9"}, {"account_id": "000000000000"}]
)
def test_lookup_not_found(api, estate, params):
    response = api("/lookup", **params)
    assert response.status_code == 404 and response.json()["error"]["code"] == "not_found"


@pytest.mark.parametrize("params", [{}, {"app_id": "APP-1", "hostname": "web01"}, {"hostname": "  "}])
def test_lookup_needs_exactly_one_id(api, estate, params):
    response = api("/lookup", **params)
    assert response.status_code == 400 and response.json()["error"]["code"] == "bad_request"


def test_ambiguous_lookups_list_the_candidates(api, estate):
    make_server("web02.east.example.com")
    make_server("web02.west.example.com")
    response = api("/lookup", hostname="web02")
    assert response.status_code == 409 and response.json()["error"]["code"] == "ambiguous"
    assert sorted(response.json()["error"]["details"]) == ["web02.east.example.com", "web02.west.example.com"]
    make_account("111122223333", provider="azure")
    assert api("/lookup", account_id="111122223333").status_code == 409
    assert (
        api("/lookup", account_id="111122223333", provider="aws").json()["application"]["app_id"] == "APP-1"
    )
    make_server("dup", ci_id="CI-100")
    assert api("/servers/by-ci-id/CI-100").status_code == 409


def test_resource_lookups(api, estate):
    server = api("/servers/web01.corp.example.com").json()
    assert server["name"] == "WEB01" and server["ci_id"] == "CI-100"
    assert server["qualys_hosts"] == [
        {
            "qualys_asset_id": "Q1",
            "name": "web01-scan",
            "ipv4": "",
            "operating_system": "Windows 2012",
            "last_seen": None,
        }
    ]
    assert "attributes" in server
    assert api("/servers/by-ci-id/ci-100").json()["name"] == "WEB01"
    assert api("/servers/nope").status_code == 404
    account = api("/cloud-accounts/111122223333").json()
    assert account["app_id"] == "APP-1" and account["provider"] == "aws"
    assert api("/cloud-accounts/aaaa-bbbb", provider="aws").status_code == 404
    contacts = api("/applications/app-1/contacts").json()
    assert contacts == [{"role": "support", "email": "team@example.com", "name": "", "source": "manual"}]
    detail = api("/applications/APP-1").json()
    assert detail["server_count"] == 1 and [a["account_id"] for a in detail["cloud_accounts"]] == [
        "111122223333"
    ]


def test_signed_in_users_look_up_only_their_applications(estate):
    make_app("APP-OTHER")
    client = signed_in(make_user(email="team@example.com"))
    assert client.get("/api/v1/lookup", {"hostname": "web01"}).json()["application"]["app_id"] == "APP-1"
    assert client.get("/api/v1/lookup", {"app_id": "APP-OTHER"}).status_code == 404
    assert client.get("/api/v1/lookup", {"hostname": "db01"}).status_code == 404
    assert client.get("/api/v1/lookup", {"account_id": "aaaa-bbbb"}).status_code == 404


# Filters --------------------------------------------------------------------------------------------------------


def test_server_filters(api, estate):
    make_server("web03", ip_addresses=["192.0.2.7"], os="Ubuntu", os_version="22.04")

    def names(**params):
        return [s["name"] for s in api("/servers", **params).json()["items"]]

    assert names(ci_id="ci-100") == ["WEB01"]
    assert names(hostname="web01.corp.example.com") == ["WEB01"]
    assert names(ip="192.0.2.7") == ["web03"]
    assert names(os="2012") == ["WEB01"]
    assert names(os_version="22.") == ["web03"]
    assert names(assigned="true") == ["WEB01"]
    assert names(assigned="false") == ["db01.corp.example.com", "web03"]
    assert names(app_id="app-1") == ["WEB01"]


def test_cloud_finding_filters(api, estate):
    aws = CloudAccount.objects.get(account_id="111122223333")
    azure = CloudAccount.objects.get(account_id="aaaa-bbbb")
    cloud_finding("A1", aws, estate, os="Ubuntu", os_end_of_life=date(2025, 4, 30), asset_id="i-old")
    cloud_finding("A2", aws, estate, os="Ubuntu", os_end_of_life=date(2029, 5, 31))
    cloud_finding("A3", azure, os="Debian")

    def ids(**params):
        return sorted(f["alert_id"] for f in api("/cloud-findings", **params).json()["items"])

    assert ids(eol_before="2026-12-16") == ["A1"]
    assert ids(os="ubuntu") == ["A1", "A2"]
    assert ids(asset_id="i-old") == ["A1"]
    assert ids(provider="azure") == ["A3"]
    assert ids(account="111122223333", severity="4") == ["A1", "A2"]
    assert ids(app_id="APP-1") == ["A1", "A2"]
    summary = api("/cloud-findings/summary", asset_id="i-old").json()
    assert summary["open"] == 1
    item = api("/cloud-findings", asset_id="i-old").json()["items"][0]
    assert item["os_end_of_life"] == "2025-04-30" and item["account_id"] == "111122223333"


def test_server_finding_filters(api, estate):
    web = Server.objects.get(name="WEB01")
    server_finding(QualysHost.objects.get(qualys_id="Q1"), qid=100, severity=5)
    server_finding(qualys_host("Q9", name="stray"), qid=101)

    def qids(**params):
        return sorted(f["qid"] for f in api("/server-findings", **params).json()["items"])

    assert qids(ci_id="CI-100") == [100]
    assert qids(hostname="web01.corp.example.com") == [100]
    assert qids(hostname="stray") == [101]
    assert qids(app_id="APP-1") == [100]
    assert qids(owner="unmatched") == [101]
    item = api("/server-findings", ci_id="CI-100").json()["items"][0]
    assert item["ci_id"] == web.ci_id and item["server"] == "WEB01" and item["app_id"] == "APP-1"
    summary = api("/server-findings/summary", hostname="web01").json()
    assert summary["open"] == 1 and summary["past_slo"] == 0
    assert {"severity": "Critical", "open": 1} in summary["by_severity"]


def test_status_all_includes_remediated(api, estate):
    aws = CloudAccount.objects.get(account_id="111122223333")
    cloud_finding("A1", aws, estate)
    cloud_finding("A2", aws, estate, status="remediated", remediated_on=date(2026, 12, 10))
    assert len(api("/cloud-findings").json()["items"]) == 1
    assert len(api("/cloud-findings", status="all").json()["items"]) == 2
    assert api("/cloud-findings", status="remediated").json()["items"][0]["remediated_on"] == "2026-12-10"


# Query counts ---------------------------------------------------------------------------------------------------


def _queries(api, path, **params):
    api(path, **params)  # warm up: the first call records the token's last use
    with CaptureQueriesContext(connection) as ctx:
        response = api(path, **params)
    assert response.status_code == 200, response.content
    return len(ctx.captured_queries)


def _grow_estate(n, offset):
    for i in range(offset, offset + n):
        app = make_app(f"APP-{i}")
        make_contact(app, f"team{i}@example.com")
        make_contact(app, f"owner{i}@example.com", role="owner")
        server = make_server(f"srv-{i}", app, ci_id=f"CI-{i}")
        host = qualys_host(f"Q{i}", server=server)
        qualys_host(f"QX{i}", server=server)
        server_finding(host, qid=1000 + i)
        account = make_account(f"{i:012d}", app=app)
        cloud_finding(f"A{i}", account, app, cve=f"CVE-2026-{i:04d}")


@pytest.mark.parametrize(
    "path, params",
    [
        ("/applications", {}),
        ("/servers", {}),
        ("/cloud-accounts", {}),
        ("/cloud-findings", {}),
        ("/server-findings", {}),
        ("/cloud-findings", {"updated_since": "2020-01-01T00:00:00Z"}),
        ("/server-findings", {"updated_since": "2020-01-01T00:00:00Z"}),
    ],
)
def test_lists_use_a_fixed_number_of_queries(api, path, params):
    _grow_estate(2, 0)
    few = _queries(api, path, **params)
    _grow_estate(8, 2)
    many = _queries(api, path, **params)
    assert len(api(path, **params).json()["items"]) == 10
    assert few == many, f"{path}: {few} queries for 2 rows, {many} for 10"
    assert many <= 5


def test_next_page_uses_a_fixed_number_of_queries(api):
    _grow_estate(6, 0)
    cursor = api("/cloud-findings", limit=2).json()["next_cursor"]
    assert _queries(api, "/cloud-findings", limit=2, cursor=cursor) == _queries(
        api, "/cloud-findings", limit=2
    )


@pytest.mark.parametrize(
    "path, params",
    [
        ("/applications/APP-1", {}),
        ("/servers/srv-1", {}),
        ("/lookup", {"hostname": "srv-1"}),
        ("/lookup", {"account_id": "000000000001"}),
    ],
)
def test_single_items_use_a_fixed_number_of_queries(api, path, params):
    _grow_estate(3, 0)
    assert _queries(api, path, **params) <= 6
