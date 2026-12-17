"""The page layout: menu badges, the Cloud and Servers tabs, and what the redesigned pages add."""

from datetime import date
from html.parser import HTMLParser

import pytest
from django.urls import reverse

from apps.core.templatetags.herald import first_url, initials, where_label
from apps.findings.models import CloudFinding

from .conftest import signed_in
from .factories import cloud_finding, make_account, make_app, make_server, qualys_host, server_finding

pytestmark = pytest.mark.django_db


def test_menu_groups_cloud_and_servers_with_their_badges(operation):
    make_account("1")  # no App ID and no findings: nothing to fix
    cloud_finding("A-1", make_account("2"))  # no App ID anywhere: reaches nobody
    server_finding(qualys_host("Q-1"))  # host not matched to CMDB
    server_finding(qualys_host("Q-2", server=make_server("srv-noapp")), qid=101)
    page = signed_in(operation).get(reverse("applications:list")).content.decode()
    assert "bi-shield-check" in page and "bi-broadcast-pin" not in page
    assert 'title="Cloud accounts without an App ID whose open findings reach nobody">1<' in page
    assert ">2</span>" in page  # Servers: one unmatched host plus one server without an App ID
    assert f"{reverse('cloud_accounts:list')}?owner=needs" in page
    assert f"{reverse('inventory:list')}?owner=needs" in page


def test_users_get_no_fixing_badges(plain_user):
    cloud_finding("A-1", make_account("2"))
    page = signed_in(plain_user).get(reverse("applications:list")).content.decode()
    assert "nav-badge" not in page and "Accounts that need an App ID" not in page


def test_servers_that_need_an_app_id(operation):
    needs = make_server("srv-needs")
    server_finding(qualys_host("Q-1", server=needs))
    make_server("srv-quiet")  # no App ID, but nothing open on it
    page = signed_in(operation).get(reverse("inventory:list"), {"owner": "needs"}).content.decode()
    assert "srv-needs" in page and "srv-quiet" not in page
    assert "Servers without an App ID" in page and 'aria-current="page"' in page


def test_application_page_lists_its_open_findings(administrator):
    app = make_app("APP-1", "Payments")
    cloud_finding(
        "A-1", make_account("1"), app=app, cve="CVE-2026-1111", package="glibc", slo_date=date(2026, 1, 1)
    )
    server_finding(qualys_host("Q-1", server=make_server("srv-1", app=app)), qid=200)
    page = signed_in(administrator).get(reverse("applications:detail", args=["APP-1"])).content.decode()
    assert "CVE-2026-1111" in page and "glibc" in page and "Vuln 200" in page
    assert "Past SLO" in page and 'id="hand-over-cloud"' in page and 'id="hand-over-server"' in page


def test_account_page_suggests_the_app_id_its_findings_carry(operation):
    account = make_account("1")
    app = make_app("APP-1")
    cloud_finding("A-1", account, app=app)
    cloud_finding("A-2", account, app=app)
    page = signed_in(operation).get(reverse("cloud_accounts:detail", args=[account.pk])).content.decode()
    assert "All 2 open findings say" in page and 'value="APP-1"' in page
    assert "all 2 carry their own App ID" in page
    response = signed_in(operation).post(
        reverse("cloud_accounts:assign", args=[account.pk]), {"app_id": "APP-1"}
    )
    account.refresh_from_db()
    assert response.status_code == 302 and account.application == app


def test_account_page_says_when_findings_reach_nobody(operation):
    account = make_account("1")
    cloud_finding("A-1", account)
    page = signed_in(operation).get(reverse("cloud_accounts:detail", args=[account.pk])).content.decode()
    assert "1 open finding</strong> here has no App ID of its own" in page and "Use it" not in page


def test_server_finding_page_flags_a_retired_server(operation):
    server = make_server("srv-old", operational_status="Retired")
    finding = server_finding(qualys_host("Q-1", server=server))
    finding.vulnerability.solution = "See vendor (https://vendor.example/fix)."
    finding.vulnerability.save()
    page = signed_in(operation).get(reverse("server_findings:detail", args=[finding.pk])).content.decode()
    assert "CMDB says this server is retired" in page
    assert 'href="https://vendor.example/fix"' in page


def test_cloud_list_shows_filter_chips_that_remove_themselves(operation):
    cloud_finding("A-1", make_account("1"), severity=5)
    page = (
        signed_in(operation)
        .get(reverse("cloud_findings:list"), {"severity": "5", "slo": "overdue"})
        .content.decode()
    )
    assert "Filtered by" in page and ">Critical<" in page and "Past SLO<" in page
    assert '?slo=overdue" aria-label="Remove the filter Critical"' in page


def test_applications_list_sorts_by_risk_and_filters_by_findings(operation):
    from apps.dashboard.services import refresh

    quiet = make_app("APP-A")
    risky = make_app("APP-Z")
    cloud_finding("A-1", make_account("1"), app=risky, severity=5)
    refresh()
    page = signed_in(operation).get(reverse("applications:list")).content.decode()
    assert page.index("APP-Z") < page.index("APP-A")
    page = signed_in(operation).get(reverse("applications:list"), {"findings": "open"}).content.decode()
    assert "APP-Z" in page and quiet.app_id not in page


def test_imports_preselect_the_kind_from_the_menu(administrator):
    page = signed_in(administrator).get(reverse("ingest:list"), {"kind": "qualys"}).content.decode()
    assert 'value="qualys" checked' in page and 'value="cmdb" checked' not in page


def test_layout_filters():
    assert first_url("Refer to Notepad++.(https://notepad-plus-plus.org/downloads/)") == (
        "https://notepad-plus-plus.org/downloads/"
    )
    assert first_url("No link here.") == ""
    assert initials("Ann Lee") == "AL" and initials("app.support@example.com") == "AS"
    finding = CloudFinding(
        image="registry.example.com/team/service:1.3",
        registry="registry.example.com",
        asset_type="Container Image",
    )
    assert where_label(finding) == "team/service:1.3"
    assert where_label(CloudFinding(asset_type="Serverless")) == "Serverless"


class _ModalAncestors(HTMLParser):
    """Collects, for every Bootstrap modal on a page, the classes of the elements it sits inside."""

    VOID = {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "source",
        "track",
        "wbr",
    }

    def __init__(self):
        super().__init__()
        self.stack, self.modals = [], {}

    def handle_starttag(self, tag, attrs):
        classes = (dict(attrs).get("class") or "").split()
        if "modal" in classes:
            self.modals[dict(attrs).get("id")] = {c for _, cls in self.stack for c in cls}
        if tag not in self.VOID:
            self.stack.append((tag, classes))

    def handle_endtag(self, tag):
        while self.stack:
            if self.stack.pop()[0] == tag:
                break


def test_finding_page_modals_are_outside_the_sticky_column(operation):
    """A modal inside a position: sticky element sits under Bootstrap's backdrop and freezes the page."""
    cloud = cloud_finding("A-1", make_account("1"))
    server = server_finding(qualys_host("Q-1"))
    client = signed_in(operation)
    for url in (
        reverse("cloud_findings:detail", args=[cloud.alert_id]),
        reverse("server_findings:detail", args=[server.pk]),
    ):
        parser = _ModalAncestors()
        parser.feed(client.get(url).content.decode())
        assert "who-fixes" in parser.modals, url
        assert all("side-sticky" not in ancestors for ancestors in parser.modals.values()), url
