from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from apps.applications.models import Application
from apps.core.models import AuditEvent, SiteSettings
from apps.dashboard import services
from apps.dashboard.models import FindingTotal, Refresh, WeeklyFlow
from apps.dashboard.selectors import dashboard
from apps.findings.models import ServerFinding

from .conftest import make_user, queued, signed_in
from .factories import (
    import_qualys,
    import_salus,
    make_app,
    make_contact,
    make_server,
    make_token,
    qualys_row,
    salus_row,
)

pytestmark = pytest.mark.django_db


def salus_day(days_ago):
    return (timezone.localdate() - timedelta(days=days_ago)).strftime("%d %B %Y")


def qualys_time(days_ago):
    return (timezone.localtime() - timedelta(days=days_ago)).strftime("%b %d, %Y %I:%M %p")


@pytest.fixture
def cloud(administrator):
    """APP-1: a Critical past its SLO, a High not seen for 100 days, an open and a fixed Medium. One alert without an
    App ID."""
    import_salus(
        [
            salus_row(
                "A1",
                Severity="Critical",
                SLO_Date=salus_day(2),
                Alert_Opened=salus_day(20),
                Last_Scan=salus_day(1),
            ),
            salus_row(
                "A2",
                Asset_ID="i-old",
                Severity="High",
                SLO_Date=salus_day(-30),
                Alert_Opened=salus_day(120),
                Last_Scan=salus_day(100),
            ),
            salus_row(
                "A3",
                Severity="Medium",
                SLO_Date=salus_day(-30),
                Alert_Opened=salus_day(20),
                Last_Scan=salus_day(1),
            ),
            salus_row(
                "A4",
                Account_ID="999988887777",
                App_ID="",
                Severity="High",
                SLO_Date=salus_day(-30),
                Alert_Opened=salus_day(3),
                Last_Scan=salus_day(1),
            ),
        ],
        administrator,
    )
    # The next scan of i-0001 no longer lists A3: remediated today. (A5 brings Medium into the file, so a missing
    # Medium can close.)
    import_salus(
        [
            salus_row(
                "A1",
                Severity="Critical",
                SLO_Date=salus_day(2),
                Alert_Opened=salus_day(20),
                Last_Scan=salus_day(0),
            ),
            salus_row(
                "A5",
                Asset_ID="i-0002",
                Severity="Medium",
                SLO_Date=salus_day(-30),
                Alert_Opened=salus_day(5),
                Last_Scan=salus_day(0),
            ),
        ],
        administrator,
    )


@pytest.fixture
def servers(administrator):
    """srv-a (APP-S): a Critical first seen 20 days ago (past the 15-day SLO) and known exploited, a Low, a fixed High.
    One host matches no CMDB server; srv-b has no App ID."""
    app = make_app("APP-S")
    make_server("srv-a", app, ip_addresses=["192.0.2.1"])
    make_server("srv-b", ip_addresses=["192.0.2.2"])
    import_qualys(
        [
            qualys_row(
                "1",
                100,
                Asset_Name="srv-a",
                Severity="5",
                First_Detected=qualys_time(20),
                Last_Detected=qualys_time(1),
                RTI="Cisa Known Exploited Vulns",
            ),
            qualys_row(
                "1",
                101,
                Asset_Name="srv-a",
                Severity="2",
                First_Detected=qualys_time(20),
                Last_Detected=qualys_time(1),
            ),
            qualys_row(
                "1",
                102,
                Asset_Name="srv-a",
                Severity="4",
                First_Detected=qualys_time(10),
                Last_Detected=qualys_time(1),
            ),
            qualys_row(
                "2",
                200,
                Asset_Name="srv-b",
                Asset_IPV4="192.0.2.2",
                Severity="4",
                First_Detected=qualys_time(5),
                Last_Detected=qualys_time(1),
            ),
            qualys_row(
                "3",
                300,
                Asset_Name="lost",
                Asset_IPV4="203.0.113.9",
                Severity="3",
                First_Detected=qualys_time(5),
                Last_Detected=qualys_time(95),
            ),
        ],
        administrator,
    )
    import_qualys(
        [
            qualys_row(
                "1",
                102,
                Asset_Name="srv-a",
                Severity="4",
                Status="FIXED",
                First_Detected=qualys_time(10),
                Last_Detected=qualys_time(1),
                Last_Fixed=qualys_time(0),
            )
        ],
        administrator,
    )


def test_cloud_totals(cloud):
    services.refresh()
    data = dashboard(None, "cloud")
    k = data["kpis"]
    assert (k["open"], k["critical_high"], k["overdue"], k["not_seen"], k["fixed_30d"], k["apps"]) == (
        4,
        3,
        1,
        1,
        1,
        1,
    )
    assert dict((s.label, n) for s, n in data["severities"]) == {
        "Critical": 1,
        "High": 2,
        "Medium": 1,
        "Low": 0,
        "Info": 0,
    }
    assert data["gaps"]["unassigned"]["open"] == 1 and data["gaps"]["unassigned"]["critical_high"] == 1
    [top] = data["top_apps"]
    assert (top["application__app_id"], top["total"], top["critical"], top["overdue"], top["not_seen"]) == (
        "APP-1",
        3,
        1,
        1,
        1,
    )
    assert len(data["weeks"]) == 13 and data["weeks"][0]["week"].weekday() == 0
    assert sum(w["found"] for w in data["weeks"]) == 4  # A2 was first seen 120 days ago, before the 13 weeks
    assert sum(w["fixed"] for w in data["weeks"]) == 1
    assert Refresh.load().day == timezone.localdate()


def test_server_totals_use_the_slo_policy(servers):
    services.refresh()
    k = dashboard(None, "server")["kpis"]
    assert (k["open"], k["critical_high"], k["overdue"], k["kev"], k["not_seen"], k["fixed_30d"]) == (
        4,
        2,
        1,
        1,
        1,
        1,
    )
    gaps = dashboard(None, "server")["gaps"]
    assert gaps["unmatched"]["open"] == 1 and gaps["no_app"]["open"] == 1

    site = SiteSettings.load()
    site.slo_low_days = 7
    site.slo_critical_days = 30
    site.save()
    services.refresh()
    assert dashboard(None, "server")["kpis"]["overdue"] == 1  # now the Low, not the Critical
    assert FindingTotal.objects.get(source="server", application__app_id="APP-S", severity=2).overdue == 1


def test_users_see_only_their_applications(cloud, servers):
    services.refresh()
    make_contact(Application.objects.get(app_id="APP-S"), "me@example.com")
    me = make_user(email="me@example.com")
    data = dashboard(me, "server")
    assert data["scoped"] and data["kpis"]["open"] == 2 and data["gaps"] == {}
    assert dashboard(me, "cloud")["kpis"]["open"] == 0
    page = signed_in(me).get(reverse("core:home"), {"source": "server"}).content.decode()
    assert (
        "Showing the applications where me@example.com is a contact" in page and "Reaching nobody" not in page
    )


def test_dashboard_page(operation, cloud, servers):
    services.refresh()
    client = signed_in(operation)
    page = client.get(reverse("core:home")).content.decode()
    assert "Open findings by severity" in page and "APP-1" in page and "Reaching nobody" in page
    assert "Week of" in page and "Show as a table" in page
    page = client.get(reverse("core:home"), {"source": "server"}).content.decode()
    assert "1 CISA known exploited" in page and "Qualys host not matched to CMDB" in page
    assert client.get(reverse("core:home"), {"source": "nonsense"}).status_code == 200


def test_empty_dashboard(operation):
    page = signed_in(operation).get(reverse("core:home")).content.decode()
    assert "Not counted yet" in page and "No open findings" in page


def test_changes_queue_one_refresh(administrator, jobs, django_capture_on_commit_callbacks):
    with django_capture_on_commit_callbacks(execute=True):
        import_salus([salus_row("A1")], administrator)
    with django_capture_on_commit_callbacks(execute=True):
        services.request_refresh()
        services.request_refresh()
    assert len(queued(jobs, "refresh_dashboard")) == 1


def test_policy_settings(administrator, jobs, django_capture_on_commit_callbacks):
    client = signed_in(administrator)
    assert client.get(reverse("settings:policy")).status_code == 200
    data = {
        "slo_critical_days": 7,
        "slo_high_days": 30,
        "slo_medium_days": 90,
        "slo_low_days": 180,
        "not_seen_days": 45,
        "follow_up_overdue_days": 7,
        "auto_assign_min_alerts": 3,
    }
    with django_capture_on_commit_callbacks(execute=True):
        response = client.post(reverse("settings:policy"), data, follow=True)
    assert "Findings policy saved" in response.content.decode()
    site = SiteSettings.load()
    assert (site.slo_critical_days, site.not_seen_days) == (7, 45)
    event = AuditEvent.objects.get(action="settings.policy_updated")
    assert event.details["slo_critical_days"] == [15, 7]
    assert queued(jobs, "refresh_dashboard")
    response = client.post(reverse("settings:policy"), {**data, "slo_high_days": 0})
    assert "from 1 to 3650" in response.content.decode()
    assert (
        signed_in(make_user(email="op@example.com", role="operation"))
        .get(reverse("settings:policy"))
        .status_code
        == 403
    )


def test_new_day_recounts(cloud):
    assert services.refresh_if_new_day() is True
    assert services.refresh_if_new_day() is False
    Refresh.objects.update(day=timezone.localdate() - timedelta(days=1))
    assert services.refresh_if_new_day() is True


def test_refresh_replaces_old_rows(cloud):
    services.refresh()
    before = FindingTotal.objects.count(), WeeklyFlow.objects.count()
    services.refresh()
    assert (FindingTotal.objects.count(), WeeklyFlow.objects.count()) == before


def test_server_lists_filter_by_slo_and_not_seen(operation, servers):
    client = signed_in(operation)
    overdue = client.get(reverse("server_findings:list"), {"slo": "overdue"}).content.decode()
    critical = ServerFinding.objects.get(vulnerability__key="QID-100")
    assert reverse("server_findings:detail", args=[critical.pk]) in overdue
    assert (
        reverse("server_findings:detail", args=[ServerFinding.objects.get(vulnerability__key="QID-101").pk])
        not in overdue
    )
    not_seen = client.get(reverse("server_findings:list"), {"seen": "not_seen"}).content.decode()
    assert (
        reverse("server_findings:detail", args=[ServerFinding.objects.get(vulnerability__key="QID-300").pk])
        in not_seen
    )
    detail = client.get(reverse("server_findings:detail", args=[critical.pk])).content.decode()
    assert "SLO due" in detail and "Past SLO" in detail
    csv_text = b"".join(client.get(reverse("server_findings:export")).streaming_content).decode()
    assert "SLO due" in csv_text.splitlines()[0]


def test_cloud_list_not_seen_filter(operation, cloud):
    page = signed_in(operation).get(reverse("cloud_findings:list"), {"seen": "not_seen"}).content.decode()
    # Look for the finding links, not bare IDs: "A1" can turn up inside the page's random CSRF token.
    assert "/cloud-findings/A2/" in page and "/cloud-findings/A1/" not in page


def test_refresh_button(administrator, operation, jobs, django_capture_on_commit_callbacks):
    with django_capture_on_commit_callbacks(execute=True):
        response = signed_in(administrator).post(reverse("dashboard:refresh"), {"next": "/?source=server"})
    assert response.url == "/?source=server" and queued(jobs, "refresh_dashboard")
    assert signed_in(operation).post(reverse("dashboard:refresh")).status_code == 403


def test_api(client, superadmin, cloud, servers):
    services.refresh()
    token = make_token(superadmin)
    headers = {"Authorization": f"Bearer {token}"}
    data = client.get("/api/v1/dashboard", {"source": "server"}, headers=headers).json()
    assert (data["open"], data["past_slo"], data["known_exploited"]) == (4, 1, 1)
    assert data["without_app_id"] == {"unmatched": 1, "no_app": 1}
    assert data["top_applications"][0]["app_id"] == "APP-S" and len(data["weekly"]) == 13
    one = client.get("/api/v1/dashboard", {"source": "cloud", "app_id": "app-1"}, headers=headers).json()
    assert one["open"] == 3 and one["without_app_id"] == {}
    assert client.get("/api/v1/dashboard", {"source": "x"}, headers=headers).status_code == 422
