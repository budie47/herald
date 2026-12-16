"""Phase 9: false positives and risk acceptances."""

from datetime import timedelta

import pytest
from django.core import mail
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.utils import timezone

from apps.core.models import AuditEvent
from apps.dashboard import services as dashboard_services
from apps.dashboard.selectors import dashboard
from apps.dispositions import services, tasks
from apps.dispositions.models import Action, Disposition, Kind, Scope, Status
from apps.findings.models import ServerFinding
from apps.findings.selectors import open_counts
from apps.notifications import services as notify
from apps.teams import services as team_services
from apps.teams.models import Op, ResolverTeam
from apps.webhooks import services as webhooks
from apps.webhooks.models import Delivery

from .conftest import make_user, queued, signed_in
from .factories import (
    cloud_finding,
    import_qualys,
    make_account,
    make_app,
    make_contact,
    make_server,
    make_token,
    qualys_host,
    qualys_row,
    server_finding,
)

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def reset_throttle():
    notify.Throttle.last = None
    yield
    notify.Throttle.last = None


@pytest.fixture
def owner():
    return make_user(email="owner@example.com")


@pytest.fixture
def estate(owner):
    """APP-1 (owner@example.com is its support contact) has srv-1 with QID 100 and 200; APP-2 has srv-2 with QID
    100; APP-1 also has two cloud findings of CVE-2026-0001."""
    app1, app2 = make_app("APP-1"), make_app("APP-2")
    make_contact(app1, "owner@example.com")
    h1 = qualys_host("Q1", server=make_server("srv-1", app1))
    h2 = qualys_host("Q2", server=make_server("srv-2", app2))
    account = make_account("111122223333", app=app1)
    return {
        "s100": server_finding(h1, qid=100, severity=5),
        "s200": server_finding(h1, qid=200),
        "s100b": server_finding(h2, qid=100),
        "c1": cloud_finding("A1", account, app1),
        "c2": cloud_finding("A2", account, app1, asset_id="i-2"),
        "h1": h1,
    }


def evidence(name="proof.png", content=b"\x89PNG data"):
    return SimpleUploadedFile(name, content, content_type="image/png")


def ask(user, findings, source="server", **fields):
    data = {
        "kind": Kind.FALSE_POSITIVE,
        "scope": Scope.FINDINGS,
        "reason": "backported",
        "explanation": "Vendor backported the fix.",
        "review_by": timezone.localdate() + timedelta(days=90),
        "evidence_link": "https://vendor.example.com/advisory",
        **fields,
    }
    rows = services.selection(user, source, [f.pk for f in findings])
    return services.create(actor=user, source=source, findings=rows, **data)


def reload(obj):
    obj.refresh_from_db()
    return obj


# Asking ----------------------------------------------------------------------------------------------------------


def test_owner_asks_from_the_findings_list(owner, estate):
    client = signed_in(owner)
    ids = [estate["s100"].pk, estate["s200"].pk]
    start = client.post(
        reverse("dispositions:new"),
        {"source": "server", "ids": ids, "start": "1", "next": "/server-findings/"},
    )
    assert start.status_code == 200 and "Only these 2 findings" in start.content.decode()
    response = client.post(
        reverse("dispositions:new"),
        {
            "source": "server",
            "ids": ids,
            "next": "/server-findings/",
            "kind": "false_positive",
            "scope": "findings",
            "reason": "not_installed",
            "explanation": "Agent removed in October.",
            "review_by": (timezone.localdate() + timedelta(days=30)).isoformat(),
            "evidence": [evidence(), SimpleUploadedFile("log.txt", b"uninstalled")],
        },
    )
    assert response.url == "/server-findings/"
    d = Disposition.objects.get()
    assert (d.status, d.kind, d.source, d.finding_count, d.app_ids, d.requested_by) == (
        Status.PENDING, Kind.FALSE_POSITIVE, "server", 2, ["APP-1"], owner,
    )  # fmt: skip
    assert set(d.server_findings.values_list("pk", flat=True)) == set(ids)
    assert d.evidence.count() == 2 and d.events.get().action == Action.REQUESTED
    assert reload(estate["s100"]).disposition is None  # nothing changes until approved
    assert AuditEvent.objects.filter(action="disposition.requested").exists()
    page = client.get(reverse("server_findings:list")).content.decode()
    assert "Waiting for approval" in page


@pytest.mark.parametrize(
    "fields, message",
    [
        ({"evidence_link": ""}, "needs proof"),
        ({"kind": Kind.RISK_ACCEPTED, "ritm": ""}, "exception RITM"),
        ({"review_by": timezone.localdate() + timedelta(days=181)}, "within the next 180 days"),
        ({"review_by": timezone.localdate()}, "within the next 180 days"),
        ({"explanation": "  "}, "Explain why"),
        ({"scope": Scope.EVERYWHERE}, "Choose what the request applies to"),
        ({"files": [SimpleUploadedFile("x.exe", b"MZ")], "evidence_link": ""}, "attach a screenshot"),
        ({"files": [evidence(f"{i}.png") for i in range(6)]}, "at most 5 files"),
    ],
)
def test_asking_needs_the_right_details(owner, estate, fields, message):
    with pytest.raises(ValidationError, match=message):
        ask(owner, [estate["s100"]], **fields)
    assert not Disposition.objects.exists()


def test_large_evidence_is_refused(owner, estate, monkeypatch):
    monkeypatch.setattr(services, "EVIDENCE_MAX_BYTES", 10)
    with pytest.raises(ValidationError, match="larger than"):
        ask(owner, [estate["s100"]], files=[evidence(content=b"x" * 11)])


def test_false_positive_needs_a_reason_on_the_form(owner, estate):
    response = signed_in(owner).post(
        reverse("dispositions:new"),
        {"source": "server", "ids": [estate["s100"].pk], "kind": "false_positive", "scope": "findings",
         "explanation": "x", "evidence_link": "https://x.example.com", "review_by": "2099-01-01"},
    )  # fmt: skip
    assert response.status_code == 400 and "Choose why the scanner is wrong" in response.content.decode()


def test_people_can_only_ask_about_findings_they_see(estate):
    stranger = make_user(email="nobody@example.com")
    with pytest.raises(ValidationError, match="can't see them"):
        services.selection(stranger, "server", [estate["s100"].pk])
    response = signed_in(stranger).post(
        reverse("dispositions:new"),
        {"source": "server", "ids": [estate["s100"].pk], "start": "1"},
        follow=True,
    )
    assert "can&#x27;t see them" in response.content.decode()


def test_closed_and_already_covered_findings_are_left_out(owner, administrator, estate):
    ServerFinding.objects.filter(pk=estate["s200"].pk).update(status="remediated")
    services.approve(actor=administrator, disposition=ask(owner, [estate["s100"]]))
    with pytest.raises(ValidationError, match="None of those findings"):
        services.selection(owner, "server", [estate["s100"].pk, estate["s200"].pk])


def test_scope_options(owner, administrator, estate):
    rows = services.selection(owner, "server", [estate["s100"].pk])
    options = {o["value"]: o for o in services.scope_options(owner, "server", rows)}
    assert (
        options[Scope.APP]["label"] == "QID 100 on every server of APP-1" and options[Scope.APP]["count"] == 1
    )
    assert options[Scope.EVERYWHERE]["count"] == 2 and not options[Scope.EVERYWHERE]["allowed"]
    assert "Administrators only" in options[Scope.EVERYWHERE]["note"]
    admin_rows = services.selection(administrator, "server", [estate["s100"].pk])
    assert {o["value"]: o for o in services.scope_options(administrator, "server", admin_rows)}[
        Scope.EVERYWHERE
    ]["allowed"]
    mixed = services.selection(owner, "server", [estate["s100"].pk, estate["s200"].pk])
    assert [o["value"] for o in services.scope_options(owner, "server", mixed)] == [Scope.FINDINGS]


# Deciding --------------------------------------------------------------------------------------------------------


def test_another_administrator_approves(
    owner, administrator, superadmin, estate, jobs, django_capture_on_commit_callbacks
):
    webhooks.create_webhook(
        actor=None, name="EoL", url="https://eol.example.com/h", events=["disposition.changed"]
    )
    own = ask(administrator, [estate["s200"]])
    with pytest.raises(ValidationError, match="Nobody approves their own"):
        services.approve(actor=administrator, disposition=own)
    d = ask(owner, [estate["s100"]])
    with pytest.raises(ValidationError, match="Another Administrator"):
        services.approve(actor=make_user("operation"), disposition=d)
    with django_capture_on_commit_callbacks(execute=True):
        response = signed_in(superadmin).post(
            reverse("dispositions:action", args=[d.pk, "approve"]), {"comment": "OK"}
        )
    assert response.url == reverse("dispositions:detail", args=[d.pk])
    d.refresh_from_db()
    assert (d.status, d.decided_by, d.active_count) == (Status.APPROVED, superadmin, 1)
    s100 = reload(estate["s100"])
    assert s100.disposition == d and s100.updated_at > timezone.now() - timedelta(minutes=1)
    counts = open_counts(
        ServerFinding.objects.filter(host__server__application__app_id="APP-1"), kind="server"
    )
    assert (counts["total"], counts["excluded"]) == (1, 1)
    assert queued(jobs, "email_requester") and queued(jobs, "refresh_dashboard")
    payload = Delivery.objects.get().payload["data"]
    assert (payload["id"], payload["action"], payload["status"], payload["active_count"]) == (
        d.pk,
        "approved",
        "approved",
        1,
    )
    assert AuditEvent.objects.filter(action="disposition.approved").exists()


def test_requester_gets_an_email(owner, administrator, estate, smtp):
    d = services.approve(actor=administrator, disposition=ask(owner, [estate["s100"]]), comment="Fine")
    tasks.email_requester(disposition_id=d.pk, action="approved", actor_id=administrator.pk, comment="Fine")
    message = mail.outbox[0]
    assert message.to == ["owner@example.com"]
    assert message.subject.startswith(f"[Herald] False positive #{d.pk} approved")
    assert "no longer count until" in message.body and "Comment: Fine" in message.body


def test_reject_needs_a_comment_and_withdraw_is_for_the_requester(owner, administrator, estate):
    d = ask(owner, [estate["s100"]])
    with pytest.raises(ValidationError, match="Say why"):
        services.reject(actor=administrator, disposition=d, comment="")
    with pytest.raises(ValidationError, match="Only the person who asked"):
        services.withdraw(actor=administrator, disposition=d)
    services.withdraw(actor=owner, disposition=d)
    assert reload(d).status == Status.WITHDRAWN and d.closed_at
    other = ask(owner, [estate["s100"]])
    services.reject(actor=administrator, disposition=other, comment="No proof")
    assert reload(other).status == Status.REJECTED
    with pytest.raises(ValidationError, match="already decided"):
        services.approve(actor=administrator, disposition=other)


def test_renew_and_revoke(owner, administrator, estate):
    d = services.approve(actor=administrator, disposition=ask(owner, [estate["s100"]]))
    later = timezone.localdate() + timedelta(days=150)
    with pytest.raises(ValidationError, match="within the next 180 days"):
        services.renew(
            actor=administrator, disposition=d, review_by=timezone.localdate() + timedelta(days=200)
        )
    services.renew(actor=administrator, disposition=d, review_by=later, comment="Still true")
    assert reload(d).review_by == later and d.events.filter(action=Action.RENEWED).exists()
    with pytest.raises(ValidationError, match="Say why"):
        services.revoke(actor=administrator, disposition=d, comment="")
    services.revoke(actor=administrator, disposition=d, comment="Agent is back")
    assert reload(d).status == Status.REVOKED and d.active_count == 0
    assert reload(estate["s100"]).disposition is None


def test_risk_accepted_with_ritm(owner, administrator, estate):
    d = ask(
        owner, [estate["c1"]], source="cloud", kind=Kind.RISK_ACCEPTED, ritm="RITM0012345", evidence_link=""
    )
    services.approve(actor=administrator, disposition=d)
    assert reload(estate["c1"]).disposition == d and d.reason == ""


# Wider scopes and keeping in line --------------------------------------------------------------------------------


def test_app_scope_covers_findings_found_later_on_that_app_only(owner, administrator, estate):
    d = services.approve(actor=administrator, disposition=ask(owner, [estate["s100"]], scope=Scope.APP))
    assert d.application.app_id == "APP-1" and d.key == "QID-100"
    later = server_finding(qualys_host("Q3", server=make_server("srv-3", d.application)), qid=100)
    other_app = server_finding(qualys_host("Q4", server=make_server("srv-4", make_app("APP-9"))), qid=100)
    assert services.sync("server") > 0
    assert reload(later).disposition == d and reload(other_app).disposition is None
    assert reload(d).active_count == 2


def test_everywhere_scope_is_for_administrators(administrator, superadmin, estate):
    d = ask(administrator, [estate["s100"]], scope=Scope.EVERYWHERE)
    services.approve(actor=superadmin, disposition=d)
    assert reload(estate["s100b"]).disposition == d and d.app_ids == ["APP-1", "APP-2"]


def test_review_date_passing_expires_it(
    owner, administrator, estate, jobs, django_capture_on_commit_callbacks
):
    d = services.approve(actor=administrator, disposition=ask(owner, [estate["s100"]]))
    Disposition.objects.filter(pk=d.pk).update(review_by=timezone.localdate() - timedelta(days=1))
    with django_capture_on_commit_callbacks(execute=True):
        services.sync_all()
    d.refresh_from_db()
    assert d.status == Status.EXPIRED and d.events.filter(action=Action.EXPIRED).exists()
    assert reload(estate["s100"]).disposition is None
    assert queued(jobs, "email_requester")


def test_a_finding_that_comes_back_counts_again(owner, administrator, estate):
    """Imports clear a reopened finding's disposition (see the next test); sync then notes it."""
    d = services.approve(actor=administrator, disposition=ask(owner, [estate["s100"], estate["s200"]]))
    ServerFinding.objects.filter(pk=estate["s100"].pk).update(
        disposition=None
    )  # what an import's reopen does
    services.sync("server")
    assert reload(d).active_count == 1 and d.events.filter(action=Action.CAME_BACK).exists()
    ServerFinding.objects.filter(pk=estate["s200"].pk).update(disposition=None)
    services.sync("server")
    assert reload(d).status == Status.CLEARED and d.events.filter(action=Action.CLEARED).exists()


def test_imports_clear_the_disposition_of_a_reopened_finding(owner, administrator):
    app = make_app("APP-1")
    make_contact(app, "owner@example.com")
    make_server("HOST-Q1", app)
    import_qualys([qualys_row("Q1", 100)], administrator)
    finding = ServerFinding.objects.get()
    d = services.approve(actor=administrator, disposition=ask(owner, [finding]))
    assert reload(finding).disposition == d
    later = (timezone.localtime() + timedelta(days=1)).strftime("%b %d, %Y %I:%M %p")
    import_qualys(
        [qualys_row("Q1", 100, Status="FIXED", Last_Detected=later, Last_Fixed=later)], administrator
    )
    assert reload(finding).status == "remediated" and finding.disposition == d
    again = (timezone.localtime() + timedelta(days=2)).strftime("%b %d, %Y %I:%M %p")
    import_qualys(
        [qualys_row("Q1", 100, Status="REOPENED", Last_Detected=again, Last_Reopened=again)], administrator
    )
    assert reload(finding).status == "open" and finding.disposition is None


# Counts and emails -----------------------------------------------------------------------------------------------


def test_dashboard_and_emails_leave_them_out(owner, administrator, estate, smtp):
    services.approve(actor=administrator, disposition=ask(owner, [estate["s100"]]))
    ask(owner, [estate["s200"]])  # waiting for approval: still counts
    dashboard_services.refresh()
    kpis = dashboard(administrator, "server")["kpis"]
    assert (kpis["open"], kpis["excluded"]) == (2, 1)
    batch = notify.queue(actor=administrator, source="server", app_ids=["APP-1"])
    notify.run_batch(batch.pk, sleep=lambda _: None)
    body = mail.outbox[0].body
    assert batch.items.get().open_count == 1
    assert "Not counted, approved in Herald: 1 false positive." in body
    assert "1 of the findings above is waiting for approval" in body
    assert "QID 100" not in body and "QID 200" in body


def test_reminders_are_sent_once(owner, administrator, estate, smtp):
    d = services.approve(actor=administrator, disposition=ask(owner, [estate["s100"]]))
    assert tasks.send_reminders() == 0
    Disposition.objects.filter(pk=d.pk).update(review_by=timezone.localdate() + timedelta(days=10))
    assert tasks.send_reminders() == 1 and tasks.send_reminders() == 0
    assert "needs review" in mail.outbox[0].subject and d.events.filter(action=Action.REMINDED).exists()


# Pages -----------------------------------------------------------------------------------------------------------


def test_who_sees_which_requests(owner, administrator, estate):
    mine = ask(owner, [estate["s100"]])
    theirs = ask(administrator, [estate["s100b"]])
    member = signed_in(owner)
    page = member.get(reverse("dispositions:list"), {"tab": "pending"}).content.decode()
    assert f"#{mine.pk}" in page and f"#{theirs.pk}<" not in page
    assert member.get(reverse("dispositions:detail", args=[theirs.pk])).status_code == 404
    assert (
        signed_in(make_user("operation")).get(reverse("dispositions:detail", args=[theirs.pk])).status_code
        == 200
    )
    colleague = make_user(email="colleague@example.com")
    make_contact(estate["s100"].host.server.application, "colleague@example.com", role="owner")
    assert signed_in(colleague).get(reverse("dispositions:detail", args=[mine.pk])).status_code == 200


def test_resolver_team_members_see_their_teams_requests(owner, administrator, estate):
    team = ResolverTeam.objects.create(name="Agents", emails="agent@example.com")
    team_services.hand_over(
        actor=administrator, source="server", ids=[estate["s100b"].pk], team=team, reason="x"
    )
    agent = make_user(email="agent@example.com")
    d = ask(agent, [estate["s100b"]])
    assert d.team == team
    assert signed_in(agent).get(reverse("dispositions:detail", args=[d.pk])).status_code == 200


def test_detail_page_actions_and_menu_badge(owner, administrator, superadmin, estate):
    d = ask(owner, [estate["s100"]])
    admin_page = signed_in(superadmin).get(reverse("dispositions:detail", args=[d.pk])).content.decode()
    assert "Approve" in admin_page and "Reject" in admin_page
    assert 'title="Waiting for approval">1<' in admin_page
    own = signed_in(owner).get(reverse("dispositions:detail", args=[d.pk])).content.decode()
    assert "Withdraw" in own and "Approve" not in own
    reject = signed_in(superadmin).post(
        reverse("dispositions:action", args=[d.pk, "reject"]), {"comment": ""}, follow=True
    )
    assert "Say why" in reject.content.decode() and reload(d).status == Status.PENDING


def test_evidence_types_and_download_headers(owner, estate):
    with pytest.raises(ValidationError, match="attach a screenshot"):
        ask(owner, [estate["s100"]], files=[SimpleUploadedFile("page.html", b"<script>")], evidence_link="")
    d = ask(
        owner, [estate["s100"]], files=[evidence(), SimpleUploadedFile("out.txt", b"plain")], evidence_link=""
    )
    png, txt = d.evidence.order_by("id")
    client = signed_in(owner)
    response = client.get(reverse("dispositions:evidence", args=[png.pk]))
    assert response["Content-Type"] == "image/png" and response["Content-Disposition"].startswith("inline")
    assert (
        response["X-Content-Type-Options"] == "nosniff"
        and "default-src 'none'" in response["Content-Security-Policy"]
    )
    text = client.get(reverse("dispositions:evidence", args=[txt.pk]))
    assert text["Content-Type"] == "application/octet-stream" and text["Content-Disposition"].startswith(
        "attachment"
    )
    assert bytes(b"".join(text)) == b"plain"
    assert (
        signed_in(make_user(email="x@example.com"))
        .get(reverse("dispositions:evidence", args=[png.pk]))
        .status_code
        == 404
    )


def test_findings_list_filter_and_export(owner, administrator, estate):
    d = services.approve(actor=administrator, disposition=ask(owner, [estate["s100"]]))
    client = signed_in(administrator)

    def shown(value):
        page = client.get(reverse("server_findings:list"), {"disposition": value}).content.decode()
        return {k for k in ("s100", "s200", "s100b") if f"/server-findings/{estate[k].pk}/" in page}

    assert (
        shown("excluded") == {"s100"}
        and shown("false_positive") == {"s100"}
        and shown("counted") == {"s200", "s100b"}
    )
    detail = client.get(reverse("server_findings:detail", args=[estate["s100"].pk])).content.decode()
    assert f"False positive #{d.pk}" in detail
    csv_text = b"".join(client.get(reverse("dispositions:export")).streaming_content).decode()
    assert "QID-100" in csv_text and "srv-1" in csv_text and "Vendor backported" in csv_text
    finding_csv = b"".join(client.get(reverse("server_findings:export")).streaming_content).decode()
    assert "Not counted" in finding_csv.splitlines()[0] and "False positive" in finding_csv
    app_page = client.get(reverse("applications:detail", args=["APP-1"])).content.decode()
    assert "1 not counted" in app_page


# API -------------------------------------------------------------------------------------------------------------


def test_api(client, owner, administrator, superadmin, estate):
    d = services.approve(actor=administrator, disposition=ask(owner, [estate["s100"]]))
    pending = ask(owner, [estate["s200"]])
    headers = {"Authorization": f"Bearer {make_token(superadmin)}"}
    items = client.get("/api/v1/server-findings", {"disposition": "excluded"}, headers=headers).json()[
        "items"
    ]
    assert [(i["qid"], i["disposition"]["id"], i["disposition"]["kind"]) for i in items] == [
        (100, d.pk, "false_positive")
    ]
    waiting = client.get("/api/v1/server-findings", {"disposition": "pending"}, headers=headers).json()[
        "items"
    ]
    assert [i["qid"] for i in waiting] == [200]
    summary = client.get("/api/v1/server-findings/summary", {"app_id": "APP-1"}, headers=headers).json()
    assert summary["open"] == 1
    listed = client.get("/api/v1/dispositions", headers=headers).json()["items"]
    assert {(row["id"], row["status"]) for row in listed} == {(d.pk, "approved"), (pending.pk, "pending")}
    assert client.get(f"/api/v1/dispositions/{d.pk}", headers=headers).json()["active_count"] == 1
    no_scope = {"Authorization": f"Bearer {make_token(superadmin, scopes=['servers:read'])}"}
    assert client.get("/api/v1/dispositions", headers=no_scope).status_code == 403
    stranger = signed_in(make_user(email="z@example.com"))
    assert stranger.get("/api/v1/dispositions").json()["items"] == []


def test_rule_preview_says_matches_for_one(administrator, estate):
    """Phase 8 QA copy note: "1 open finding matches"."""
    team = ResolverTeam.objects.create(name="Agents")
    response = signed_in(administrator).post(
        reverse("teams:rule_new"),
        {"source": "server", "name": "x", "team": team.pk, "field": ["qid"], "op": [Op.IS], "values": ["200"],
         "action": "preview"},
    )  # fmt: skip
    assert "<strong>1</strong> open finding matches" in response.content.decode()


@pytest.mark.parametrize(
    "change", ["assign_server", "assign_cloud_account", "match_host", "delete_application"]
)
def test_owner_changes_resync_wider_scopes_promptly(
    operation, administrator, estate, jobs, django_capture_on_commit_callbacks, change
):
    """Phase 9 QA BUG-1: an App ID change by hand ran the sync only at the next import or 03:15."""
    from apps.applications import services as app_services
    from apps.findings import services as finding_services
    from apps.findings.models import QualysHost
    from apps.inventory import services as server_services

    app = make_app("APP-X")
    jobs.jobs.clear()
    with django_capture_on_commit_callbacks(execute=True):
        if change == "assign_server":
            server_services.assign_server(actor=operation, server=make_server("loose"), app_id="APP-X")
        elif change == "assign_cloud_account":
            app_services.assign_cloud_account(actor=operation, account=make_account("999"), app_id="APP-X")
        elif change == "match_host":
            host = QualysHost.objects.create(qualys_id="QX", name="qx")
            finding_services.match_host(actor=operation, host=host, server_name="srv-1")
        else:
            app_services.delete_application(actor=administrator, application=app)
    assert queued(jobs, "sync_dispositions")


def test_moving_a_server_off_the_app_releases_an_app_wide_approval(owner, operation, administrator, estate):
    from apps.inventory import services as server_services

    server = make_server("srv-m")
    server_services.assign_server(actor=operation, server=server, app_id="APP-1")
    moving = server_finding(qualys_host("QM", server=server), qid=100)
    d = services.approve(actor=administrator, disposition=ask(owner, [estate["s100"]], scope=Scope.APP))
    assert reload(moving).disposition == d
    server_services.assign_server(actor=operation, server=server, app_id="APP-2")
    services.sync("server")  # what the queued job runs
    assert reload(moving).disposition is None and reload(estate["s100"]).disposition == d
