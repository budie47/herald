"""Phase 8: resolver teams, handing findings over, routing rules, team emails and who sees what."""

from datetime import timedelta

import pytest
from django.core import mail
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from apps.core.models import AuditEvent, SiteSettings
from apps.dashboard import services as dashboard_services
from apps.dashboard.selectors import dashboard
from apps.findings.models import CloudFinding, ServerFinding
from apps.notifications import selectors as notify_selectors
from apps.notifications import services as notify
from apps.notifications.models import FollowUp, FollowUpStatus, NotificationKind, NotificationStatus
from apps.teams import routing, services
from apps.teams.models import Op, ResolverTeam, RoutingRule, Source, TeamChange
from apps.webhooks import services as webhooks
from apps.webhooks.models import Delivery

from .conftest import make_user, queued, signed_in
from .factories import (
    cloud_finding,
    import_salus,
    make_account,
    make_app,
    make_contact,
    make_server,
    make_token,
    qualys_host,
    salus_row,
    server_finding,
)

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def reset_throttle():
    notify.Throttle.last = None
    yield
    notify.Throttle.last = None


@pytest.fixture
def agents():
    return ResolverTeam.objects.create(
        name="Security Agents",
        emails="agents@example.com, agents2@example.com",
        escalation_name="Agent Lead",
        escalation_email="lead@example.com",
        extra_emails="watch@example.com",
    )


@pytest.fixture
def network():
    return ResolverTeam.objects.create(name="Network", emails="net@example.com")


@pytest.fixture
def estate():
    """APP-1 owns srv-1 (Windows, prod) with QIDs 100 (port 443/TCP) and 200, and a cloud account with two CVEs.
    APP-2 owns srv-2 with QID 100."""
    app1, app2 = make_app("APP-1"), make_app("APP-2")
    make_contact(app1, "app1@example.com")
    make_contact(app2, "app2@example.com")
    srv1 = make_server("srv-1", app1, environment="Production", os="Windows Server 2019")
    srv2 = make_server("srv-2", app2, environment="Test", os="Ubuntu")
    h1, h2 = qualys_host("Q1", server=srv1, os="Windows 2019"), qualys_host("Q2", server=srv2, os="Ubuntu 22")
    account = make_account("111122223333", app=app1, name="prod-account")
    return {
        "s100": server_finding(h1, qid=100, severity=5, ports="443/TCP, 3389/TCP"),
        "s200": server_finding(h1, qid=200),
        "s100b": server_finding(h2, qid=100),
        "c1": cloud_finding("A1", account, app1, cve="CVE-2026-0001", package="openssl"),
        "c2": cloud_finding("A2", account, app1, cve="CVE-2026-0002", package="curl", cluster="kube-system"),
        "apps": (app1, app2),
    }


def reload(finding):
    finding.refresh_from_db()
    return finding


def rule(name, team, source=Source.SERVER, conditions=None, **fields):
    conditions = conditions or [{"field": "qid", "op": Op.IS, "values": ["100"]}]
    return services.save_rule(
        actor=None, name=name, source=source, conditions=conditions, team=team, **fields
    )


# Team pages ------------------------------------------------------------------------------------------------------


def test_administrators_manage_teams(administrator, operation):
    admin = signed_in(administrator)
    response = admin.post(
        reverse("teams:new"),
        {
            "name": "Security Agents",
            "emails": "A@Example.com; b@example.com",
            "escalation_email": "lead@example.com",
        },
    )
    team = ResolverTeam.objects.get()
    assert response.url == reverse("teams:detail", args=[team.pk])
    assert team.emails == "a@example.com, b@example.com" and team.created_by == administrator
    bad = admin.post(reverse("teams:edit", args=[team.pk]), {"name": "X", "emails": "not-an-email"})
    assert bad.status_code == 400 and "isn&#x27;t an email address" in bad.content.decode()
    assert signed_in(operation).get(reverse("teams:new")).status_code == 403
    assert signed_in(operation).get(reverse("teams:detail", args=[team.pk])).status_code == 200
    assert {"team.created"} <= set(AuditEvent.objects.values_list("action", flat=True))


def test_team_form_has_details_and_notification_contacts(administrator, agents):
    client = signed_in(administrator)
    page = client.get(reverse("teams:new")).content.decode()
    details, contacts = page.index("Team details"), page.index("Notification contacts")
    assert details < page.index('name="name"') < page.index('name="description"') < contacts
    for label in ("Team email", "Escalation contact name", "Escalation contact email", "Also notify"):
        assert contacts < page.index(label)
    response = client.post(
        reverse("teams:new"),
        {
            "name": " Network ",
            "description": "Load balancers",
            "emails": "Net@Example.com",
            "escalation_name": " Nora Lim ",
            "escalation_email": "Nora@Example.com",
            "extra_emails": "noc@example.com\nSOC@example.com; noc@example.com",
        },
    )
    team = ResolverTeam.objects.get(name="Network")
    assert response.url == reverse("teams:detail", args=[team.pk])
    assert (team.emails, team.escalation_name, team.escalation_email, team.extra_emails) == (
        "net@example.com",
        "Nora Lim",
        "nora@example.com",
        "noc@example.com, soc@example.com",
    )
    # Names are unique ignoring capitals, when adding and when renaming.
    taken = client.post(reverse("teams:new"), {"name": "security agents"})
    assert (
        taken.status_code == 400
        and "There is already a team called Security Agents" in taken.content.decode()
    )
    renamed = client.post(reverse("teams:edit", args=[team.pk]), {"name": "SECURITY AGENTS"})
    assert renamed.status_code == 400
    # Changing only the capitals of its own name is fine.
    client.post(reverse("teams:edit", args=[team.pk]), {"name": "NETWORK", "emails": "net@example.com"})
    team.refresh_from_db()
    assert team.name == "NETWORK"
    with pytest.raises(ValidationError, match="already a team called"):
        services.create_team(actor=None, name="network ")


def test_team_page_and_list_show_the_contacts(administrator, agents, network):
    client = signed_in(administrator)
    page = client.get(reverse("teams:detail", args=[agents.pk])).content.decode()
    contacts = page[page.index('id="contacts"') :]
    assert contacts.index("Team email") < contacts.index("agents@example.com")
    assert "Escalation contact" in contacts and "Agent Lead" in contacts and "lead@example.com" in contacts
    assert "Also notify" in contacts and "watch@example.com" in contacts
    assert reverse("teams:edit", args=[agents.pk]) + "#contacts" in contacts
    mute = ResolverTeam.objects.create(name="Mute")
    page = client.get(reverse("teams:detail", args=[mute.pk])).content.decode()
    assert "No team email" in page and "No escalation contact email" in page

    listing = client.get(reverse("teams:list")).content.decode()
    assert "<th>Contacts</th>" in listing
    assert "Escalation: Agent Lead · lead@example.com" in listing and "Also notify: 1 email" in listing
    assert "No team email" in listing
    found = client.get(reverse("teams:list"), {"q": "agent lead"}).content.decode()
    assert "Security Agents" in found and "Network" not in found


def test_users_see_only_teams_they_are_on(agents, network):
    member = signed_in(make_user(email="watch@example.com"))
    page = member.get(reverse("teams:list")).content.decode()
    assert "Security Agents" in page and "Network" not in page
    assert member.get(reverse("teams:detail", args=[agents.pk])).status_code == 200
    assert member.get(reverse("teams:detail", args=[network.pk])).status_code == 404
    assert member.get(reverse("teams:rules")).status_code == 403


def test_team_page_summarises_its_findings(operation, agents, estate):
    services.hand_over(
        actor=operation,
        source="server",
        ids=[estate["s100"].pk, estate["s100b"].pk],
        team=agents,
        reason="Agent",
    )
    page = signed_in(operation).get(reverse("teams:detail", args=[agents.pk])).content.decode()
    assert "Across 2 applications" in page and "2 placed by hand" in page
    assert "APP-1" in page and "APP-2" in page and ">100<" in page


# Handing findings over -------------------------------------------------------------------------------------------


def test_hand_over_from_the_findings_list(operation, agents, estate):
    s100, s200 = estate["s100"], estate["s200"]
    ServerFinding.objects.update(updated_at=timezone.now() - timedelta(days=5))
    response = signed_in(operation).post(
        reverse("teams:hand_over"),
        {
            "source": "server",
            "ids": [s100.pk, s200.pk],
            "to": agents.pk,
            "reason": "Agents patch these",
            "next": "/server-findings/",
        },
    )
    assert response.url == "/server-findings/"
    for f in (reload(s100), reload(s200)):
        assert f.resolver_team == agents and f.team_locked and f.routing_rule is None
        assert f.updated_at > timezone.now() - timedelta(minutes=1)
    change = TeamChange.objects.get(finding_id=s100.pk)
    assert (change.app_id, change.label, change.new_team_name, change.reason, change.changed_by) == (
        "APP-1",
        "QID-100 on srv-1",
        "Security Agents",
        "Agents patch these",
        operation,
    )
    assert AuditEvent.objects.get(action="findings.handed_over").details["findings"] == 2


def test_hand_over_back_and_to_another_team(operation, agents, network, estate):
    s100 = estate["s100"]
    services.hand_over(actor=operation, source="server", ids=[s100.pk], team=agents, reason="a")
    services.hand_over(actor=operation, source="server", ids=[s100.pk], team=network, reason="b")
    assert services.hand_over(actor=operation, source="server", ids=[s100.pk], team=network, reason="c") == 0
    services.hand_over(actor=operation, source="server", ids=[s100.pk], team=None, reason="Ours after all")
    assert reload(s100).resolver_team is None and s100.team_locked
    history = list(
        TeamChange.objects.filter(finding_id=s100.pk)
        .order_by("id")
        .values_list("old_team_name", "new_team_name")
    )
    assert history == [("", "Security Agents"), ("Security Agents", "Network"), ("Network", "")]


@pytest.mark.parametrize(
    "post, message",
    [
        ({"to": "TEAM", "reason": ""}, "Give a reason"),
        ({"to": "TEAM", "reason": "x", "ids": []}, "Tick at least one finding"),
        ({"to": "", "reason": "x"}, "Choose a team"),
    ],
)
def test_hand_over_needs_a_reason_findings_and_a_choice(operation, agents, estate, post, message):
    data = {"source": "server", "ids": [estate["s100"].pk], **post}
    data["to"] = str(agents.pk) if data["to"] == "TEAM" else data["to"]
    response = signed_in(operation).post(reverse("teams:hand_over"), data, follow=True)
    assert message in response.content.decode()
    assert reload(estate["s100"]).resolver_team is None


def test_at_most_500_at_a_time(operation, agents):
    with pytest.raises(Exception, match="at most 500"):
        services.hand_over(actor=operation, source="server", ids=list(range(1, 502)), team=agents, reason="x")


def test_users_cannot_hand_over(plain_user, agents, estate):
    response = signed_in(plain_user).post(
        reverse("teams:hand_over"),
        {"source": "server", "ids": [estate["s100"].pk], "to": agents.pk, "reason": "x"},
    )
    assert response.status_code == 403


def test_hand_over_raises_a_webhook_event(operation, agents, estate):
    webhooks.create_webhook(
        actor=None, name="EoL", url="https://eol.example.com/h", events=["ownership.changed"]
    )
    services.hand_over(actor=operation, source="cloud", ids=[estate["c1"].pk], team=agents, reason="x")
    data = Delivery.objects.get().payload["data"]
    assert data == {
        "object": "findings",
        "source": "cloud",
        "findings": [estate["c1"].pk],
        "team": "Security Agents",
    }


def test_make_a_rule_from_a_hand_over(operation, administrator, agents, estate):
    response = signed_in(administrator).post(
        reverse("teams:hand_over"),
        {
            "source": "server",
            "ids": [estate["s100"].pk, estate["s200"].pk],
            "to": agents.pk,
            "reason": "x",
            "make_rule": "on",
        },
    )
    assert response.url.startswith(reverse("teams:rule_new"))
    page = signed_in(administrator).get(response.url).content.decode()
    assert "100\n200" in page and f'value="{agents.pk}" selected' in page


# Routing rules ---------------------------------------------------------------------------------------------------


def test_a_rule_hands_matching_findings_over_with_history(agents, estate):
    r = rule("Agent QIDs", agents)
    assert routing.apply(Source.SERVER) == 2
    assert reload(estate["s100"]).resolver_team == agents and estate["s100"].routing_rule == r
    assert not estate["s100"].team_locked
    assert reload(estate["s200"]).resolver_team is None
    change = TeamChange.objects.get(finding_id=estate["s100"].pk)
    assert change.rule_name == "Agent QIDs" and change.reason == "Routing rule: Agent QIDs"
    assert routing.apply(Source.SERVER) == 0  # nothing left to move


def test_first_matching_rule_wins_and_moving_rules_changes_that(agents, network, estate):
    first = rule(
        "Everything on srv-1", network, conditions=[{"field": "server", "op": Op.IS, "values": ["SRV-1"]}]
    )
    second = rule("QID 100", agents)
    routing.apply(Source.SERVER)
    assert reload(estate["s100"]).resolver_team == network and reload(estate["s100b"]).resolver_team == agents
    services.move_rule(actor=None, rule=second, step=-1)
    assert list(RoutingRule.objects.values_list("name", flat=True)) == ["QID 100", "Everything on srv-1"]
    routing.apply(Source.SERVER)
    assert reload(estate["s100"]).resolver_team == agents and reload(estate["s200"]).resolver_team == network
    assert first.pk


def test_rules_never_move_what_a_person_placed(operation, agents, network, estate):
    services.hand_over(actor=operation, source="server", ids=[estate["s100"].pk], team=network, reason="Ours")
    rule("QID 100", agents)
    routing.apply(Source.SERVER)
    assert reload(estate["s100"]).resolver_team == network
    assert reload(estate["s100b"]).resolver_team == agents
    # "Let the routing rules decide" unlocks it.
    services.follow_rules(actor=operation, source="server", ids=[estate["s100"].pk], reason="Rules know best")
    assert reload(estate["s100"]).resolver_team == agents and not estate["s100"].team_locked


@pytest.mark.parametrize("action", ["disable", "delete"])
def test_turning_off_or_deleting_a_rule_sends_findings_back(agents, estate, action):
    r = rule("QID 100", agents)
    routing.apply(Source.SERVER)
    if action == "disable":
        services.toggle_rule(actor=None, rule=r)
    else:
        services.delete_rule(actor=None, rule=r)
    routing.apply(Source.SERVER)
    assert reload(estate["s100"]).resolver_team is None
    assert TeamChange.objects.filter(finding_id=estate["s100"].pk, new_team_name="").exists()


@pytest.mark.parametrize(
    "condition, expected",
    [
        ({"field": "port", "op": Op.IS, "values": ["443"]}, {"s100"}),
        ({"field": "port", "op": Op.IS, "values": ["44"]}, set()),
        ({"field": "port", "op": Op.CONTAINS, "values": ["338"]}, {"s100"}),
        ({"field": "os", "op": Op.CONTAINS, "values": ["ubuntu"]}, {"s100b"}),
        ({"field": "environment", "op": Op.IS, "values": ["production"]}, {"s100", "s200"}),
        ({"field": "app_id", "op": Op.IS, "values": ["app-2"]}, {"s100b"}),
        ({"field": "title", "op": Op.CONTAINS, "values": ["vuln 2"]}, {"s200"}),
        ({"field": "qid", "op": Op.IS, "values": ["200", "999"]}, {"s200"}),
    ],
)
def test_server_conditions(agents, estate, condition, expected):
    rule("r", agents, conditions=[condition])
    routing.apply(Source.SERVER)
    handed = {k for k in ("s100", "s200", "s100b") if reload(estate[k]).resolver_team_id}
    assert handed == expected


@pytest.mark.parametrize(
    "conditions, expected",
    [
        ([{"field": "cve", "op": Op.IS, "values": ["cve-2026-0002"]}], {"c2"}),
        ([{"field": "account", "op": Op.IS, "values": ["prod-account"]}], {"c1", "c2"}),
        (
            [
                {"field": "provider", "op": Op.IS, "values": ["aws"]},
                {"field": "cluster", "op": Op.CONTAINS, "values": ["kube"]},
            ],
            {"c2"},
        ),
        ([{"field": "package", "op": Op.IS, "values": ["openssl", "zlib"]}], {"c1"}),
    ],
)
def test_cloud_conditions_all_must_match(agents, estate, conditions, expected):
    rule("r", agents, source=Source.CLOUD, conditions=conditions)
    routing.apply(Source.CLOUD)
    assert {k for k in ("c1", "c2") if reload(estate[k]).resolver_team_id} == expected


def test_rules_run_in_the_worker_after_imports_and_rule_changes(
    administrator, agents, jobs, django_capture_on_commit_callbacks
):
    with django_capture_on_commit_callbacks(execute=True):
        rule(
            "CVE-1",
            agents,
            source=Source.CLOUD,
            conditions=[{"field": "cve", "op": Op.IS, "values": ["CVE-2026-0001"]}],
        )
    assert queued(jobs, "apply_routing_rules")
    jobs.jobs.clear()
    with django_capture_on_commit_callbacks(execute=True):
        import_salus([salus_row("A9", CVE_ID="CVE-2026-0001")], administrator)
    assert queued(jobs, "apply_routing_rules")
    from apps.teams.tasks import apply_routing_rules

    apply_routing_rules()
    assert CloudFinding.objects.get(alert_id="A9").resolver_team == agents


def test_preview_shows_what_would_move(operation, agents, network, estate):
    services.hand_over(actor=operation, source="server", ids=[estate["s100b"].pk], team=network, reason="x")
    rule("srv-1 first", network, conditions=[{"field": "server", "op": Op.IS, "values": ["srv-1"]}])
    result = routing.preview(Source.SERVER, [{"field": "qid", "op": Op.IS, "values": ["100", "200"]}], agents)
    assert (result["match"], result["apps"], result["manual"], result["earlier"]) == (3, 2, 1, 2)
    first = routing.preview(
        Source.SERVER, [{"field": "qid", "op": Op.IS, "values": ["100", "200"]}], agents, after="first"
    )
    assert (first["from_app"], first["earlier"]) == (2, 0)
    assert not TeamChange.objects.filter(new_team=agents).exists()


def test_rule_editor(administrator, agents, estate):
    admin = signed_in(administrator)
    base = {
        "source": "server",
        "name": "Agents",
        "team": agents.pk,
        "enabled": "on",
        "field": ["qid", ""],
        "op": ["in", "in"],
    }
    preview = admin.post(reverse("teams:rule_new"), {**base, "values": ["100", ""], "action": "preview"})
    assert preview.status_code == 200 and "<strong>2</strong> open findings match" in preview.content.decode()
    assert not RoutingRule.objects.exists()
    bad = admin.post(reverse("teams:rule_new"), {**base, "values": ["abc", ""], "action": "save"})
    assert bad.status_code == 400 and "QID values must be numbers" in bad.content.decode()
    empty = admin.post(
        reverse("teams:rule_new"), {**base, "field": ["", ""], "values": ["", ""], "action": "save"}
    )
    assert "Add at least one condition" in empty.content.decode()
    no_team = admin.post(
        reverse("teams:rule_new"), {**base, "team": "", "values": ["100", ""], "action": "save"}
    )
    assert "Choose the team" in no_team.content.decode()
    saved = admin.post(reverse("teams:rule_new"), {**base, "values": ["100\n100, 200", ""], "action": "save"})
    assert saved.url == reverse("teams:rules")
    r = RoutingRule.objects.get()
    assert r.conditions == [{"field": "qid", "op": "in", "values": ["100", "200"]}] and r.position == 1
    page = admin.get(reverse("teams:rules")).content.decode()
    assert "Agents" in page and "QID</strong> is one of 100, 200" in page
    assert signed_in(make_user("operation")).get(reverse("teams:rules")).status_code == 403
    assert AuditEvent.objects.filter(action="routing_rule.created").exists()


# Deleting a team -------------------------------------------------------------------------------------------------


def test_deleting_a_team_releases_its_findings_and_keeps_follow_ups(administrator, agents, estate, smtp):
    rule("QID 100", agents)
    routing.apply(Source.SERVER)
    notify.run_batch(
        notify.queue_team(actor=administrator, source="server", team=agents).pk, sleep=lambda _: None
    )
    follow_up = FollowUp.objects.get(team=agents)
    response = signed_in(administrator).post(reverse("teams:delete", args=[agents.pk]))
    assert response.url == reverse("teams:list")
    assert not ResolverTeam.objects.exists() and not RoutingRule.objects.exists()
    assert ServerFinding.objects.filter(resolver_team__isnull=False).count() == 0
    follow_up.refresh_from_db()
    assert (
        follow_up.status == FollowUpStatus.CLOSED
        and follow_up.team is None
        and follow_up.label == "Security Agents"
    )
    assert TeamChange.objects.filter(reason="Team Security Agents was deleted.").count() == 2


# Emails ----------------------------------------------------------------------------------------------------------


def test_application_email_leaves_out_handed_findings(administrator, operation, agents, estate, smtp):
    services.hand_over(actor=operation, source="server", ids=[estate["s100"].pk], team=agents, reason="x")
    batch = notify.queue(actor=administrator, source="server", app_ids=["APP-1"])
    notify.run_batch(batch.pk, sleep=lambda _: None)
    item = batch.items.get()
    assert item.status == NotificationStatus.SENT and item.open_count == 1
    message = mail.outbox[0]
    assert "Handled by other teams, not included: Security Agents 1." in message.body
    assert "QID 200" in message.body and "QID 100" not in message.body


def test_application_with_only_handed_findings_is_not_emailed(administrator, operation, agents, estate, smtp):
    services.hand_over(
        actor=operation, source="cloud", ids=[estate["c1"].pk, estate["c2"].pk], team=agents, reason="x"
    )
    batch = notify.queue(actor=administrator, source="cloud", app_ids=["APP-1"])
    notify.run_batch(batch.pk, sleep=lambda _: None)
    item = batch.items.get()
    assert item.status == NotificationStatus.SKIPPED and "own team" in item.reason
    dashboard_services.refresh()
    assert not [c for c in notify_selectors.candidates("cloud", "all") if c["app"].app_id == "APP-1"]


def test_team_email_follow_up_reminder_and_escalation(administrator, operation, agents, estate, smtp):
    smtp.copy_emails = "security.reports@example.com"
    smtp.save()
    services.hand_over(
        actor=operation, source="server", ids=[estate["s100"].pk, estate["s100b"].pk], team=agents, reason="x"
    )
    client = signed_in(administrator)
    response = client.post(
        reverse("teams:notify", args=[agents.pk]), {"source": "server", "remark": "Please patch"}
    )
    batch_id = int(response.url.rstrip("/").split("/")[-1])
    notify.run_batch(batch_id, sleep=lambda _: None)
    message = mail.outbox[0]
    assert message.to == ["agents@example.com", "agents2@example.com"] and message.cc == ["watch@example.com"]
    assert message.bcc == ["security.reports@example.com"]  # Settings > Email > copy every notification to
    assert message.subject.startswith("[Herald] Security Agents: 2 open server findings")
    assert "Hello Security Agents team" in message.body and "By application" in message.body
    assert "APP-1: 1" in message.body and "APP-2: 1" in message.body and "Please patch" in message.body
    assert message.attachments[0][0].startswith("Security_Agents_server_findings_")
    follow_up = FollowUp.objects.get(team=agents, source="server")
    assert follow_up.status == FollowUpStatus.WAITING and follow_up.label == "Security Agents"
    page = client.get(reverse("notifications:follow_up", args=[follow_up.pk])).content.decode()
    assert "resolver team" in page and "Escalate to the team's escalation contact" in page

    reminder = client.post(
        reverse("notifications:remind", args=[follow_up.pk]), {"source": "server", "remark": ""}
    )
    notify.run_batch(int(reminder.url.rstrip("/").split("/")[-1]), sleep=lambda _: None)
    assert mail.outbox[1].subject.startswith("[Herald] Reminder: Security Agents")
    escalation = client.post(reverse("notifications:escalate", args=[follow_up.pk]), {"remark": "No answer"})
    notify.run_batch(int(escalation.url.rstrip("/").split("/")[-1]), sleep=lambda _: None)
    assert mail.outbox[2].to == ["lead@example.com"] and "agents@example.com" in mail.outbox[2].cc
    assert "escalation contact" in mail.outbox[2].body
    follow_up.refresh_from_db()
    assert follow_up.status == FollowUpStatus.ESCALATED and follow_up.reminders == 1
    assert "Security Agents" in client.get(reverse("notifications:follow_ups")).content.decode()


def test_team_without_email_or_findings_is_skipped(administrator, network, smtp):
    no_email = ResolverTeam.objects.create(name="Mute")
    for team, reason in (
        (no_email, "has no team email"),
        (network, "has no open server findings handed to it"),
    ):
        batch = notify.queue_team(actor=administrator, source="server", team=team)
        notify.run_batch(batch.pk, sleep=lambda _: None)
        item = batch.items.get()
        assert item.status == NotificationStatus.SKIPPED and reason in item.reason
    with pytest.raises(Exception, match="Notify the team first"):
        notify.queue_team(actor=administrator, source="server", team=network, escalate=True)
    assert NotificationKind.ESCALATION


# Who sees what ---------------------------------------------------------------------------------------------------


def test_users_see_handed_findings_marked_unless_settings_say_otherwise(operation, agents, estate):
    services.hand_over(actor=operation, source="server", ids=[estate["s100"].pk], team=agents, reason="x")
    user = signed_in(make_user(email="app1@example.com"))
    page = user.get(reverse("server_findings:list")).content.decode()
    assert f"/server-findings/{estate['s100'].pk}/" in page and "Security Agents" in page
    assert 'name="to"' not in page  # Users can't hand over (they can tick, to ask for a false positive)
    site = SiteSettings.load()
    site.show_handed_over = False
    site.save()
    page = user.get(reverse("server_findings:list")).content.decode()
    assert (
        f"/server-findings/{estate['s100'].pk}/" not in page
        and f"/server-findings/{estate['s200'].pk}/" in page
    )
    assert user.get(reverse("server_findings:detail", args=[estate["s100"].pk])).status_code == 404
    assert len(user.get("/api/v1/server-findings").json()["items"]) == 1
    # Staff always see everything.
    assert (
        f"/server-findings/{estate['s100'].pk}/"
        in signed_in(operation).get(reverse("server_findings:list")).content.decode()
    )


def test_team_members_see_the_team_findings(operation, agents, estate):
    services.hand_over(actor=operation, source="server", ids=[estate["s100b"].pk], team=agents, reason="x")
    member = signed_in(make_user(email="agents2@example.com"))
    page = member.get(reverse("server_findings:list"), {"team": agents.pk}).content.decode()
    assert f"/server-findings/{estate['s100b'].pk}/" in page
    assert f"/server-findings/{estate['s200'].pk}/" not in page
    assert member.get(reverse("server_findings:detail", args=[estate["s100b"].pk])).status_code == 200


def test_dashboard_counts_handed_findings(operation, agents, estate):
    services.hand_over(actor=operation, source="server", ids=[estate["s100"].pk], team=agents, reason="x")
    dashboard_services.refresh()
    staff = dashboard(operation, "server")
    assert staff["kpis"]["open"] == 3 and staff["kpis"]["handed_over"] == 1
    user = make_user(email="app1@example.com")
    assert dashboard(user, "server")["kpis"]["open"] == 2
    site = SiteSettings.load()
    site.show_handed_over = False
    site.save()
    assert dashboard(user, "server")["kpis"]["open"] == 1


def test_list_filter_and_detail_history(operation, agents, estate):
    services.hand_over(
        actor=operation, source="cloud", ids=[estate["c2"].pk], team=agents, reason="Platform team"
    )
    client = signed_in(operation)

    def shown(team):
        page = client.get(reverse("cloud_findings:list"), {"team": team}).content.decode()
        return {a for a in ("A1", "A2") if f"/cloud-findings/{a}/" in page}

    assert (
        shown("app") == {"A1"}
        and shown("any") == {"A2"}
        and shown(str(agents.pk)) == {"A2"}
        and shown("") == {"A1", "A2"}
    )
    detail = client.get(reverse("cloud_findings:detail", args=["A2"])).content.decode()
    assert (
        "Who fixes it" in detail
        and "Platform team" in detail
        and "Application team → Security Agents" in detail
    )


def test_application_page_counts_handed_findings(operation, agents, estate):
    services.hand_over(actor=operation, source="server", ids=[estate["s100"].pk], team=agents, reason="x")
    page = signed_in(operation).get(reverse("applications:detail", args=["APP-1"])).content.decode()
    assert "Handled by other teams" in page and f"team={agents.pk}" in page


# API -------------------------------------------------------------------------------------------------------------


def test_api_shows_and_filters_by_team(client, superadmin, operation, agents, estate):
    services.hand_over(actor=operation, source="server", ids=[estate["s100"].pk], team=agents, reason="x")
    rule("QID 200", agents, conditions=[{"field": "qid", "op": Op.IS, "values": ["200"]}])
    routing.apply(Source.SERVER)
    headers = {"Authorization": f"Bearer {make_token(superadmin)}"}
    items = client.get("/api/v1/server-findings", {"team": agents.pk}, headers=headers).json()["items"]
    assert {(i["qid"], i["resolver_team"], i["team_placed_by"]) for i in items} == {
        (100, "Security Agents", "person"),
        (200, "Security Agents", "rule"),
    }
    app_team = client.get("/api/v1/server-findings", {"team": "app"}, headers=headers).json()["items"]
    assert [(i["qid"], i["resolver_team"]) for i in app_team] == [(100, None)]
    teams = client.get("/api/v1/resolver-teams", headers=headers).json()
    assert teams[0]["name"] == "Security Agents" and teams[0]["open_server"] == 2
    assert teams[0]["emails"] == ["agents@example.com", "agents2@example.com"]
    limited = {"Authorization": f"Bearer {make_token(superadmin, scopes=['applications:read'])}"}
    assert client.get("/api/v1/resolver-teams", headers=limited).json()[0]["emails"] is None


# Fixes from QA (docs/qa/03-resolver-teams.md) -----------------------------------------------------------------------

LONG_EMAIL = "a" * 60 + "@" + ".".join(["b" * 50] * 4) + ".com"  # a valid address, 268 characters


@pytest.mark.parametrize("field", ["emails", "escalation_email", "extra_emails"])
def test_every_team_email_is_capped_at_254_characters(administrator, field):
    response = signed_in(administrator).post(reverse("teams:new"), {"name": "Long", field: LONG_EMAIL})
    assert response.status_code == 400 and field in response.context["form"].errors
    assert not ResolverTeam.objects.exists()
    exactly = "a" * 64 + "@" + ".".join(["b" * 61] * 3) + ".com"  # 254 characters: still fine
    assert len(exactly) == 254
    response = signed_in(administrator).post(reverse("teams:new"), {"name": "Exact", field: exactly})
    assert response.status_code == 302


def test_team_list_is_alphabetical(administrator):
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    for name in ["Network Platform", "Cloud Platform", "No Contacts Yet", "DATABASE OPS", "Security Agents"]:
        ResolverTeam.objects.create(name=name)
    with CaptureQueriesContext(connection) as queries:
        response = signed_in(administrator).get(reverse("teams:list"))
    assert [t.name for t in response.context["teams"]] == [
        t.name for t in ResolverTeam.objects.order_by("name")
    ]
    # The list counts routing rules (GROUP BY), which drops the model's ordering unless the view orders again.
    listing = next(q["sql"] for q in queries.captured_queries if 'COUNT("teams_routingrule"' in q["sql"])
    assert 'ORDER BY "teams_resolverteam"."name"' in listing


def test_a_description_typed_in_a_browser_is_the_same_as_one_from_a_file(administrator):
    team = ResolverTeam.objects.create(name="Agents", description="Line 1\nLine 2")
    client = signed_in(administrator)
    client.post(reverse("teams:edit", args=[team.pk]), {"name": "Agents", "description": "Line 1\r\nLine 2"})
    assert not AuditEvent.objects.filter(action="team.updated").exists()
