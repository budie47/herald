"""Resolver teams: handing vulnerabilities to a team, the team's own email and follow-up, and the app email's counts."""
from django.core import mail
from django.test import TestCase, override_settings

from accounts.models import Role, User
from core.models import AppSettings
from servers.tests import cmdb, finish, load_cmdb, mfs, mfs_file

from . import followups, teams
from .models import (
    CONTAINERS, SERVERS, Application, FollowUp, Notification, ResolverTeam, SendItem, TeamAssignment, Vulnerability,
)
from .notify import NotificationNotAllowed
from .tests import csv_file, finish_import, row


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class TeamTestBase(TestCase):
    def setUp(self):
        Role.ensure_defaults()
        AppSettings.load()
        self.admin = User.objects.create_superuser("admin@example.com", "pw-Example-123")
        self.operation = User.objects.create_user("op@example.com", "pw-Example-123", role=Role.objects.get(key=Role.OPERATION))
        self.app1 = Application.objects.create(
            app_id="APP-1", support_emails="support1@example.com", owner_email="owner1@example.com",
        )
        self.app2 = Application.objects.create(app_id="APP-2", support_emails="support2@example.com")
        self.team = ResolverTeam.objects.create(
            name="Security Agents", support_emails="agents@example.com", owner_name="Lead",
            owner_email="lead@example.com", extra_emails="soc@example.com",
        )
        finish_import(self.admin, csv_file([
            row("A1", app="APP-1"), row("A2", app="APP-1"), row("A3", app="APP-1", asset="asset-2"),
            row("B1", app="APP-2"),
        ]))

    def vuln(self, alert):
        return Vulnerability.objects.get(alert_id=alert)

    def hand_over(self, *alerts, team=None, reason="Splunk agent"):
        ids = [self.vuln(a).pk for a in alerts]
        return teams.assign(CONTAINERS, ids, self.team if team is None else team, reason, self.admin)


class AssignTests(TeamTestBase):
    def test_assign_records_who_and_why(self):
        self.assertEqual(self.hand_over("A1", "B1"), 2)
        self.assertEqual(self.vuln("A1").resolver_team, self.team)
        change = TeamAssignment.objects.get(finding_id=self.vuln("A1").pk)
        self.assertEqual((change.module, change.app_id, change.new_team_name, change.old_team_name), (CONTAINERS, "APP-1", "Security Agents", ""))
        self.assertEqual((change.reason, change.changed_by), ("Splunk agent", self.admin))
        self.assertIn("A1", change.label)

    def test_assign_again_changes_nothing_and_back_to_app_is_logged(self):
        self.hand_over("A1")
        self.assertEqual(self.hand_over("A1"), 0)
        self.assertEqual(teams.assign(CONTAINERS, [self.vuln("A1").pk], None, "Not an agent issue", self.admin), 1)
        self.assertIsNone(self.vuln("A1").resolver_team)
        self.assertEqual(
            list(teams.history(CONTAINERS, self.vuln("A1").pk).values_list("new_team_name", flat=True)), ["", "Security Agents"]
        )

    def test_reason_and_selection_are_required(self):
        with self.assertRaises(ValueError):
            self.hand_over("A1", reason="  ")
        with self.assertRaises(ValueError):
            teams.assign(CONTAINERS, [], self.team, "why", self.admin)
        with self.assertRaises(ValueError):
            teams.assign(CONTAINERS, range(1, teams.MAX_REASSIGN + 2), self.team, "why", self.admin)
        self.assertFalse(TeamAssignment.objects.exists())

    def test_assignment_survives_reimport(self):
        self.hand_over("A1")
        finish_import(self.admin, csv_file([row("A1", app="APP-1", scan="2026-10-01"), row("A2", app="APP-1", scan="2026-10-01")]))
        self.assertEqual(self.vuln("A1").resolver_team, self.team)
        self.assertIsNone(self.vuln("A2").resolver_team)

    def test_routed_counts(self):
        self.hand_over("A1", "A2", "B1")
        self.assertEqual(teams.routed_counts(CONTAINERS, "APP-1"), [(self.team, 2)])
        self.assertEqual(teams.team_summary(self.team, CONTAINERS)["apps"], 2)


class EmailTests(TeamTestBase):
    def test_app_email_leaves_out_routed_and_counts_them(self):
        self.hand_over("A1", "A2")
        log = followups.notify_support(self.app1, self.admin)
        self.assertEqual(log.vuln_count, 1)
        message = mail.outbox[0]
        self.assertIn("Handled by other teams", message.body)
        self.assertIn("Security Agents", message.body)
        attachment = message.attachments[0][1]
        self.assertIn("A3", attachment)
        self.assertNotIn("A1", attachment)

    def test_app_email_refused_when_every_open_one_is_with_teams(self):
        self.hand_over("B1")
        with self.assertRaises(NotificationNotAllowed):
            followups.notify_support(self.app2, self.admin)
        self.assertEqual(len(mail.outbox), 0)

    def test_team_email_covers_every_app(self):
        self.hand_over("A1", "B1")
        log = followups.notify_support(self.team, self.admin)
        message = mail.outbox[0]
        self.assertEqual(message.to, ["agents@example.com"])
        self.assertEqual(message.cc, ["soc@example.com"])
        self.assertIn("Security Agents: 2 open container vulnerabilities across 2 applications", message.subject)
        self.assertIn("APP-1", message.body)
        self.assertIn("APP-2", message.body)
        self.assertIn("App ID", message.attachments[0][1])
        self.assertEqual((log.team, log.app_id, log.vuln_count), (self.team, "", 2))
        follow_up = FollowUp.objects.get(team=self.team)
        self.assertEqual((follow_up.module, follow_up.app_id, follow_up.status), (CONTAINERS, "", FollowUp.WAITING))

    def test_team_without_open_vulnerabilities_is_refused(self):
        with self.assertRaises(NotificationNotAllowed):
            followups.notify_support(self.team, self.admin)

    def test_team_reminder_and_escalation(self):
        self.hand_over("A1")
        followups.notify_support(self.team, self.admin)
        self.assertEqual(followups.notify_support(self.team, self.admin).kind, Notification.REMINDER)
        follow_up = FollowUp.objects.get(team=self.team)
        followups.escalate(follow_up, self.admin, "No answer")
        message = mail.outbox[-1]
        self.assertEqual(message.to, ["lead@example.com"])
        self.assertEqual(message.cc, ["agents@example.com", "soc@example.com"])
        self.assertIn("ESCALATION", message.subject)
        follow_up.refresh_from_db()
        self.assertEqual(follow_up.status, FollowUp.ESCALATED)
        # the app's follow-up is separate
        self.assertFalse(FollowUp.objects.filter(application=self.app1).exists())

    def test_team_send_from_its_page_is_queued_as_a_batch(self):
        self.hand_over("A1")
        self.client.force_login(self.admin)
        response = self.client.post(f"/teams/{self.team.pk}/notify/?module=containers", {"remark": ""})
        self.assertEqual(response.status_code, 302)
        item = SendItem.objects.get(team=self.team)
        self.assertEqual((item.app_id, item.status), ("", SendItem.SENT))
        self.assertEqual(mail.outbox[0].to, ["agents@example.com"])
        for url in ("/notifications/", "/notifications/batches/?source=all", f"/notifications/batches/{item.batch_id}/"):
            page = self.client.get(url)
            self.assertContains(page, "Security Agents", msg_prefix=url)


class HideHandedOverTests(TeamTestBase):
    """Settings > General decides whether application users see what other teams handle."""

    def setUp(self):
        super().setUp()
        self.hand_over("A1")
        self.member = User.objects.create_user("owner1@example.com", "pw-Example-123", role=Role.objects.get(key=Role.USER))

    def hide(self):
        cfg = AppSettings.load()
        cfg.show_handed_over = False
        cfg.save()

    def test_shown_by_default_read_only(self):
        self.client.force_login(self.member)
        page = self.client.get("/applications/APP-1/")
        self.assertContains(page, ">A1<")
        self.assertContains(page, "Handled by")
        self.assertNotContains(page, 'id="reassign-team"')  # can't reassign
        self.assertContains(page, "Mark as false positive")  # but can ask for a false positive
        self.assertEqual(page.context["summary"]["open"], 3)
        self.assertEqual(self.client.get(f"/history/containers/{self.vuln('A1').pk}/").status_code, 200)

    def test_hidden_app_user_sees_only_their_own(self):
        self.hide()
        self.client.force_login(self.member)
        for url in ("/applications/APP-1/", "/applications/APP-1/?team=other", f"/applications/APP-1/?team={self.team.pk}"):
            page = self.client.get(url)
            self.assertNotContains(page, ">A1<", msg_prefix=url)
            self.assertNotContains(page, "Security Agents", msg_prefix=url)
            self.assertNotContains(page, "handled by other teams", msg_prefix=url)
        page = self.client.get("/applications/APP-1/")
        self.assertContains(page, ">A2<")
        self.assertEqual((page.context["summary"]["open"], page.context["tab_counts"]["containers"]), (2, 2))
        self.assertEqual(sum(n for _, n in page.context["severity_counts"]), 2)
        export = b"".join(self.client.get("/applications/APP-1/export.csv").streaming_content).decode()
        self.assertIn("A2", export)
        self.assertNotIn("A1", export.replace("CVE-A1", ""))
        self.assertEqual(self.client.get(f"/history/containers/{self.vuln('A1').pk}/").status_code, 404)

    def test_hidden_still_shown_to_administrators(self):
        self.hide()
        self.client.force_login(self.admin)
        page = self.client.get("/applications/APP-1/")
        self.assertContains(page, ">A1<")
        self.assertContains(page, "reassign-form")
        self.assertEqual(page.context["summary"]["open"], 3)

    def test_hidden_leaves_the_count_out_of_the_app_email(self):
        followups.notify_support(self.app1, self.admin)
        self.assertIn("Handled by other teams", mail.outbox[0].body)
        self.hide()
        followups.notify_support(self.app1, self.admin)
        self.assertNotIn("Handled by other teams", mail.outbox[1].body)
        self.assertNotIn("Security Agents", mail.outbox[1].alternatives[0][0])

    def test_hidden_on_server_pages(self):
        from servers.models import ServerFinding

        load_cmdb(self.admin, cmdb("srv-1", app="APP-1"))
        finish(self.admin, mfs_file(mfs("srv-1", "100"), mfs("srv-1", "200")))
        finding = ServerFinding.objects.get(qid=100)
        teams.assign(SERVERS, [finding.pk], self.team, "Agent QID", self.admin)
        self.hide()
        self.client.force_login(self.member)
        page = self.client.get("/applications/APP-1/servers/")
        self.assertEqual([f.qid for f in page.context["page"]], ["200"])
        self.assertEqual((page.context["summary"]["open"], page.context["tab_counts"]["servers"]), (1, 1))
        detail = self.client.get(f"/servers/{finding.server_id}/")
        self.assertEqual([f.qid for f in detail.context["page"]], ["200"])
        self.assertEqual(detail.context["server"].open_count, 1)
        server_row = page.context["server_page"]["page"][0]
        self.assertEqual(server_row.open_count, 1)
        listed = self.client.get("/servers/").context["page"][0]
        self.assertEqual(listed.open_count, 1)
        self.assertEqual(self.client.get("/dashboard/servers/").context["open_count"], 1)
        app_row = next(r for r in self.client.get("/applications/?tab=servers").context["page"] if r["app_id"] == "APP-1")
        self.assertEqual((app_row["open"], app_row["total_open"]), (1, 1))
        self.client.force_login(self.admin)  # everyone else still sees both
        self.assertEqual(self.client.get("/dashboard/servers/").context["open_count"], 2)
        self.assertEqual(self.client.get("/servers/").context["page"][0].open_count, 2)

    def test_dashboard_and_applications_list_counts(self):
        self.client.force_login(self.member)
        self.assertEqual(self.client.get("/").context["open_count"], 3)  # shown: A1, A2, A3
        self.hide()
        self.assertEqual(self.client.get("/").context["open_count"], 2)
        rows = {r["app_id"]: r for r in self.client.get("/applications/").context["page"]}
        self.assertEqual((rows["APP-1"]["open"], rows["APP-1"]["total_open"]), (2, 2))
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get("/").context["open_count"], 4)
        rows = {r["app_id"]: r for r in self.client.get("/applications/").context["page"]}
        self.assertEqual(rows["APP-1"]["open"], 3)

    def test_summaries_follow_reassignment_and_team_delete(self):
        from .models import AlertSummary

        def handed():
            return sum(AlertSummary.objects.filter(handed_over=True, status="open").values_list("total", flat=True))

        self.assertEqual(handed(), 1)
        self.hand_over("B1")
        self.assertEqual(handed(), 2)
        teams.assign(CONTAINERS, [self.vuln("A1").pk], None, "Back to the app", self.admin)
        self.assertEqual(handed(), 1)
        teams.release_all(self.team, self.admin)
        self.assertEqual(handed(), 0)

    def test_bulk_send_check_skips_apps_with_only_handed_over_work(self):
        from . import batches

        self.hand_over("B1")
        result = batches.preview(["APP-1", "APP-2"], CONTAINERS)
        self.assertIn("APP-2", result["skipped"]["nothing_open"])
        self.assertNotIn("APP-1", result["skipped"]["nothing_open"])

    def test_setting_is_on_the_general_page(self):
        self.client.force_login(self.admin)
        page = self.client.get("/settings/general/")
        self.assertContains(page, "show_handed_over")
        self.assertContains(page, "Default SLO by severity")
        data = {
            "not_seen_days": 90, "followup_overdue_days": 5, "retention_days": 90, "slo_critical_days": 15,
            "slo_high_days": 30, "slo_medium_days": 90, "slo_low_days": 180,  # both switches left off
        }
        self.assertRedirects(self.client.post("/settings/general/", data), "/settings/general/")
        cfg = AppSettings.load()
        self.assertEqual((cfg.show_handed_over, cfg.retention_enabled), (False, False))
        self.client.post("/settings/general/", {**data, "show_handed_over": "on"})
        self.assertTrue(AppSettings.load().show_handed_over)


class ListAndLogTests(TeamTestBase):
    def test_team_list_search_and_paging(self):
        for n in range(30):
            ResolverTeam.objects.create(name=f"Network {n:02d}", support_emails=f"net{n}@example.com")
        self.client.force_login(self.admin)
        page = self.client.get("/teams/")
        self.assertEqual(len(page.context["teams"]), 25)
        self.assertEqual(page.context["team_total"], 31)
        self.assertEqual(len(self.client.get("/teams/?page=2").context["teams"]), 6)
        found = self.client.get("/teams/?q=agents")
        self.assertEqual([t.name for t in found.context["teams"]], ["Security Agents"])
        self.assertContains(self.client.get("/teams/?q=nothing-like-this"), "No teams match")

    def test_team_list_summary_and_needs_attention_filter(self):
        quiet = ResolverTeam.objects.create(name="Network", support_emails="net@example.com")
        no_email = ResolverTeam.objects.create(name="Azure Platform")
        self.hand_over("A1", "B1")
        self.client.force_login(self.admin)
        page = self.client.get("/teams/")
        summary = page.context["summary"]
        self.assertEqual((summary["open"], summary["containers"], summary["manual"], summary["by_rules"]), (2, 2, 2, 0))
        self.assertEqual(page.context["team_total"], 3)
        self.assertContains(page, "Not emailed yet")
        self.assertContains(page, "Needs a team email")
        attention = [t.name for t in self.client.get("/teams/?show=attention").context["teams"]]
        self.assertIn(no_email.name, attention)
        self.assertNotIn(quiet.name, attention)

    def test_routing_tab_only_for_admins(self):
        self.client.force_login(self.admin)
        self.assertContains(self.client.get("/teams/"), 'href="/settings/routing/"')
        self.assertContains(self.client.get("/settings/routing/"), 'aria-current="page"><i class="bi bi-signpost-split"></i> Routing rules')
        self.client.force_login(self.operation)
        page = self.client.get("/teams/")
        self.assertEqual(page.status_code, 200)
        self.assertNotContains(page, "Routing rules")

    def test_app_page_shows_last_three_with_a_link_to_the_rest(self):
        for _ in range(4):
            followups.notify_support(self.app1, self.admin)
        followups.notify_support(self.app2, self.admin)
        self.client.force_login(self.admin)
        page = self.client.get("/applications/APP-1/")
        self.assertEqual(len(page.context["notifications"]), 3)
        self.assertContains(page, "/notifications/?app=APP-1&amp;module=containers")
        log = self.client.get("/notifications/?app=APP-1&module=containers")
        self.assertEqual(len(log.context["page"]), 4)
        self.assertContains(log, "Showing notifications for")

    def test_team_members_can_open_their_team_log(self):
        self.hand_over("A1")
        followups.notify_support(self.team, self.admin)
        member = User.objects.create_user("agents@example.com", "pw-Example-123", role=Role.objects.get(key=Role.USER))
        self.client.force_login(member)
        self.assertEqual(len(self.client.get(f"/notifications/?team={self.team.pk}").context["page"]), 1)
        other = ResolverTeam.objects.create(name="Azure Platform", support_emails="azure@example.com")
        self.assertEqual(len(self.client.get(f"/notifications/?team={other.pk}").context["page"]), 0)


class ViewTests(TeamTestBase):
    def test_applications_list_survives_an_open_team_follow_up(self):
        self.hand_over("A1")
        followups.notify_support(self.team, self.admin)
        self.assertTrue(FollowUp.objects.filter(team=self.team, application=None).exclude(status=FollowUp.CLOSED).exists())
        self.client.force_login(self.admin)
        for tab in ("", "?tab=servers"):
            self.assertEqual(self.client.get(f"/applications/{tab}").status_code, 200)

    def test_operation_can_reassign_user_cannot(self):
        ids = [self.vuln("A1").pk, self.vuln("A2").pk]
        self.client.force_login(self.operation)
        response = self.client.post("/reassign/", {
            "module": CONTAINERS, "team": self.team.pk, "ids": ids, "reason": "Agent", "next": "/applications/APP-1/",
        })
        self.assertRedirects(response, "/applications/APP-1/", fetch_redirect_response=False)
        self.assertEqual(Vulnerability.objects.filter(resolver_team=self.team).count(), 2)

        user = User.objects.create_user("support1@example.com", "pw-Example-123", role=Role.objects.get(key=Role.USER))
        self.client.force_login(user)
        response = self.client.post("/reassign/", {"module": CONTAINERS, "team": "app", "ids": ids, "reason": "x"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(Vulnerability.objects.filter(resolver_team=self.team).count(), 2)

    def test_reassign_needs_a_choice_and_a_reason(self):
        self.client.force_login(self.admin)
        self.client.post("/reassign/", {"module": CONTAINERS, "team": "", "ids": [self.vuln("A1").pk], "reason": "x"})
        self.client.post("/reassign/", {"module": CONTAINERS, "team": self.team.pk, "ids": [self.vuln("A1").pk], "reason": ""})
        self.assertIsNone(self.vuln("A1").resolver_team)

    def test_only_admin_manages_teams(self):
        self.client.force_login(self.operation)
        self.assertEqual(self.client.get("/teams/").status_code, 200)
        self.assertEqual(self.client.get("/teams/new/").status_code, 403)
        self.assertEqual(self.client.post(f"/teams/{self.team.pk}/delete/").status_code, 403)
        self.client.force_login(self.admin)
        response = self.client.post("/teams/new/", {"name": "security agents", "support_emails": "x@example.com"})
        self.assertEqual(response.status_code, 200)  # duplicate name, case ignored
        response = self.client.post("/teams/new/", {"name": "Network", "support_emails": "net@example.com"})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(ResolverTeam.objects.filter(name="Network").exists())

    def test_team_members_see_their_team_only(self):
        other = ResolverTeam.objects.create(name="Azure Platform", support_emails="azure@example.com")
        member = User.objects.create_user("agents@example.com", "pw-Example-123", role=Role.objects.get(key=Role.USER))
        self.client.force_login(member)
        self.assertEqual(self.client.get(f"/teams/{self.team.pk}/").status_code, 200)
        self.assertEqual(self.client.get(f"/teams/{other.pk}/").status_code, 404)
        self.assertNotContains(self.client.get("/teams/"), "Azure Platform")

    def test_pages_render(self):
        self.hand_over("A1", "B1")
        load_cmdb(self.admin, cmdb("srv-1", app="APP-1"))
        finish(self.admin, mfs_file(mfs("srv-1", "100"), mfs("srv-1", "200")))
        from servers.models import ServerFinding

        finding = ServerFinding.objects.get(qid=100)
        teams.assign(SERVERS, [finding.pk], self.team, "Agent QID", self.admin)
        followups.notify_support(self.team, self.admin)
        self.client.force_login(self.admin)
        urls = (
            "/teams/", f"/teams/{self.team.pk}/", f"/teams/{self.team.pk}/?module=containers",
            f"/teams/{self.team.pk}/edit/", f"/teams/{self.team.pk}/delete/", f"/teams/{self.team.pk}/sends/",
            "/applications/APP-1/", "/applications/APP-1/?team=other", f"/applications/APP-1/?team={self.team.pk}",
            "/applications/APP-1/?team=app", "/applications/APP-1/servers/", "/applications/APP-1/servers/?team=other",
            f"/history/containers/{self.vuln('A1').pk}/", f"/history/servers/{finding.pk}/",
        )
        for url in urls:
            self.assertEqual(self.client.get(url).status_code, 200, url)
        page = self.client.get("/applications/APP-1/")
        self.assertContains(page, "handled by other teams")
        self.assertContains(page, "reassign-form")
        self.assertEqual(self.client.get(f"/teams/{self.team.pk}/export.csv?module=containers").status_code, 200)
        self.assertEqual(self.client.get(f"/teams/{self.team.pk}/export.csv").status_code, 200)

    def test_app_filter_by_handler(self):
        self.hand_over("A1")
        self.client.force_login(self.admin)
        mine = self.client.get("/applications/APP-1/?team=app").content.decode()
        theirs = self.client.get("/applications/APP-1/?team=other").content.decode()
        self.assertNotIn(">A1<", mine)
        self.assertIn(">A1<", theirs)
        self.assertNotIn(">A2<", theirs)

    def test_deleting_team_returns_vulnerabilities_and_closes_follow_up(self):
        self.hand_over("A1", "B1")
        followups.notify_support(self.team, self.admin)
        self.client.force_login(self.admin)
        response = self.client.post(f"/teams/{self.team.pk}/delete/")
        self.assertRedirects(response, "/teams/", fetch_redirect_response=False)
        self.assertFalse(ResolverTeam.objects.exists())
        self.assertFalse(Vulnerability.objects.filter(resolver_team__isnull=False).exists())
        self.assertEqual(TeamAssignment.objects.filter(new_team_name="").count(), 2)
        follow_up = FollowUp.objects.get(module=CONTAINERS, application__isnull=True)
        self.assertEqual(follow_up.status, FollowUp.CLOSED)
        self.assertEqual(self.client.get("/notifications/").status_code, 200)
