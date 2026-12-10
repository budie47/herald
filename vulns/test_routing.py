"""Routing rules: first match wins, people's choices win over rules, rules follow imports, and the settings pages."""
from unittest.mock import patch

from django.test import TestCase, override_settings

from accounts.models import Role, User
from core.models import AppSettings
from servers.models import ServerFinding
from servers.tests import cmdb, finish, load_cmdb, mfs, mfs_file

from . import assignment, jobs, routing, teams
from .models import (
    CONTAINERS, SERVERS, Application, CloudAccount, Job, ResolverTeam, RoutingRule, TeamAssignment, Vulnerability,
)
from .tests import AWS_A, csv_file, finish_import, row


def cond(field, *values, op=RoutingRule.IS_ONE_OF):
    return {"field": field, "op": op, "values": list(values)}


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class RoutingTestBase(TestCase):
    def setUp(self):
        Role.ensure_defaults()
        AppSettings.load()
        self.admin = User.objects.create_superuser("admin@example.com", "pw-Example-123")
        self.operation = User.objects.create_user("op@example.com", "pw-Example-123", role=Role.objects.get(key=Role.OPERATION))
        Application.objects.create(app_id="APP-1", support_emails="support1@example.com")
        Application.objects.create(app_id="APP-2", support_emails="support2@example.com")
        self.agents = ResolverTeam.objects.create(name="Security Agents", support_emails="agents@example.com")
        self.network = ResolverTeam.objects.create(name="Network", support_emails="net@example.com")

    def rule(self, name, team, *conditions, module=SERVERS, enabled=True):
        rule = RoutingRule.objects.create(
            name=name, module=module, team=team, conditions=list(conditions), enabled=enabled, created_by=self.admin,
        )
        routing.place(rule, "")
        return rule


class ServerRoutingTests(RoutingTestBase):
    def setUp(self):
        super().setUp()
        load_cmdb(self.admin, cmdb("srv-1", app="APP-1"), cmdb("srv-2", app="APP-1", env="Test"), cmdb("srv-3", app="APP-2"))
        finish(self.admin, mfs_file(
            mfs("srv-1", "100", title="CrowdStrike Falcon Sensor Outdated"), mfs("srv-2", "100", title="CrowdStrike Falcon Sensor Outdated"),
            mfs("srv-3", "100", title="CrowdStrike Falcon Sensor Outdated"), mfs("srv-1", "200", title="TLS 1.0 enabled"),
        ))

    def f(self, server, qid):
        return ServerFinding.objects.select_related("resolver_team").get(server__name_key=server, qid=qid)

    def test_rule_moves_open_findings_and_records_why(self):
        rule = self.rule("Agents", self.agents, cond("title", "crowdstrike", op=RoutingRule.CONTAINS))
        self.assertEqual(routing.apply(SERVERS, self.admin), 3)
        for server in ("srv-1", "srv-2", "srv-3"):
            finding = self.f(server, "100")
            self.assertEqual((finding.resolver_team, finding.routing_rule_id, finding.team_locked), (self.agents, rule.pk, False))
        self.assertIsNone(self.f("srv-1", "200").resolver_team)
        change = TeamAssignment.objects.get(finding_id=self.f("srv-1", "100").pk)
        self.assertEqual((change.rule_name, change.new_team_name, change.label, change.app_id), ("Agents", "Security Agents", "QID 100 on srv-1", "APP-1"))
        self.assertEqual(routing.apply(SERVERS), 0)  # nothing left to move
        self.assertEqual(routing.open_now([rule]), {rule.pk: 3})

    def test_imports_route_new_findings(self):
        self.rule("Agents", self.agents, cond("qid", "100"))
        load_cmdb(self.admin, cmdb("srv-1", app="APP-1"), cmdb("srv-2", app="APP-1"), cmdb("srv-3", app="APP-2"), cmdb("srv-4", app="APP-2"))
        finish(self.admin, mfs_file(mfs("srv-1", "100"), mfs("srv-2", "100"), mfs("srv-3", "100"), mfs("srv-1", "200"), mfs("srv-4", "100")))
        self.assertEqual(self.f("srv-4", "100").resolver_team, self.agents)  # the summary refresh after the import ran the rules
        self.assertEqual(teams.team_summary(self.agents, SERVERS)["open"], 4)

    def test_first_match_wins_and_order_matters(self):
        first = self.rule("QID 100", self.agents, cond("qid", "100"))
        second = self.rule("Production", self.network, cond("environment", "production"))
        routing.apply(SERVERS)
        self.assertEqual(self.f("srv-1", "100").resolver_team, self.agents)
        self.assertEqual(self.f("srv-1", "200").resolver_team, self.network)
        self.assertEqual(self.f("srv-2", "100").resolver_team, self.agents)  # Test environment, but QID 100
        routing.move(second, -1)
        self.assertEqual(list(RoutingRule.objects.values_list("pk", flat=True)), [second.pk, first.pk])
        routing.apply(SERVERS)
        self.assertEqual(self.f("srv-1", "100").resolver_team, self.network)
        self.assertEqual(self.f("srv-2", "100").resolver_team, self.agents)

    def test_all_conditions_must_match(self):
        self.rule("Prod agents", self.agents, cond("qid", "100"), cond("app_id", "app-1"))
        routing.apply(SERVERS)
        self.assertEqual(self.f("srv-1", "100").resolver_team, self.agents)
        self.assertIsNone(self.f("srv-3", "100").resolver_team)  # APP-2

    def test_a_person_wins_over_rules(self):
        teams.assign(SERVERS, [self.f("srv-1", "100").pk], self.network, "Network owns this box", self.admin)
        teams.assign(SERVERS, [self.f("srv-2", "100").pk], None, "App team patches its own agent", self.admin)
        self.rule("Agents", self.agents, cond("qid", "100"))
        routing.apply(SERVERS)
        self.assertEqual(self.f("srv-1", "100").resolver_team, self.network)
        self.assertIsNone(self.f("srv-2", "100").resolver_team)
        self.assertEqual(self.f("srv-3", "100").resolver_team, self.agents)
        # Handing a rule's finding over by hand locks it too.
        teams.assign(SERVERS, [self.f("srv-3", "100").pk], self.agents, "Confirmed", self.admin)
        finding = self.f("srv-3", "100")
        self.assertEqual((finding.team_locked, finding.routing_rule_id), (True, None))
        # Letting the rules decide again.
        changed = teams.follow_rules(SERVERS, [self.f("srv-1", "100").pk, self.f("srv-2", "100").pk], "Rule agreed", self.admin)
        self.assertEqual(changed, 2)
        self.assertEqual(self.f("srv-1", "100").resolver_team, self.agents)
        self.assertEqual(self.f("srv-2", "100").resolver_team, self.agents)

    def test_turning_off_or_deleting_hands_back(self):
        rule = self.rule("Agents", self.agents, cond("qid", "100"))
        routing.apply(SERVERS)
        RoutingRule.objects.filter(pk=rule.pk).update(enabled=False)
        self.assertEqual(routing.apply(SERVERS, self.admin), 3)
        self.assertIsNone(self.f("srv-1", "100").resolver_team)
        self.assertEqual(TeamAssignment.objects.filter(new_team__isnull=True, rule_name="Routing rules").count(), 3)
        RoutingRule.objects.filter(pk=rule.pk).update(enabled=True)
        routing.apply(SERVERS)
        self.client.force_login(self.admin)
        self.client.post(f"/settings/routing/{rule.pk}/delete/")
        self.assertFalse(RoutingRule.objects.exists())
        self.assertIsNone(self.f("srv-1", "100").resolver_team)  # the job ran inline in tests

    def test_remediated_findings_stay_put(self):
        finish(self.admin, mfs_file(mfs("srv-1", "100"), mfs("srv-2", "100"), mfs("srv-1", "200")))  # srv-3 QID 100 fixed
        self.rule("Agents", self.agents, cond("qid", "100"))
        routing.apply(SERVERS)
        self.assertIsNone(self.f("srv-3", "100").resolver_team)

    def test_preview_counts(self):
        teams.assign(SERVERS, [self.f("srv-1", "100").pk], self.network, "Network owns this box", self.admin)
        self.rule("Earlier", self.network, cond("app_id", "APP-2"))
        routing.apply(SERVERS)
        result = routing.preview(SERVERS, [cond("qid", "100")], self.agents)
        self.assertEqual((result["match"], result["apps"]), (3, 2))
        self.assertEqual((result["from_app"], result["manual"], result["earlier"]), (1, 1, 1))
        first = routing.preview(SERVERS, [cond("qid", "100")], self.agents, after="first")
        self.assertEqual((first["earlier"], first["from_other"], first["from_app"]), (0, 1, 1))

    def test_team_delete_removes_its_rules(self):
        self.rule("Agents", self.agents, cond("qid", "100"))
        self.rule("Net", self.network, cond("qid", "100", "200"))
        routing.apply(SERVERS)
        self.client.force_login(self.admin)
        page = self.client.get(f"/teams/{self.agents.pk}/delete/")
        self.assertContains(page, "deleted too")
        self.client.post(f"/teams/{self.agents.pk}/delete/")
        self.assertEqual(list(RoutingRule.objects.values_list("name", "position")), [("Net", 1)])
        self.assertEqual(self.f("srv-1", "100").resolver_team, self.network)  # the next rule took them


class ContainerRoutingTests(RoutingTestBase):
    def setUp(self):
        super().setUp()
        finish_import(self.admin, csv_file([row("A1", app="APP-1"), row("A2", app="APP-1"), row("B1", app="APP-2", account="999999999999")]))

    def v(self, alert):
        return Vulnerability.objects.get(alert_id=alert)

    def test_account_rule_and_missing_details(self):
        # The first rule needs runtime details these alerts don't have; they must still reach the second rule.
        self.rule("System namespaces", self.network, cond("namespace", "kube-system"), module=CONTAINERS)
        self.rule("Shared account", self.agents, cond("account", AWS_A), module=CONTAINERS)
        routing.apply(CONTAINERS)
        self.assertEqual(self.v("A1").resolver_team, self.agents)
        self.assertEqual(self.v("A2").resolver_team, self.agents)
        self.assertIsNone(self.v("B1").resolver_team)
        self.assertIn("CVE-A1", TeamAssignment.objects.get(finding_id=self.v("A1").pk).label)

    def test_cve_contains(self):
        self.rule("B CVEs", self.agents, cond("cve", "cve-b", op=RoutingRule.CONTAINS), module=CONTAINERS)
        routing.apply(CONTAINERS)
        self.assertEqual([v.alert_id for v in Vulnerability.objects.filter(resolver_team=self.agents)], ["B1"])


class AccountAssignmentRoutingTests(RoutingTestBase):
    """Assigning a cloud account changes the App ID of its untagged alerts, so App ID rules must run again."""

    def setUp(self):
        super().setUp()
        finish_import(self.admin, csv_file([row("U1"), row("T1", app="APP-2")]))
        self.account = CloudAccount.objects.get(account_id=AWS_A)

    def assign(self, app_id):
        app = Application.objects.get(app_id=app_id) if app_id else None
        with self.captureOnCommitCallbacks(execute=True):
            assignment.assign([self.account.pk], app, self.admin)

    def team(self, alert):
        return Vulnerability.objects.get(alert_id=alert).resolver_team

    def test_app_id_rule_follows_assignment_both_ways(self):
        self.rule("APP-1 platform", self.network, cond("app_id", "APP-1"), module=CONTAINERS)
        self.assertIsNone(self.team("U1"))
        self.assign("APP-1")
        self.assertEqual(self.team("U1"), self.network)
        self.assertIsNone(self.team("T1"))  # its own App ID wins over the account's
        self.assertEqual(TeamAssignment.objects.get(finding_id=Vulnerability.objects.get(alert_id="U1").pk).rule_name, "APP-1 platform")
        self.assign(None)
        self.assertIsNone(self.team("U1"))  # no longer APP-1, so back to the application team

    def test_large_assignment_routes_after_the_alerts_move(self):
        self.rule("APP-1 platform", self.network, cond("app_id", "APP-1"), module=CONTAINERS)
        with patch.object(assignment, "INLINE_ALERT_LIMIT", 0):
            self.assign("APP-1")
        kinds = list(Job.objects.order_by("id").values_list("kind", flat=True))
        self.assertEqual(kinds[-2:], [jobs.ASSIGN, jobs.ROUTE])
        self.assertEqual(self.team("U1"), self.network)

    def test_no_route_job_without_an_app_id_rule(self):
        self.rule("Agents by account", self.agents, cond("account", AWS_A), module=CONTAINERS)
        self.rule("Off", self.network, cond("app_id", "APP-1"), module=CONTAINERS, enabled=False)
        self.rule("Servers", self.network, cond("app_id", "APP-1"), module=SERVERS)
        before = Job.objects.filter(kind=jobs.ROUTE).count()
        self.assign("APP-1")
        self.assertEqual(Job.objects.filter(kind=jobs.ROUTE).count(), before)

    @override_settings(HERALD_JOBS_EAGER=False)
    def test_queue_adds_no_second_waiting_job(self):
        first = routing.queue(CONTAINERS, self.admin)
        self.assertEqual(routing.queue(CONTAINERS, self.admin), first)
        self.assertNotEqual(routing.queue(SERVERS, self.admin), first)  # each module has its own
        Job.objects.filter(pk=first.pk).update(status=Job.RUNNING)  # it may have read the rules already
        self.assertNotEqual(routing.queue(CONTAINERS, self.admin), first)


class EditorTests(RoutingTestBase):
    def setUp(self):
        super().setUp()
        load_cmdb(self.admin, cmdb("srv-1", app="APP-1"))
        finish(self.admin, mfs_file(mfs("srv-1", "100"), mfs("srv-1", "200")))
        self.client.force_login(self.admin)

    def post_rule(self, url="/settings/routing/new/", **extra):
        data = {"name": "Agents", "module": SERVERS, "team": self.agents.pk, "enabled": "on", "after": "",
                "field": ["qid"], "op": [RoutingRule.IS_ONE_OF], "values": ["100, 300\n100"]}
        data.update(extra)
        return self.client.post(url, data)

    def test_create_applies_and_lists(self):
        response = self.post_rule()
        self.assertRedirects(response, "/settings/routing/")
        rule = RoutingRule.objects.get()
        self.assertEqual(rule.conditions, [cond("qid", "100", "300")])
        self.assertEqual(ServerFinding.objects.get(qid="100").resolver_team, self.agents)
        page = self.client.get("/settings/routing/")
        self.assertContains(page, "Agents")
        self.assertContains(page, "is one of")

    def test_validation(self):
        response = self.post_rule(values=["abc"])
        self.assertContains(response, "QID values must be numbers")
        response = self.post_rule(field=[""], values=[""])
        self.assertContains(response, "Add at least one condition")
        response = self.post_rule(team="")
        self.assertContains(response, "Choose the team")
        self.assertFalse(RoutingRule.objects.exists())

    def test_edit_toggle_move_and_position(self):
        self.post_rule()
        self.post_rule(name="Second", values=["200"], after="first")
        self.assertEqual(list(RoutingRule.objects.values_list("name", flat=True)), ["Second", "Agents"])
        second = RoutingRule.objects.get(name="Second")
        page = self.client.get(f"/settings/routing/{second.pk}/")
        self.assertContains(page, 'value="first" selected')
        self.client.post(f"/settings/routing/{second.pk}/move/", {"direction": "down"})
        self.assertEqual(list(RoutingRule.objects.values_list("name", flat=True)), ["Agents", "Second"])
        self.client.post(f"/settings/routing/{second.pk}/toggle/")
        self.assertIsNone(ServerFinding.objects.get(qid="200").resolver_team)
        self.post_rule(f"/settings/routing/{second.pk}/", name="Renamed", values=["200"], team=self.network.pk, after="")
        second.refresh_from_db()
        self.assertEqual((second.name, second.enabled, second.team), ("Renamed", True, self.network))
        self.assertEqual(ServerFinding.objects.get(qid="200").resolver_team, self.network)

    def test_preview_endpoint(self):
        page = self.client.get("/settings/routing/preview/", {"module": SERVERS, "team": self.agents.pk, "field": "qid", "op": "in", "values": "100"})
        self.assertEqual(page.context["p"]["match"], 1)
        self.assertContains(page, "Move from application teams")
        page = self.client.get("/settings/routing/preview/", {"module": SERVERS})
        self.assertContains(page, "Add at least one condition")

    def test_only_administrators(self):
        self.client.force_login(self.operation)
        for url in ("/settings/routing/", "/settings/routing/new/", "/settings/routing/preview/"):
            self.assertEqual(self.client.get(url).status_code, 403)

    def test_reassign_can_open_a_filled_in_rule(self):
        finding = ServerFinding.objects.get(qid="100")
        response = self.client.post("/reassign/", {
            "module": SERVERS, "ids": [finding.pk], "team": self.agents.pk, "reason": "Agent issue", "make_rule": "on",
            "next": "/applications/APP-1/servers/",
        })
        self.assertTrue(response["Location"].startswith("/settings/routing/new/?"))
        page = self.client.get(response["Location"])
        self.assertEqual(page.context["data"]["values"], ["100"])
        self.assertEqual(page.context["data"]["team"], str(self.agents.pk))
        self.assertContains(page, "QID 100")

    def test_table_shows_the_rule(self):
        self.post_rule()
        page = self.client.get("/applications/APP-1/servers/")
        self.assertContains(page, "Rule: ")
