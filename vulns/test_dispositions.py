"""False positives and risk acceptances: asking, approving, what stops counting, and what makes them end."""
from datetime import timedelta

from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils import timezone

from accounts.models import Role, User
from core.models import AppSettings
from servers import summaries as server_summaries
from servers.models import ServerFinding
from servers.tests import cmdb, finish, load_cmdb, mfs, mfs_file

from . import dispositions, summaries
from .dispositions import DispositionError
from .models import CONTAINERS, SERVERS, AlertSummary, Application, Disposition, DispositionEvent, Vulnerability
from .notify import send_app_notification
from .tests import csv_file, finish_import, row


def proof(name="proof.png"):
    return SimpleUploadedFile(name, b"\x89PNG evidence", content_type="image/png")


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class DispositionTestBase(TestCase):
    def setUp(self):
        Role.ensure_defaults()
        AppSettings.load()
        self.admin = User.objects.create_superuser("admin@example.com", "pw-Example-123")
        self.admin2 = User.objects.create_user(
            "admin2@example.com", "pw-Example-123", role=Role.objects.get(key=Role.ADMINISTRATOR)
        )
        self.member = User.objects.create_user("support1@example.com", "pw-Example-123", role=Role.objects.get(key=Role.USER))
        self.app1 = Application.objects.create(app_id="APP-1", support_emails="support1@example.com")
        Application.objects.create(app_id="APP-2", support_emails="support2@example.com")
        finish_import(self.admin, csv_file([
            row("A1", app="APP-1"), row("A2", app="APP-1"), row("A3", app="APP-1", asset="asset-2"), row("B1", app="APP-2"),
        ]))

    def vuln(self, alert):
        return Vulnerability.objects.get(alert_id=alert)

    def ask(self, *alerts, user=None, kind=Disposition.FALSE_POSITIVE, scope=Disposition.FINDINGS, module=CONTAINERS,
            findings=None, **extra):
        rows = findings or dispositions.selection(module, [self.vuln(a).pk for a in alerts])
        values = {
            "kind": kind, "scope": scope, "explanation": "Package removed; scanner reads an old manifest.",
            "review_by": dispositions.default_review_by(), "reason": "not_installed", "files": [proof()],
        }
        values.update(extra)
        return dispositions.create(user or self.member, module, rows, **values)

    def app_open(self, app_id="APP-1"):
        return summaries_open(app_id)


def summaries_open(app_id):
    from .queries import summary_totals

    return summary_totals(AlertSummary.objects.filter(owner_app_id=app_id))


class RequestTests(DispositionTestBase):
    def test_pending_request_changes_nothing_but_is_tagged(self):
        request = self.ask("A1")
        self.assertEqual((request.status, request.finding_count, request.app_id), (Disposition.PENDING, 1, "APP-1"))
        self.assertEqual(request.events.get().action, DispositionEvent.REQUESTED)
        self.assertEqual(self.app_open()["open"], 3)  # still counted
        self.client.force_login(self.member)
        page = self.client.get("/applications/APP-1/")
        self.assertContains(page, "FP pending")
        self.assertEqual(page.context["pending_total"], 1)
        pending = self.client.get("/applications/APP-1/?status=pending")
        self.assertEqual([v.alert_id for v in pending.context["page"].rows], ["A1"])

    def test_rules_for_asking(self):
        with self.assertRaisesMessage(DispositionError, "needs proof"):
            self.ask("A1", files=[])
        self.ask("A1", files=[], evidence_link="https://vendor.example.com/advisory")  # a link is enough
        with self.assertRaisesMessage(DispositionError, "RITM"):
            self.ask("A2", kind=Disposition.RISK_ACCEPTED, ritm=" ")
        with self.assertRaisesMessage(DispositionError, "review date"):
            self.ask("A2", review_by=timezone.localdate() + timedelta(days=dispositions.REVIEW_MAX_DAYS + 1))
        with self.assertRaisesMessage(DispositionError, "own applications"):
            self.ask("B1")  # APP-2 isn't the member's
        with self.assertRaisesMessage(DispositionError, "screenshot"):
            self.ask("A2", files=[proof("run.exe")])

    def test_request_page(self):
        self.client.force_login(self.member)
        ids = [self.vuln("A1").pk, self.vuln("A2").pk]
        page = self.client.get("/false-positives/new/", {"module": CONTAINERS, "ids": ids, "next": "/applications/APP-1/"})
        self.assertContains(page, "Mark 2 vulnerabilities as not to fix")
        data = {
            "module": CONTAINERS, "ids": ids, "next": "/applications/APP-1/", "kind": "false_positive",
            "reason": "backported", "explanation": "Vendor backport.", "scope": "findings",
            "review_by": dispositions.default_review_by().isoformat(), "evidence": [proof()],
        }
        self.assertRedirects(self.client.post("/false-positives/new/", data), "/applications/APP-1/", fetch_redirect_response=False)
        request = Disposition.objects.get()
        self.assertEqual(sorted(request.vulns.values_list("alert_id", flat=True)), ["A1", "A2"])
        self.assertEqual(request.evidence.get().name, "proof.png")
        missing = self.client.post("/false-positives/new/", {**data, "reason": ""})
        self.assertContains(missing, "Choose why it&#x27;s a false positive.")


class DecisionTests(DispositionTestBase):
    def test_approve_stops_counting_everywhere(self):
        request = self.ask("A1")
        with self.assertRaisesMessage(DispositionError, "Another Administrator"):
            dispositions.approve(request, self.member)
        dispositions.approve(request, self.admin, "Checked the manifest.")
        self.assertEqual(self.vuln("A1").disposition, request)
        totals = self.app_open()
        self.assertEqual((totals["open"], totals["false_positive"]), (2, 1))
        self.assertEqual(mail.outbox[-1].to, ["support1@example.com"])
        self.assertIn("approved", mail.outbox[-1].subject)
        self.client.force_login(self.member)
        page = self.client.get("/applications/APP-1/")
        self.assertNotContains(page, ">A1<")  # not in the open list
        self.assertContains(page, "1 false positive")
        listed = self.client.get("/applications/APP-1/?status=false_positive")
        self.assertEqual([v.alert_id for v in listed.context["page"].rows], ["A1"])
        self.assertContains(listed, "disp-fp")
        log = send_app_notification(self.app1, self.admin, "initial", ["support1@example.com"])
        self.assertEqual(log.vuln_count, 2)
        self.assertIn("Not included: 1", mail.outbox[-1].body)

    def test_nobody_approves_their_own(self):
        request = self.ask("A1", user=self.admin)
        with self.assertRaisesMessage(DispositionError, "own request"):
            dispositions.approve(request, self.admin)
        dispositions.approve(request, self.admin2)
        self.assertEqual(Disposition.objects.get().status, Disposition.APPROVED)

    def test_reject_needs_a_comment_and_emails_it(self):
        request = self.ask("A1")
        with self.assertRaisesMessage(DispositionError, "Say why"):
            dispositions.reject(request, self.admin, " ")
        dispositions.reject(request, self.admin, "The old package is still on disk.")
        self.assertEqual(Disposition.objects.get().status, Disposition.REJECTED)
        self.assertIn("The old package is still on disk.", mail.outbox[-1].body)
        self.assertIsNone(self.vuln("A1").disposition)

    def test_withdraw_renew_and_revoke(self):
        mine = self.ask("A2")
        with self.assertRaises(DispositionError):
            dispositions.withdraw(mine, self.admin)
        dispositions.withdraw(mine, self.member)
        request = dispositions.approve(self.ask("A1"), self.admin)
        later = timezone.localdate() + timedelta(days=120)
        dispositions.renew(request, self.admin2, later)
        self.assertEqual(Disposition.objects.get(pk=request.pk).review_by, later)
        dispositions.revoke(request, self.admin, "Detection was right after all.")
        self.assertIsNone(self.vuln("A1").disposition)
        self.assertEqual(self.app_open()["open"], 3)

    def test_pages_buttons_and_access(self):
        request = self.ask("A1")
        self.client.force_login(self.member)
        page = self.client.get(f"/false-positives/{request.pk}/")
        self.assertContains(page, "Withdraw my request")
        self.assertNotContains(page, "Approve until")
        evidence = self.client.get(f"/false-positives/evidence/{request.evidence.get().pk}/")
        self.assertEqual((evidence["Content-Type"], evidence["X-Content-Type-Options"]), ("image/png", "nosniff"))
        self.assertEqual(self.client.post(f"/false-positives/{request.pk}/approve/").status_code, 302)
        self.assertEqual(Disposition.objects.get().status, Disposition.PENDING)  # refused
        outsider = User.objects.create_user("support2@example.com", "pw-Example-123", role=Role.objects.get(key=Role.USER))
        self.client.force_login(outsider)
        self.assertEqual(self.client.get(f"/false-positives/{request.pk}/").status_code, 404)
        self.assertEqual(self.client.get(f"/false-positives/evidence/{request.evidence.get().pk}/").status_code, 404)
        self.client.force_login(self.admin)
        listing = self.client.get("/false-positives/")
        self.assertEqual(listing.context["tab"], "pending")
        self.assertEqual([d.pk for d in listing.context["page"]], [request.pk])
        self.assertContains(self.client.get("/"), "False positives")
        self.client.post(f"/false-positives/{request.pk}/approve/", {"comment": "ok"})
        self.assertEqual(Disposition.objects.get().status, Disposition.APPROVED)
        export = b"".join(self.client.get("/false-positives/export.csv").streaming_content).decode()
        self.assertIn("CVE-A1", export)
        self.assertIn("Package removed", export)


class LifecycleTests(DispositionTestBase):
    def test_expiry_counts_them_again(self):
        request = dispositions.approve(self.ask("A1"), self.admin)
        Disposition.objects.filter(pk=request.pk).update(review_by=timezone.localdate() - timedelta(days=1))
        summaries.refresh()
        request.refresh_from_db()
        self.assertEqual(request.status, Disposition.EXPIRED)
        self.assertIsNone(self.vuln("A1").disposition)
        self.assertEqual(self.app_open()["open"], 3)

    def test_found_again_after_a_fix_clears_it(self):
        request = dispositions.approve(self.ask("A1", "A2"), self.admin)
        finish_import(self.admin, csv_file([row("A2", app="APP-1", scan="2026-10-01"), row("A3", app="APP-1", asset="asset-2", scan="2026-10-01")]))
        self.assertEqual(self.vuln("A1").status, Vulnerability.REMEDIATED)
        finish_import(self.admin, csv_file([row("A1", app="APP-1", scan="2026-11-01"), row("A2", app="APP-1", scan="2026-11-01"), row("A3", app="APP-1", asset="asset-2", scan="2026-11-01")]))
        self.assertIsNone(self.vuln("A1").disposition)  # came back: counts again
        self.assertEqual(self.vuln("A2").disposition, request)
        request.refresh_from_db()
        self.assertEqual((request.status, request.active_count), (Disposition.APPROVED, 1))
        self.assertTrue(request.events.filter(action=DispositionEvent.CAME_BACK).exists())

    def test_reminder_once(self):
        request = dispositions.approve(self.ask("A1"), self.admin)
        Disposition.objects.filter(pk=request.pk).update(review_by=timezone.localdate() + timedelta(days=10))
        mail.outbox.clear()
        self.assertEqual(dispositions.send_reminders(), 1)
        self.assertEqual(dispositions.send_reminders(), 0)
        self.assertIn("needs review", mail.outbox[0].subject)


class ServerScopeTests(DispositionTestBase):
    def setUp(self):
        super().setUp()
        load_cmdb(self.admin, cmdb("srv-1", app="APP-1"), cmdb("srv-2", app="APP-1"), cmdb("srv-3", app="APP-2"))
        finish(self.admin, mfs_file(mfs("srv-1", "100"), mfs("srv-2", "100"), mfs("srv-3", "100"), mfs("srv-1", "200")))

    def finding(self, server, qid):
        return ServerFinding.objects.get(server__name_key=server, qid=qid)

    def test_app_scope_covers_new_matches_only_in_that_app(self):
        rows = dispositions.selection(SERVERS, [self.finding("srv-1", "100").pk])
        options = {o["value"]: o for o in dispositions.scope_options(self.member, SERVERS, rows)}
        self.assertEqual(options["app"]["count"], 2)
        self.assertFalse(options["everywhere"]["allowed"])  # Administrators only
        with self.assertRaises(DispositionError):
            self.ask(module=SERVERS, findings=rows, scope=Disposition.EVERYWHERE)
        request = dispositions.approve(self.ask(module=SERVERS, findings=rows, scope=Disposition.APP), self.admin)
        self.assertEqual(request.active_count, 2)
        self.assertIsNone(self.finding("srv-3", "100").disposition)
        load_cmdb(self.admin, cmdb("srv-1", app="APP-1"), cmdb("srv-2", app="APP-1"), cmdb("srv-3", app="APP-2"), cmdb("srv-4", app="APP-1"))
        finish(self.admin, mfs_file(mfs("srv-1", "100"), mfs("srv-2", "100"), mfs("srv-3", "100"), mfs("srv-1", "200"), mfs("srv-4", "100")))
        self.assertEqual(self.finding("srv-4", "100").disposition, request)  # found later, same app
        request.refresh_from_db()
        self.assertEqual(request.active_count, 3)
        server_summaries.refresh()
        from servers.models import Server

        self.assertEqual(Server.objects.get(name_key="srv-1").open_count, 1)  # only QID 200 counts
        self.client.force_login(self.member)
        page = self.client.get("/applications/APP-1/servers/")
        self.assertEqual(page.context["summary"]["open"], 1)
        self.assertEqual(page.context["summary"]["false_positive"], 3)

    def test_everywhere_by_an_admin(self):
        rows = dispositions.selection(SERVERS, [self.finding("srv-1", "100").pk])
        request = self.ask(module=SERVERS, findings=rows, scope=Disposition.EVERYWHERE, user=self.admin)
        self.assertEqual((request.finding_count, request.app_ids, request.app_id), (3, ["APP-1", "APP-2"], ""))
        self.assertEqual(request.members.count(), 3)
        dispositions.approve(request, self.admin2)
        self.assertEqual(ServerFinding.objects.filter(disposition=request).count(), 3)
