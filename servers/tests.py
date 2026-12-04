import csv
import io
from datetime import datetime, timezone as dt_timezone
from unittest import mock

from django.core import mail
from django.core.mail import get_connection
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from openpyxl import Workbook

from accounts.models import Role, User
from core.models import AppSettings, EmailSettings
from vulns import batches, followups, jobs
from vulns.models import (
    CONTAINERS, SERVERS, AlertSummary, Application, CloudAccount, FollowUp, Job, Notification, SendBatch, SendItem,
)
from vulns.notify import NotificationNotAllowed
from vulns.parsing import FileFormatError

from . import assignment, inventory, lifecycle, summaries
from .columns import CMDB_COLUMNS, MFS12, QUALYS
from .matching import AMBIGUOUS, EXACT, FQDN, SHORT, UNMATCHED, Resolver
from .models import InventoryImport, InventoryRow, Server, ServerFinding, ServerImport, ServerImportFile
from .parsing import MFS12Parser, QualysParser, detect_kind, split_cvss

# The headers of the real exports, as in the sample files.
MFS12_HEADERS = [
    "Asset Name", "QID", "OS", "Title", "CISA_KEV", "First Detected", "Last Detected", "CVSS3.1 Base",
    "Non-running Kernel", "Severity",
]
QUALYS_HEADERS = [
    "QID", "Title", "Severity", "KB Severity", "Type Detected", "Last Detected", "First Detected", "Protocol", "Port",
    "Status", "Asset Id", "Asset Name", "Asset IPV4", "Asset IPV6", "Solution", "Asset Tags", "Disabled", "Ignored",
    "QDS", "QDS Severity", "Detection AGE", "Published Date", "Patch Released", "Category", "RTI", "Operating System",
    "Last Fixed", "Last Reopened", "Times Detected", "Threat", "Vuln Patchable", "Asset Critical Score",
    "TruRisk Score", "Vulnerability Tags", "Results", "Deep Scan Result", "MITRE ATT&CK TACTIC ID",
    "MITRE ATT&CK TACTIC NAME", "MITRE ATT&CK TECHNIQUE ID", "MITRE ATT&CK TECHNIQUE NAME",
]
LAST = "11/20/2026 8:00:00 AM"
CONFIRM = lifecycle.CONFIRM_WORD


def upload(headers, rows, name="file.csv"):
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(headers)
    writer.writerows(rows)
    return SimpleUploadedFile(name, buffer.getvalue().encode())


def mfs(asset, qid, severity="High", kev="No", first="1/15/2026 8:00:00 AM", last=LAST, title=None, os_name="Linux"):
    return [
        asset, qid, os_name, title or f"Vulnerability {qid}", kev, first, last,
        "9.1 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N)", "No", severity,
    ]


def mfs_file(*rows, name="mfs12.csv"):
    return upload(MFS12_HEADERS, rows, name)


def qualys(asset, qid, port="443", protocol="TCP", solution="Apply the update.", results="Version 1.0"):
    values = dict.fromkeys(QUALYS_HEADERS, "")
    values.update({
        "QID": qid, "Title": f"Vulnerability {qid}", "Severity": "5", "Asset Name": asset, "Port": port,
        "Protocol": protocol, "Solution": solution, "Results": results, "Last Detected": "Nov 11, 2026 09:07 AM",
        "First Detected": "Nov 7, 2026 09:07 AM", "Asset Tags": "Demo Scanner,Example Industries Ltd.",
    })
    return [values[h] for h in QUALYS_HEADERS]


def qualys_file(*rows):
    return upload(QUALYS_HEADERS, rows, "qualys.csv")


def cmdb(name, app="APP-1", env="Production", cls="Linux Server", fqdn="", **extra):
    values = dict.fromkeys(CMDB_COLUMNS, "")
    values.update({
        "name": name, "u_id": app, "u_environment": env, "sys_class_name": cls, "fqdn": fqdn,
        "operational_status": "Operational", "owned_by": "Alex Morgan", "managed_by": "Jordan Lee",
        "company": "Example Industries Ltd.", "asset": "Virtual Machine", "ip_address": "192.0.2.10",
        "os": "Example Linux Enterprise 9", "sys_updated_on": "2026-10-05 11:00:00",
    })
    values.update(extra)
    return [values[c] for c in CMDB_COLUMNS]


def cmdb_file(*rows, headers=CMDB_COLUMNS):
    return upload(headers, rows, "cmdb.csv")


def load_cmdb(user, *rows):
    item = inventory.start(cmdb_file(*rows), user)
    item.refresh_from_db()
    assert item.status == InventoryImport.PREVIEW, item.error
    inventory.queue_apply(item, user)
    item.refresh_from_db()
    assert item.status == InventoryImport.APPLIED, item.error
    return item


def draft_with(user, *files):
    run = lifecycle.get_or_create_draft(user)
    for f in files:
        lifecycle.add_file(run, f, user)
    run.refresh_from_db()
    return run


def finish(user, *files, reason="", skip=False):
    run = draft_with(user, *files)
    ServerImport.objects.filter(pk=run.pk).update(expected_total=run.unique_rows)
    run.refresh_from_db()
    plan = run.plan
    lifecycle.finalize(run, user, reason, CONFIRM, skip)
    summaries.refresh()
    return plan


def finding(server_name, qid):
    return ServerFinding.objects.get(server__name_key=server_name.lower(), qid=qid)


class Base(TestCase):
    def setUp(self):
        Role.ensure_defaults()
        AppSettings.load()
        self.admin = User.objects.create_superuser("admin@example.com", "pw-Example-123")


class ParsingTests(TestCase):
    def test_mfs12_sample_format(self):
        f = mfs_file(
            ["lab-lnx-0001", "800000", "Linux", "Sample Web Service Input Validation Issue", "Yes", "1/1/2026 8:00:00 AM",
             "1/8/2026 8:00:00 AM", "9.1 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N)", "Yes", "Critical"],
            ["lab-win-0003", "800002", "Windows", "Test Runtime", "No", "1/15/2026 2:22:00 PM", "1/25/2026 12:22:00 AM",
             "10.0 (AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)", "No", "High"],
        )
        self.assertEqual(detect_kind(f, f.name), MFS12)
        parser = MFS12Parser(f, f.name)
        (records, errors), = list(parser.batches())
        self.assertEqual(errors, [])
        first, second = records
        self.assertEqual(first["asset_key"], "lab-lnx-0001")
        self.assertTrue(first["cisa_kev"])
        self.assertTrue(first["non_running_kernel"])
        self.assertEqual(first["severity"], "Critical")
        self.assertEqual(first["cvss_score"], 9.1)
        self.assertEqual(first["cvss_vector"], "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")
        # 1/15/2026 settles the file as month first, so 1/8/2026 is 8 January
        self.assertEqual(first["last_detected"], "2026-01-08T08:00:00+00:00")
        self.assertEqual(second["last_detected"], "2026-01-25T00:22:00+00:00")

    def test_cvss_split(self):
        self.assertEqual(split_cvss("7.5"), (7.5, ""))
        self.assertEqual(split_cvss(""), (None, ""))
        self.assertEqual(split_cvss("not scored"), (None, "not scored"))

    def test_qualys_sample_format(self):
        f = qualys_file(qualys("lab-srv-001", "900001", results="x" * 5000), qualys("LAB-SRV-001", "900001", port="8443"))
        self.assertEqual(detect_kind(f, f.name), QUALYS)
        parser = QualysParser(f, f.name)
        (records, errors), = list(parser.batches())
        self.assertEqual(errors, [])
        self.assertEqual(len(records[0]["results"]), 4000)
        self.assertEqual(records[1]["asset_key"], "lab-srv-001")
        self.assertIn("Asset Tags", parser.unknown_columns)

    def test_rows_without_server_or_qid_are_rejected(self):
        f = mfs_file(mfs("", "1"), mfs("srv", ""))
        (records, errors), = list(MFS12Parser(f, f.name).batches())
        self.assertEqual(records, [])
        self.assertIn("Asset Name is missing", errors[0]["reason"])
        self.assertIn("QID is missing", errors[1]["reason"])
        self.assertEqual(errors[1]["asset_key"], "srv")

    def test_other_files_are_refused(self):
        f = upload(["Alert ID", "Account ID", "Account Name"], [["1", "2", "3"]])
        with self.assertRaises(FileFormatError):
            detect_kind(f, f.name)

    def test_excel_mfs12(self):
        workbook = Workbook()
        sheet = workbook.active
        sheet.append(["Exported from Power BI"])
        sheet.append(MFS12_HEADERS)
        sheet.append(["SRV-01", 800000, "Linux", "Title", "Yes", datetime(2026, 1, 1), datetime(2026, 11, 1), "8.8", "No", "High"])
        buffer = io.BytesIO()
        workbook.save(buffer)
        f = SimpleUploadedFile("mfs12.xlsx", buffer.getvalue())
        self.assertEqual(detect_kind(f, f.name), MFS12)
        parser = MFS12Parser(f, f.name)
        (records, _), = list(parser.batches())
        self.assertEqual(parser.header_row, 2)
        self.assertEqual(records[0]["qid"], "800000")
        self.assertEqual(records[0]["cvss_score"], 8.8)


class InventoryTests(Base):
    def test_preview_then_apply(self):
        f = cmdb_file(cmdb("lab-win-001", "app-1001"), cmdb("lab-lnx-002", "APP-1002", fqdn="lab-lnx-002.example.internal"))
        item = inventory.start(f, self.admin)
        item.refresh_from_db()
        self.assertEqual((item.status, item.new_count, item.new_app_ids_count), (InventoryImport.PREVIEW, 2, 2))
        self.assertFalse(Server.objects.exists())
        inventory.queue_apply(item, self.admin)
        server = Server.objects.get(name_key="lab-win-001")
        self.assertEqual((server.app_id, server.environment, server.server_class), ("APP-1001", "Production", "Linux Server"))
        self.assertEqual(server.cmdb["owned_by"], "Alex Morgan")
        self.assertEqual(Server.objects.get(name="lab-lnx-002").fqdn_key, "lab-lnx-002.example.internal")
        self.assertEqual(Application.objects.get(app_id="APP-1001").source, "cmdb")

    def test_second_upload_shows_changes_and_leaves_missing_servers(self):
        load_cmdb(self.admin, cmdb("a", "APP-1"), cmdb("b", "APP-1"))
        item = inventory.start(cmdb_file(cmdb("A", "APP-2", env="Test")), self.admin)
        item.refresh_from_db()
        self.assertEqual((item.updated_count, item.not_in_file_count, item.app_changed_count), (1, 1, 1))
        row = item.rows.get(action=InventoryRow.UPDATED)
        self.assertEqual(row.changes["u_id"], ["APP-1", "APP-2"])
        self.assertEqual(row.changes["u_environment"], ["Production", "Test"])
        inventory.queue_apply(item, self.admin)
        self.assertEqual(Server.objects.get(name_key="a").app_id, "APP-2")
        self.assertEqual(Server.objects.get(name_key="b").app_id, "APP-1")
        again = inventory.start(cmdb_file(cmdb("A", "APP-2", env="Test")), self.admin)
        again.refresh_from_db()
        self.assertEqual((again.unchanged_count, again.change_count), (1, 0))

    def test_duplicate_names(self):
        f = cmdb_file(cmdb("same"), cmdb("SAME"), cmdb("clash", "APP-1"), cmdb("clash", "APP-2"), cmdb("bad", "A/B"))
        item = inventory.start(f, self.admin)
        item.refresh_from_db()
        self.assertEqual((item.new_count, item.duplicate_count, item.rejected_count), (1, 1, 3))
        reasons = list(item.rows.filter(action=InventoryRow.REJECTED).values_list("reason", flat=True))
        self.assertTrue(any("rows 4, 5" in r for r in reasons))
        self.assertTrue(any("can't contain '/'" in r for r in reasons))
        response = self.client_for(self.admin).get(f"/servers/cmdb/{item.pk}/rejected.csv")
        self.assertIn("A/B", b"".join(response.streaming_content).decode())

    def test_header_aliases_and_multiple_app_ids(self):
        f = cmdb_file(["srv", "APP-1; APP-2", "Linux Server"], headers=["Asset Name", "AppID", "sys_class_name"])
        item = inventory.start(f, self.admin)
        item.refresh_from_db()
        self.assertEqual(item.rejected_count, 1)
        self.assertIn("more than one App ID", item.rows.get().reason)

    def test_stale_preview_is_refused(self):
        first = inventory.start(cmdb_file(cmdb("a")), self.admin)
        load_cmdb(self.admin, cmdb("b"))
        first.refresh_from_db()
        with self.assertRaises(inventory.InventoryStale):
            inventory.queue_apply(first, self.admin)

    def test_cmdb_wins_over_manual_app_id(self):
        app = Application.objects.create(app_id="MANUAL")
        load_cmdb(self.admin, cmdb("untagged", ""))
        server = Server.objects.get()
        self.assertEqual(assignment.assign([server.pk], app, self.admin), (1, 0))
        load_cmdb(self.admin, cmdb("untagged", "", env="Test"))
        self.assertEqual(Server.objects.get().app_id, "MANUAL")  # CMDB still has no App ID
        load_cmdb(self.admin, cmdb("untagged", "APP-9"))
        server = Server.objects.get()
        self.assertEqual(server.app_id, "APP-9")
        self.assertEqual(assignment.assign([server.pk], app, self.admin), (0, 1))

    def client_for(self, user):
        self.client.force_login(user)
        return self.client


class MatchingTests(Base):
    def setUp(self):
        super().setUp()
        load_cmdb(
            self.admin, cmdb("web01", fqdn="web01.corp.local"), cmdb("db01.corp.local"), cmdb("app01.a.local"),
            cmdb("APP01.b.local"),
        )

    def test_order(self):
        resolver = Resolver()
        self.assertEqual(resolver.resolve("web01")[1], EXACT)
        self.assertEqual(resolver.resolve("web01.corp.local")[1], FQDN)
        self.assertEqual(resolver.resolve("db01")[1], SHORT)
        self.assertEqual(resolver.resolve("db01.other.local")[1], SHORT)
        self.assertEqual(resolver.resolve("nothing")[1], UNMATCHED)
        pk, how, note = resolver.resolve("app01")
        self.assertEqual((pk, how), (None, AMBIGUOUS))
        self.assertIn("Matches 2 CMDB servers", note)

    def test_import_uses_the_rules(self):
        plan = finish(self.admin, mfs_file(mfs("WEB01", "1"), mfs("db01", "2"), mfs("app01", "3"), mfs("new-srv", "4")))
        self.assertEqual(plan["unmatched"], 2)
        self.assertEqual(finding("web01", "1").server.app_id, "APP-1")
        self.assertEqual(finding("db01.corp.local", "2").server.in_cmdb, True)
        orphan = Server.objects.get(name_key="app01")
        self.assertFalse(orphan.in_cmdb)
        self.assertEqual(orphan.app_id, "")
        self.assertIn("Matches 2 CMDB servers", orphan.match_note)
        self.assertEqual(assignment.needs_assignment().count(), 2)

    def test_scanned_server_is_merged_when_cmdb_adds_it(self):
        finish(self.admin, mfs_file(mfs("late-srv.corp.local", "1"), mfs("late-srv.corp.local", "2")))
        orphan = Server.objects.get(name_key="late-srv.corp.local")
        app = Application.objects.create(app_id="HAND")
        assignment.assign([orphan.pk], app, self.admin)
        item = load_cmdb(self.admin, cmdb("LATE-SRV", "APP-7"))
        self.assertEqual(item.merged_count, 1)
        self.assertFalse(Server.objects.filter(pk=orphan.pk).exists())
        target = Server.objects.get(name_key="late-srv")
        self.assertEqual(set(target.findings.values_list("qid", flat=True)), {"1", "2"})
        self.assertEqual(target.app_id, "APP-7")
        self.assertEqual(target.assignments.count(), 1)
        # The next weekly upload finds the CMDB server, so nothing is new or remediated.
        plan = finish(self.admin, mfs_file(mfs("late-srv.corp.local", "1"), mfs("late-srv.corp.local", "2")))
        self.assertEqual((plan["new"], plan["remediated"], plan["updated"]), (0, 0, 2))


class ImportTests(Base):
    def setUp(self):
        super().setUp()
        load_cmdb(self.admin, cmdb("srv-a", "APP-1"), cmdb("srv-b", "APP-1"), cmdb("srv-c", "APP-2"))

    def test_first_import(self):
        plan = finish(self.admin, mfs_file(mfs("srv-a", "100", "Critical", kev="Yes"), mfs("srv-b", "200")))
        self.assertEqual((plan["new"], plan["remediated"], plan["servers"]), (2, 0, 2))
        f = finding("srv-a", "100")
        self.assertTrue(f.cisa_kev)
        self.assertEqual(f.first_detected, datetime(2026, 1, 15, 8, tzinfo=dt_timezone.utc))
        self.assertEqual(f.slo_date, datetime(2026, 1, 30, 8, tzinfo=dt_timezone.utc))  # 15 days for Critical
        server = Server.objects.get(name_key="srv-a")
        self.assertEqual((server.open_count, server.kev_open, server.critical_open, server.scan_os), (1, 1, 1, "Linux"))
        self.assertEqual(ServerImport.objects.get().status, ServerImport.FINALIZED)

    def test_missing_findings_and_servers_are_remediated_and_come_back(self):
        finish(self.admin, mfs_file(mfs("srv-a", "1"), mfs("srv-a", "2"), mfs("srv-b", "3"), mfs("srv-c", "4")))
        plan = finish(self.admin, mfs_file(mfs("srv-a", "1"), mfs("srv-c", "4")))
        self.assertEqual((plan["remediated"], plan["missing_servers"], plan["updated"]), (2, 1, 2))
        self.assertEqual(finding("srv-a", "2").status, ServerFinding.REMEDIATED)
        self.assertEqual(finding("srv-b", "3").status, ServerFinding.REMEDIATED)
        self.assertEqual(finding("srv-a", "1").status, ServerFinding.OPEN)
        plan = finish(self.admin, mfs_file(mfs("srv-a", "1"), mfs("srv-a", "2"), mfs("srv-c", "4")))
        self.assertEqual((plan["reopened"], plan["remediated"]), (1, 0))
        reopened = finding("srv-a", "2")
        self.assertEqual(reopened.display_status, "Reopened")
        self.assertIsNone(reopened.remediated_at)

    def test_newest_last_detected_wins_within_a_draft(self):
        finish(self.admin, mfs_file(
            mfs("srv-a", "1", "High", last="11/01/2026 8:00:00 AM"), mfs("SRV-A", "1", "Critical", last="11/21/2026 8:00:00 AM"),
            mfs("srv-a", "1", "High", last="11/02/2026 8:00:00 AM"),
        ))
        run = ServerImport.objects.get()
        self.assertEqual((run.unique_rows, run.duplicates_count), (1, 2))
        self.assertEqual(finding("srv-a", "1").severity, "Critical")

    def test_completeness_and_large_share_are_required_to_remediate(self):
        finish(self.admin, mfs_file(mfs("srv-a", "1"), mfs("srv-a", "2")))
        run = draft_with(self.admin, mfs_file(mfs("srv-a", "1")))
        problems = lifecycle.finalize_blockers(run, run.plan)
        self.assertTrue(any("Power BI total" in p for p in problems))
        self.assertTrue(any(CONFIRM in p for p in problems))
        self.assertEqual(lifecycle.finalize_blockers(run, run.plan, "Partial week", CONFIRM), [])
        self.assertEqual(lifecycle.finalize_blockers(run, run.plan, skip_remediation=True), [])
        with self.assertRaises(ValueError):
            lifecycle.finalize(run, self.admin)
        self.assertEqual(finding("srv-a", "2").status, ServerFinding.OPEN)
        lifecycle.finalize(run, self.admin, skip_remediation=True)
        self.assertEqual(finding("srv-a", "2").status, ServerFinding.OPEN)

    def test_older_upload_needs_a_reason(self):
        finish(self.admin, mfs_file(mfs("srv-a", "1"), mfs("srv-a", "2")))
        run = draft_with(self.admin, mfs_file(mfs("srv-a", "1", last="10/01/2026 8:00:00 AM")))
        ServerImport.objects.filter(pk=run.pk).update(expected_total=1)
        run.refresh_from_db()
        self.assertTrue(run.plan["older"])
        problems = lifecycle.finalize_blockers(run, run.plan, confirm_text=CONFIRM)
        self.assertTrue(any("older than in Herald" in p for p in problems))

    def test_rejected_rows_protect_their_server(self):
        finish(self.admin, mfs_file(mfs("srv-a", "1"), mfs("srv-b", "2")))
        plan = finish(self.admin, mfs_file(mfs("srv-a", ""), mfs("srv-c", "9")), reason="test")
        self.assertEqual((plan["protected"], plan["remediated"]), (1, 1))
        self.assertEqual(finding("srv-a", "1").status, ServerFinding.OPEN)
        self.assertEqual(finding("srv-b", "2").status, ServerFinding.REMEDIATED)

    def test_row_without_a_server_or_a_failed_file_stops_all_remediation(self):
        finish(self.admin, mfs_file(mfs("srv-a", "1"), mfs("srv-b", "2")))
        plan = finish(self.admin, mfs_file(mfs("", "1"), mfs("srv-c", "9")), reason="test")
        self.assertTrue(plan["protect_all"])
        self.assertEqual(ServerFinding.objects.filter(status=ServerFinding.REMEDIATED).count(), 0)
        broken = SimpleUploadedFile("broken.xlsx", b"not a workbook")
        plan = finish(self.admin, mfs_file(mfs("srv-c", "9")), broken, reason="test")
        self.assertTrue(plan["protect_all"])
        self.assertEqual(ServerImportFile.objects.get(filename="broken.xlsx").status, ServerImportFile.FAILED)
        self.assertEqual(ServerFinding.objects.filter(status=ServerFinding.REMEDIATED).count(), 0)

    def test_qualys_adds_details(self):
        plan = finish(self.admin, mfs_file(mfs("srv-a", "900001"), mfs("srv-b", "2")), qualys_file(
            qualys("SRV-A", "900001", "443", results="Path: C:\\Demo\\a.dll"), qualys("srv-a", "900001", "8443"),
            qualys("srv-z", "5"),
        ))
        self.assertEqual((plan["qualys_rows"], plan["qualys_matched"], plan["qualys_unmatched"]), (3, 1, 1))
        f = finding("srv-a", "900001")
        self.assertEqual(f.ports, "443/TCP, 8443/TCP")
        self.assertEqual(f.solution, "Apply the update.")
        self.assertEqual(f.results, "Path: C:\\Demo\\a.dll")
        self.assertEqual(finding("srv-b", "2").solution, "")
        self.assertFalse(Server.objects.filter(name_key="srv-z").exists())
        finish(self.admin, mfs_file(mfs("srv-a", "900001"), mfs("srv-b", "2")))
        self.assertEqual(finding("srv-a", "900001").solution, "Apply the update.")  # kept without a new Qualys file

    def test_qualys_alone_cant_be_finalized(self):
        run = draft_with(self.admin, qualys_file(qualys("srv-a", "1")))
        self.assertFalse(run.plan["has_findings"])
        self.assertIn("Upload at least one MFS12 file", lifecycle.finalize_blockers(run, run.plan)[0])

    def test_two_names_for_one_server_count_once(self):
        load_cmdb(self.admin, cmdb("web01", fqdn="web01.corp.local"))
        plan = finish(self.admin, mfs_file(mfs("web01", "1", last="11/19/2026 8:00:00 AM"), mfs("web01.corp.local", "1")))
        self.assertEqual((plan["new"], plan["servers"]), (1, 1))
        self.assertEqual(finding("web01", "1").last_detected.day, 20)

    def test_discard(self):
        run = draft_with(self.admin, mfs_file(mfs("srv-a", "1")))
        lifecycle.discard(run)
        run.refresh_from_db()
        self.assertEqual(run.status, ServerImport.DISCARDED)
        self.assertFalse(ServerFinding.objects.exists())


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class NotificationTests(Base):
    def setUp(self):
        super().setUp()
        load_cmdb(self.admin, cmdb("srv-a", "APP-1", env="Production"), cmdb("srv-b", "APP-1"))
        self.app = Application.objects.get(app_id="APP-1")
        self.app.support_team, self.app.support_emails = "Platform", "team@example.com"
        self.app.owner_email, self.app.extra_emails = "owner@example.com", "cc@example.com"
        self.app.save()
        finish(self.admin, mfs_file(mfs("srv-a", "1", "High"), mfs("srv-b", "2", "Critical", kev="Yes")))

    def test_server_email_and_its_own_follow_up(self):
        log = followups.notify_support(self.app, self.admin, module=SERVERS)
        self.assertEqual((log.status, log.module, log.vuln_count), (Notification.SENT, SERVERS, 2))
        message = mail.outbox[0]
        self.assertIn("2 open server vulnerabilities", message.subject)
        self.assertIn("1 actively exploited", message.subject)
        self.assertEqual((message.to, message.cc), (["team@example.com"], ["cc@example.com"]))
        body = message.body
        self.assertLess(body.index("QID 2"), body.index("QID 1"))  # KEV first
        name, content, _ = message.attachments[0]
        self.assertTrue(name.endswith(".csv"))
        self.assertIn("srv-b", content)
        follow_up = FollowUp.objects.get()
        self.assertEqual(follow_up.module, SERVERS)
        # A container follow-up for the same application is separate.
        container = FollowUp.objects.create(application=self.app, app_id="APP-1", module=CONTAINERS)
        followups.notify_support(self.app, self.admin, module=SERVERS)
        follow_up.refresh_from_db()
        self.assertEqual(follow_up.reminder_count, 1)
        self.assertEqual(FollowUp.objects.filter(module=CONTAINERS).get(), container)

    def test_escalation_goes_to_the_owner(self):
        followups.notify_support(self.app, self.admin, module=SERVERS)
        log = followups.escalate(FollowUp.objects.get(), self.admin)
        self.assertEqual(log.module, SERVERS)
        self.assertEqual(mail.outbox[-1].to, ["owner@example.com"])
        self.assertIn("ESCALATION", mail.outbox[-1].subject)

    def test_no_open_server_vulnerabilities(self):
        other = Application.objects.create(app_id="APP-X", support_emails="x@example.com")
        with self.assertRaises(NotificationNotAllowed):
            followups.notify_support(other, self.admin, module=SERVERS)

    def test_bulk_send_for_servers(self):
        self.client.force_login(self.admin)
        self.client.post("/applications/notify/", {"app_ids": ["APP-1"], "module": SERVERS})
        self.assertEqual(Notification.objects.get().module, SERVERS)

    def test_views(self):
        self.client.force_login(self.admin)
        response = self.client.post("/applications/APP-1/servers/notify/", {"remark": "Please patch", "include_in_email": "on"})
        self.assertRedirects(response, "/applications/APP-1/servers/", fetch_redirect_response=False)
        self.assertIn("Please patch", mail.outbox[0].body)
        follow_up = FollowUp.objects.get()
        response = self.client.post(f"/follow-ups/{follow_up.pk}/remark/", {"remark": "Called them"})
        self.assertRedirects(response, "/applications/APP-1/servers/#follow-up", fetch_redirect_response=False)
        page = self.client.get("/applications/APP-1/servers/")
        self.assertContains(page, "Called them")
        self.assertNotContains(self.client.get("/applications/APP-1/"), "Called them")
        self.assertContains(self.client.get("/notifications/?module=servers"), "Servers")


class ApplicationTabTests(Base):
    def setUp(self):
        super().setUp()
        load_cmdb(self.admin, cmdb("srv-a", "APP-S", env="Production"), cmdb("srv-b", "APP-S"), cmdb("srv-c", "APP-BOTH", env="Test"))
        finish(self.admin, mfs_file(mfs("srv-a", "1", "Critical", kev="Yes"), mfs("srv-c", "2")))
        AlertSummary.objects.create(owner_app_id="APP-C", cloud_account_id=1, status="open", severity="High", total=4)
        AlertSummary.objects.create(owner_app_id="APP-BOTH", cloud_account_id=1, status="open", severity="Low", total=1)
        Application.objects.create(app_id="APP-NEW", support_emails="new@example.com")
        Application.objects.filter(app_id="APP-S").update(support_emails="s@example.com")
        self.client.force_login(self.admin)

    def ids(self, path):
        return [row["app_id"] for row in self.client.get(path).context["page"]]

    def test_each_tab_lists_its_own_applications(self):
        self.assertEqual(sorted(self.ids("/applications/")), ["APP-BOTH", "APP-C", "APP-NEW"])
        self.assertEqual(sorted(self.ids("/applications/?tab=servers")), ["APP-BOTH", "APP-NEW", "APP-S"])
        page = self.client.get("/applications/?tab=servers")
        row = next(r for r in page.context["page"] if r["app_id"] == "APP-S")
        self.assertEqual(
            (row["servers"], row["servers_open"], row["open"], row["critical"], row["kev"]), (2, 1, 1, 1, 1)
        )
        self.assertEqual([n for _, _, n in page.context["tabs"]], [5, 2])
        self.assertContains(page, '<input type="hidden" name="module" value="servers">')
        self.assertContains(page, "Send server vulnerabilities to support")
        self.assertContains(page, 'href="/applications/APP-S/servers/"')
        self.assertContains(self.client.get("/applications/"), '<input type="hidden" name="module" value="containers">')

    def test_server_tab_filters(self):
        self.assertEqual(self.ids("/applications/?tab=servers&kev=yes"), ["APP-S"])
        self.assertEqual(self.ids("/applications/?tab=servers&severity=Critical"), ["APP-S"])
        self.assertEqual(self.ids("/applications/?tab=servers&env=Production&status=with_vulns"), ["APP-S"])
        self.assertEqual(self.ids("/applications/?tab=servers&q=app-both"), ["APP-BOTH"])
        self.assertEqual(self.ids("/applications/?tab=servers&notified=never&status=no_email"), ["APP-BOTH"])

    def test_navigation(self):
        page = self.client.get("/applications/")
        self.assertContains(page, 'href="/cloud-accounts/?state=all">Cloud accounts</a>')
        self.assertContains(page, 'href="/cloud-accounts/?state=needs">Needs assignment')
        self.assertContains(page, 'href="/imports/">Upload Data')
        user = User.objects.create_user("u@example.com", "pw-Example-123", role=Role.objects.get(key=Role.USER))
        self.client.force_login(user)
        self.assertNotContains(self.client.get("/applications/"), "Cloud Accounts")


class AppPageListTests(Base):
    """The cloud account list on an app's Containers tab and the server list on its Servers tab."""

    def setUp(self):
        super().setUp()
        load_cmdb(self.admin, *[cmdb(f"web-{n:02d}", "APP-L", env="Test" if n == 7 else "Production") for n in range(1, 13)])
        self.app = Application.objects.get(app_id="APP-L")
        for n in range(1, 13):
            CloudAccount.objects.create(
                account_id=f"1000000000{n:02d}", account_name=f"payments-{n:02d}", provider="AWS", application=self.app
            )
        self.client.force_login(self.admin)

    def test_servers_are_paged_and_searchable(self):
        page = self.client.get("/applications/APP-L/servers/")
        self.assertEqual(len(page.context["server_page"]["page"]), 10)
        self.assertContains(page, 'name="srv_q"')
        self.assertContains(page, "srv_page=2#servers")
        second = self.client.get("/applications/APP-L/servers/?srv_page=2&status=all")
        self.assertEqual(len(second.context["server_page"]["page"]), 2)
        self.assertEqual(second.context["params"]["status"], "all")  # the finding filters are untouched
        found = self.client.get("/applications/APP-L/servers/?srv_q=WEB-03")
        self.assertEqual([s.name for s in found.context["server_page"]["page"]], ["web-03"])
        self.assertContains(found, "(1 of 12)")
        by_env = self.client.get("/applications/APP-L/servers/?srv_q=test")
        self.assertEqual([s.name for s in by_env.context["server_page"]["page"]], ["web-07"])
        self.assertContains(self.client.get("/applications/APP-L/servers/?srv_q=nothing"), "No servers match")

    def test_cloud_accounts_are_paged_and_searchable(self):
        page = self.client.get("/applications/APP-L/")
        self.assertEqual(len(page.context["accounts"]["page"]), 10)
        self.assertContains(page, 'name="acct_q"')
        self.assertEqual(len(self.client.get("/applications/APP-L/?acct_page=2").context["accounts"]["page"]), 2)
        found = self.client.get("/applications/APP-L/?acct_q=100000000005")
        self.assertEqual([a.account_name for a in found.context["accounts"]["page"]], ["payments-05"])
        self.assertContains(found, "(1 of 12)")
        self.assertEqual(self.client.get("/applications/APP-L/?acct_q=PAYMENTS-1").context["accounts"]["page"].paginator.count, 3)
        self.assertContains(self.client.get("/applications/APP-L/?acct_q=nothing"), "No cloud accounts match")


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class SendBatchTests(Base):
    """Bulk sends: one checklist row per application, safe to resume, and never blocking other jobs for long."""

    def setUp(self):
        super().setUp()
        load_cmdb(self.admin, cmdb("srv-a", "APP-1"), cmdb("srv-b", "APP-2"), cmdb("srv-c", "APP-3"))
        Application.objects.filter(app_id__in=["APP-1", "APP-2"]).update(support_emails="team@example.com")
        finish(self.admin, mfs_file(mfs("srv-a", "1"), mfs("srv-b", "2"), mfs("srv-c", "3")))
        self.set_rate(600)  # keep the tests fast
        self.client.force_login(self.admin)

    def set_rate(self, per_minute):
        cfg = EmailSettings.load()
        cfg.emails_per_minute = per_minute
        cfg.save()

    def test_bulk_send_runs_as_a_batch_with_a_row_per_app(self):
        response = self.client.post(
            "/applications/notify/", {"app_ids": ["APP-1", "APP-2", "APP-3", "APP-1"], "module": SERVERS}
        )
        batch = SendBatch.objects.get()
        self.assertRedirects(response, f"/notifications/batches/{batch.pk}/", fetch_redirect_response=False)
        self.assertEqual((batch.status, batch.total, batch.module), (SendBatch.DONE, 3, SERVERS))
        rows = {i.app_id: i for i in batch.items.all()}
        self.assertEqual([rows[a].status for a in ("APP-1", "APP-2", "APP-3")], ["sent", "sent", "skipped"])
        self.assertIn("no team email", rows["APP-3"].note)
        self.assertEqual((rows["APP-1"].kind, rows["APP-1"].vuln_count), (Notification.SUPPORT, 1))
        self.assertRegex(rows["APP-1"].attachment, r"^CSV \d+ KB$")
        self.assertEqual(rows["APP-1"].notification.attachment, rows["APP-1"].attachment)
        self.assertEqual(len(mail.outbox), 2)
        page = self.client.get(f"/notifications/batches/{batch.pk}/")
        self.assertContains(page, "3 of 3 done")
        self.assertContains(page, 'data-done="1"')
        self.assertContains(self.client.get("/notifications/"), rows["APP-1"].attachment)

    def test_failed_email_is_one_failed_row(self):
        with mock.patch("django.core.mail.EmailMultiAlternatives.send", side_effect=OSError("Connection refused")):
            batch = batches.create(["APP-1", "APP-2"], SERVERS, "", False, self.admin)
        self.assertEqual(sorted(batch.items.values_list("status", flat=True)), ["failed", "failed"])
        self.assertEqual(batch.items.first().note, "Connection refused")
        self.assertIn("failed 2", batches.summary(batch))

    def test_restart_resumes_without_sending_twice(self):
        batch = SendBatch.objects.create(module=SERVERS, total=3, created_by=self.admin, status=SendBatch.RUNNING)
        started = timezone.now()
        SendItem.objects.create(batch=batch, position=1, app_id="APP-1", status=SendItem.SENDING, started_at=started)
        SendItem.objects.create(batch=batch, position=2, app_id="APP-2", status=SendItem.SENDING, started_at=started)
        SendItem.objects.create(batch=batch, position=3, app_id="APP-3")
        # APP-1's email went out and was logged before the restart; APP-2's was cut off mid-send.
        sent = followups.notify_support(Application.objects.get(app_id="APP-1"), self.admin, module=SERVERS)
        mail.outbox.clear()
        batches.run(batch.pk)
        rows = {i.app_id: i for i in batch.items.all()}
        self.assertEqual((rows["APP-1"].status, rows["APP-1"].notification), (SendItem.SENT, sent))
        self.assertEqual(rows["APP-2"].status, SendItem.CHECK)
        self.assertEqual(rows["APP-3"].status, SendItem.SKIPPED)
        # Nothing was sent to the teams again; the only email is the summary to whoever started the batch.
        self.assertEqual([(m.to, m.subject) for m in mail.outbox], [(["admin@example.com"], f"[Herald] Batch #{batch.pk} finished: 1 to check")])
        self.assertIn(f"/notifications/batches/{batch.pk}/", mail.outbox[0].body)
        batch.refresh_from_db()
        self.assertEqual(batch.status, SendBatch.DONE)
        self.assertContains(self.client.get(f"/notifications/batches/{batch.pk}/"), "1 email to check")

    @override_settings(HERALD_JOBS_EAGER=False)
    def test_a_long_batch_lets_other_jobs_run(self):
        batch = batches.create(["APP-1", "APP-2", "APP-3"], SERVERS, "", False, self.admin)
        waiting_import = Job.objects.create(kind=jobs.SUMMARIES)
        first = jobs.claim()
        self.assertEqual((first.kind, first.payload), (jobs.SEND_BATCH, {"batch": batch.pk}))
        self.assertIn("1 of 3 done so far", batches.run(batch.pk, seconds=0))
        follow_on = Job.objects.filter(kind=jobs.SEND_BATCH, status=Job.QUEUED).get()
        self.assertGreater(follow_on.pk, waiting_import.pk)  # the waiting job goes first
        self.assertEqual(batch.items.filter(status=SendItem.WAITING).count(), 2)

    @override_settings(HERALD_JOBS_EAGER=False)
    def test_a_job_that_crashed_twice_hands_over_the_rest(self):
        batch = batches.create(["APP-1", "APP-2"], SERVERS, "", False, self.admin)
        job = jobs.claim()
        batch.items.filter(app_id="APP-1").update(status=SendItem.SENDING, started_at=timezone.now())
        jobs._failed(job, "The worker stopped twice while running this job.")
        self.assertEqual(batch.items.get(app_id="APP-1").status, SendItem.CHECK)
        self.assertIn("stopped twice", batch.items.get(app_id="APP-1").note)
        self.assertTrue(Job.objects.filter(kind=jobs.SEND_BATCH, status=Job.QUEUED).exists())

    def test_emails_are_spaced_by_the_per_minute_limit_over_one_connection(self):
        self.set_rate(20)
        Application.objects.filter(app_id="APP-3").update(support_emails="team@example.com")
        batch = SendBatch.objects.create(module=SERVERS, total=4, created_by=self.admin)
        for n, app_id in enumerate(["APP-1", "APP-X", "APP-2", "APP-3"], start=1):
            SendItem.objects.create(batch=batch, position=n, app_id=app_id)
        waits = []
        batches.Throttle.reset()
        backend = get_connection()
        with mock.patch("vulns.batches.get_connection", return_value=backend) as opened, \
                mock.patch.object(backend, "send_messages", wraps=backend.send_messages) as sent:
            batches.run(batch.pk, sleep=waits.append)
        self.assertEqual(opened.call_count, 1)  # one connection for the slice
        self.assertEqual(sent.call_count, 3)
        self.assertEqual(len(waits), 2)  # APP-X was skipped, so it didn't wait
        self.assertTrue(all(2.5 < w <= 3 for w in waits), waits)  # 60 / 20 seconds apart
        self.assertEqual(batches.progress(batch)["eta_minutes"], 0)

    @override_settings(HERALD_JOBS_EAGER=False)
    def test_pause_resume_and_cancel(self):
        batch = batches.create(["APP-1", "APP-2", "APP-3"], SERVERS, "", False, self.admin)
        self.client.post(f"/notifications/batches/{batch.pk}/pause/")
        batch.refresh_from_db()
        self.assertEqual(batch.status, SendBatch.PAUSED)
        batches.run(batch.pk)  # the worker picks up the queued job but sends nothing while paused
        self.assertEqual(batch.items.filter(status=SendItem.WAITING).count(), 3)  # nothing went out
        self.assertContains(self.client.get(f"/notifications/batches/{batch.pk}/"), "Resume")
        self.client.post(f"/notifications/batches/{batch.pk}/resume/")
        batch.refresh_from_db()
        self.assertEqual(batch.status, SendBatch.RUNNING)
        self.assertEqual(Job.objects.filter(kind=jobs.SEND_BATCH, status=Job.QUEUED).count(), 1)  # one job, not two
        batches.run(batch.pk, seconds=0)  # sends APP-1, then hands over
        response = self.client.post(f"/notifications/batches/{batch.pk}/cancel/", follow=True)
        self.assertContains(response, "Cancelled 2 emails not sent yet.")
        batch.refresh_from_db()
        self.assertEqual(batch.status, SendBatch.DONE)
        self.assertEqual(sorted(batch.items.values_list("status", flat=True)), ["cancelled", "cancelled", "sent"])
        batches.run(batch.pk)  # the queued job finds nothing left to send
        self.assertEqual(len(mail.outbox), 1)

    def test_retry_failed_and_send_again(self):
        with mock.patch("django.core.mail.EmailMultiAlternatives.send", side_effect=OSError("Connection refused")):
            batch = batches.create(["APP-1", "APP-2"], SERVERS, "", False, self.admin)
        self.assertEqual(batch.items.filter(status=SendItem.FAILED).count(), 2)
        self.assertContains(self.client.get(f"/notifications/batches/{batch.pk}/"), "Retry failed (2)")
        self.client.post(f"/notifications/batches/{batch.pk}/retry/")
        batch.refresh_from_db()
        self.assertEqual((batch.status, batch.items.filter(status=SendItem.SENT).count()), (SendBatch.DONE, 2))
        self.assertEqual(Notification.objects.filter(status=Notification.FAILED).count(), 2)  # earlier attempts kept
        item = batch.items.get(app_id="APP-1")
        SendItem.objects.filter(pk=item.pk).update(status=SendItem.CHECK)
        operation = User.objects.create_user("o@example.com", "pw-Example-123", role=Role.objects.get(key=Role.OPERATION))
        self.client.force_login(operation)
        self.assertEqual(self.client.post(f"/notifications/batches/{batch.pk}/items/{item.pk}/send-again/").status_code, 403)
        self.client.force_login(self.admin)
        self.client.post(f"/notifications/batches/{batch.pk}/items/{item.pk}/send-again/")
        item.refresh_from_db()
        self.assertEqual((item.status, item.kind), (SendItem.SENT, Notification.REMINDER))

    def test_check_before_sending(self):
        followups.notify_support(Application.objects.get(app_id="APP-2"), self.admin, module=SERVERS)
        sent_before = Notification.objects.count()
        page = self.client.post(
            "/applications/notify/check/",
            {"app_ids": ["APP-1", "APP-2", "APP-3", "APP-NOPE"], "module": SERVERS, "remark": "Soon", "include_in_email": "on"},
        )
        plan = page.context["plan"]
        self.assertEqual((plan["first"], plan["reminder"], plan["to_send"]), (["APP-1"], ["APP-2"], 2))
        self.assertEqual(plan["skipped"]["no_email"], ["APP-3"])
        self.assertEqual(plan["skipped"]["unregistered"], ["APP-NOPE"])
        self.assertContains(page, "Start sending 2 emails")
        self.assertContains(page, '<input type="hidden" name="include_in_email" value="on">')
        self.assertEqual((Notification.objects.count(), SendBatch.objects.count()), (sent_before, 0))  # nothing sent yet
        self.assertContains(self.client.get("/applications/?tab=servers"), 'formaction="/applications/notify/check/"')

    def test_a_follow_up_opened_while_sending_gets_the_reminder(self):
        app = Application.objects.get(app_id="APP-1")
        real = followups._sender(SERVERS)

        def racing_sender(*args, **kwargs):  # another send opens the follow-up while this email goes out
            FollowUp.objects.create(application=app, app_id=app.app_id, module=SERVERS, waiting_since=timezone.now())
            return real(*args, **kwargs)

        with mock.patch("vulns.followups._sender", return_value=racing_sender):
            log = followups.notify_support(app, self.admin, module=SERVERS)
        follow_up = FollowUp.objects.get(module=SERVERS)
        self.assertEqual((log.follow_up, follow_up.reminder_count), (follow_up, 1))

    @override_settings(HERALD_JOBS_EAGER=False)
    def test_single_send_is_queued_and_its_card_updates(self):
        response = self.client.post("/applications/APP-1/servers/notify/", {"remark": "Today please"}, follow=True)
        self.assertContains(response, "Email for APP-1 queued.")
        self.assertEqual(len(mail.outbox), 0)  # the page didn't wait for the mail server
        batch = SendBatch.objects.get()
        self.assertEqual((batch.source, batch.total, batch.module), (SendBatch.SINGLE, 1, SERVERS))
        self.assertContains(response, "Emails sent from this page")
        self.assertContains(response, 'data-pending="1"')
        batches.run(batch.pk)
        card = self.client.get("/applications/APP-1/sends/?module=servers")
        self.assertContains(card, 'data-pending="0"')
        self.assertContains(card, "Sent")
        self.assertContains(card, "team@example.com")
        self.assertEqual(len(mail.outbox), 1)
        # A single send isn't a bulk send: no top-bar pill, and listed under Single sends.
        self.assertNotContains(self.client.get("/notifications/batches/"), f"#{batch.pk}<")
        self.assertContains(self.client.get("/notifications/batches/?source=single"), "Single send · APP-1")

    @override_settings(HERALD_JOBS_EAGER=False)
    def test_single_send_refused_at_once(self):
        response = self.client.post("/applications/APP-3/servers/notify/", follow=True)
        self.assertContains(response, "APP-3 has no team email.")
        self.assertFalse(SendBatch.objects.exists())

    @override_settings(HERALD_JOBS_EAGER=False)
    def test_escalation_is_queued(self):
        Application.objects.filter(app_id="APP-1").update(owner_email="owner@example.com")
        followups.notify_support(Application.objects.get(app_id="APP-1"), self.admin, module=SERVERS)
        follow_up = FollowUp.objects.get()
        followups.record_response(follow_up, self.admin, "Team", timezone.localdate(), "Working on it")
        refused = self.client.post(f"/follow-ups/{follow_up.pk}/escalate/", follow=True)
        self.assertContains(refused, "a reason is required")
        self.assertFalse(SendBatch.objects.exists())
        self.client.post(f"/follow-ups/{follow_up.pk}/escalate/", {"remark": "No fix after two weeks"})
        batch = SendBatch.objects.get()
        self.assertEqual((batch.source, batch.follow_up), (SendBatch.ESCALATION, follow_up))
        mail.outbox.clear()
        batches.run(batch.pk)
        follow_up.refresh_from_db()
        self.assertEqual(follow_up.status, FollowUp.ESCALATED)
        self.assertEqual(batch.items.get().kind, Notification.ESCALATION)
        self.assertEqual(mail.outbox[0].to, ["owner@example.com"])

    @override_settings(HERALD_JOBS_EAGER=False)
    def test_top_bar_shows_a_running_bulk_send(self):
        batch = batches.create(["APP-1", "APP-2"], SERVERS, "", False, self.admin)
        self.assertContains(self.client.get("/"), "Sending 0 / 2")
        batches.pause(batch)
        self.assertContains(self.client.get("/"), "Paused 0 / 2")
        batches.cancel(batch, self.admin)
        self.assertNotContains(self.client.get("/"), "0 / 2")

    def test_summary_email_only_when_something_needs_attention(self):
        batches.create(["APP-1", "APP-2"], SERVERS, "", False, self.admin)
        self.assertNotIn(["admin@example.com"], [m.to for m in mail.outbox])  # all sent: no summary
        mail.outbox.clear()
        with mock.patch("django.core.mail.EmailMultiAlternatives.send", side_effect=OSError("Connection refused")):
            batch = batches.create(["APP-1", "APP-2"], SERVERS, "", False, self.admin)
        self.assertEqual(mail.outbox[-1].subject, f"[Herald] Batch #{batch.pk} finished: 2 failed")
        self.assertIn("Retry failed", mail.outbox[-1].body)

    def test_the_limit_holds_across_batches(self):
        self.set_rate(20)
        batches.Throttle.reset()
        first = SendBatch.objects.create(module=SERVERS, total=1, created_by=self.admin, source=SendBatch.SINGLE)
        SendItem.objects.create(batch=first, position=1, app_id="APP-1")
        second = SendBatch.objects.create(module=SERVERS, total=1, created_by=self.admin, source=SendBatch.SINGLE)
        SendItem.objects.create(batch=second, position=1, app_id="APP-2")
        waits = []
        batches.run(first.pk, sleep=waits.append)
        batches.run(second.pk, sleep=waits.append)
        self.assertEqual(len(waits), 1)  # the second batch's email waited for the first one's

    def test_emails_per_minute_setting(self):
        page = self.client.get("/settings/email/")
        self.assertContains(page, "Emails per minute")
        self.assertContains(page, 'e.g. &quot;Herald &lt;herald@example.com&gt;&quot;')  # shown as text, not eaten as HTML
        self.assertContains(self.client.get(reverse("password_change")), "<li>")  # Django's password rules still a list
        self.assertEqual(EmailSettings.load().emails_per_minute, 600)

    def test_pages_and_access(self):
        batch = batches.create(["APP-1", "APP-3"], SERVERS, "Patch this week", True, self.admin)
        newer = batches.create(["APP-2"], SERVERS, "", False, self.admin)
        listing = self.client.get("/notifications/batches/")
        self.assertEqual([b.pk for b in listing.context["page"]], [newer.pk, batch.pk])  # newest first
        detail = f"/notifications/batches/{batch.pk}/"
        self.assertContains(self.client.get(detail), "Patch this week")
        partial = self.client.get(detail + "?partial=1&show=skipped")
        self.assertNotContains(partial, "<html")
        self.assertContains(partial, "APP-3")
        self.assertNotContains(partial, "partial=1")  # links on the refreshed part don't keep the flag
        self.assertNotContains(self.client.get(detail + "?show=sent"), "APP-3")
        user = User.objects.create_user("u@example.com", "pw-Example-123", role=Role.objects.get(key=Role.USER))
        operation = User.objects.create_user("o@example.com", "pw-Example-123", role=Role.objects.get(key=Role.OPERATION))
        self.client.force_login(user)
        self.assertEqual(self.client.get(detail).status_code, 403)
        self.assertNotContains(self.client.get("/notifications/"), "Batches")
        self.client.force_login(operation)
        self.assertEqual(self.client.get(detail).status_code, 200)


class AccessAndPageTests(Base):
    def setUp(self):
        super().setUp()
        load_cmdb(self.admin, cmdb("mine", "APP-1"), cmdb("theirs", "APP-2"))
        Application.objects.filter(app_id="APP-1").update(support_emails="user@example.com")
        finish(self.admin, mfs_file(mfs("mine", "1"), mfs("theirs", "2"), mfs("stray", "3")), qualys_file(qualys("mine", "1")))
        self.user = User.objects.create_user("user@example.com", "pw-Example-123", role=Role.objects.get(key=Role.USER))
        self.operation = User.objects.create_user(
            "op@example.com", "pw-Example-123", role=Role.objects.get(key=Role.OPERATION)
        )

    def test_user_sees_only_own_servers(self):
        self.client.force_login(self.user)
        mine, theirs = Server.objects.get(name="mine"), Server.objects.get(name="theirs")
        self.assertEqual(self.client.get(f"/servers/{mine.pk}/").status_code, 200)
        self.assertEqual(self.client.get(f"/servers/{theirs.pk}/").status_code, 404)
        self.assertEqual(self.client.get("/applications/APP-2/servers/").status_code, 404)
        listing = self.client.get("/servers/?state=all")
        self.assertContains(listing, "mine")
        self.assertNotContains(listing, "theirs")
        self.assertNotContains(listing, "stray")
        self.assertContains(self.client.get("/dashboard/servers/"), "Showing only")
        for path in ("/servers/imports/", "/servers/cmdb/", "/servers/app-search/"):
            self.assertEqual(self.client.get(path).status_code, 403)

    def test_operation_assigns_unassigned_servers(self):
        self.client.force_login(self.operation)
        stray = Server.objects.get(name="stray")
        self.assertContains(self.client.get("/servers/?state=unassigned"), "stray")
        self.assertEqual(self.client.get("/servers/app-search/?q=APP").json()["matches"][0]["app_id"], "APP-1")
        app = Application.objects.get(app_id="APP-1")
        self.client.post("/servers/assign/", {"server_ids": [stray.pk], "application": app.pk})
        stray.refresh_from_db()
        self.assertEqual((stray.app_id, stray.manual_app_id), ("APP-1", "APP-1"))
        self.assertEqual(stray.assignments.get().new_app_id, "APP-1")
        self.assertEqual(self.client.get("/servers/imports/").status_code, 403)

    def test_pages(self):
        self.client.force_login(self.admin)
        server = Server.objects.get(name="mine")
        run = ServerImport.objects.get()
        cmdb_item = InventoryImport.objects.first()
        pages = [
            "/dashboard/servers/", "/", "/servers/", "/servers/?state=unassigned", "/servers/?state=not_in_cmdb",
            "/servers/?state=all&q=mine&kev=yes", f"/servers/{server.pk}/", f"/servers/{server.pk}/?status=all&q=1",
            "/applications/APP-1/servers/", "/applications/APP-1/servers/?status=remediated&severity=High",
            "/applications/APP-1/", "/servers/imports/", f"/servers/imports/{run.pk}/", "/servers/cmdb/",
            f"/servers/cmdb/{cmdb_item.pk}/", f"/servers/cmdb/{cmdb_item.pk}/?show=unchanged", "/notifications/",
        ]
        for path in pages:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)
        page = self.client.get("/applications/APP-1/servers/")
        self.assertContains(page, "Apply the update.")
        self.assertContains(page, 'href="/applications/APP-1/servers/"')
        export = self.client.get("/applications/APP-1/servers/export.csv")
        rows = list(csv.reader(io.StringIO(b"".join(export.streaming_content).decode())))
        self.assertEqual((rows[0][0], rows[1][0], len(rows)), ("Server", "mine", 2))
        listing = self.client.get("/servers/?state=all")
        self.assertEqual(listing.context["environments"], ["Production"])  # each value once
        self.assertEqual(listing.context["classes"], ["Linux Server"])
        dashboard = self.client.get("/dashboard/servers/")
        self.assertEqual(dashboard.context["open_count"], 3)
        self.assertEqual(dashboard.context["unassigned_findings"], 1)

    def test_upload_flow_through_views(self):
        self.client.force_login(self.admin)
        response = self.client.post("/servers/imports/", {"file": mfs_file(mfs("mine", "1"), mfs("mine", "5"))})
        run = ServerImport.objects.get(status=ServerImport.DRAFT)
        self.assertRedirects(response, f"/servers/imports/{run.pk}/")
        self.client.post(f"/servers/imports/{run.pk}/add/", {"file": qualys_file(qualys("mine", "5"))})
        self.assertEqual(run.files.count(), 2)
        page = self.client.get(f"/servers/imports/{run.pk}/")
        self.assertContains(page, "Will be marked remediated")
        planned = self.client.get(f"/servers/imports/{run.pk}/will-be-remediated.csv")
        self.assertIn("theirs", b"".join(planned.streaming_content).decode())
        response = self.client.post(f"/servers/imports/{run.pk}/finalize/", {})
        self.assertEqual(ServerImport.objects.get(pk=run.pk).status, ServerImport.DRAFT)  # needs the total or a reason
        self.client.post(f"/servers/imports/{run.pk}/expected/", {"expected_total": "2"})
        self.client.post(f"/servers/imports/{run.pk}/finalize/", {"confirm_text": CONFIRM})
        run.refresh_from_db()
        self.assertEqual((run.status, run.new_count, run.remediated_count), (ServerImport.FINALIZED, 1, 2))
        self.assertEqual(finding("mine", "5").solution, "Apply the update.")
        self.assertFalse(Job.objects.filter(status=Job.FAILED).exists())

    def test_cmdb_views(self):
        self.client.force_login(self.admin)
        response = self.client.post("/servers/cmdb/", {"file": cmdb_file(cmdb("mine", "APP-3"), cmdb("brand-new", "APP-3"))})
        item = InventoryImport.objects.first()
        self.assertRedirects(response, f"/servers/cmdb/{item.pk}/")
        self.assertContains(self.client.get(f"/servers/cmdb/{item.pk}/"), "brand-new")
        self.client.post(f"/servers/cmdb/{item.pk}/apply/")
        item.refresh_from_db()
        self.assertEqual(item.status, InventoryImport.APPLIED)
        self.assertEqual(Server.objects.get(name="mine").app_id, "APP-3")
        self.assertEqual(AlertSummary.objects.count(), 0)  # containers are untouched
        discard = inventory.start(cmdb_file(cmdb("x")), self.admin)
        self.client.post(f"/servers/cmdb/{discard.pk}/discard/")
        self.assertFalse(InventoryImport.objects.filter(pk=discard.pk).exists())
