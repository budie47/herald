import io
import zipfile
from datetime import timedelta

import pytest
from django.core import mail
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from apps.applications.models import Application, ContactRole
from apps.core.models import AuditEvent, SiteSettings
from apps.dashboard import services as dashboard_services
from apps.notifications import content, selectors, services
from apps.notifications.models import (
    BatchStatus,
    EventKind,
    FollowUp,
    FollowUpStatus,
    NotificationKind,
    NotificationStatus,
    SendBatch,
    Source,
)

from .conftest import queued, signed_in
from .factories import import_qualys, import_salus, make_app, make_contact, make_server, qualys_row, salus_row

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def reset_throttle():
    services.Throttle.last = None
    yield
    services.Throttle.last = None


def _salus_day(days_ago):
    return (timezone.localdate() - timedelta(days=days_ago)).strftime("%d %B %Y")


def _qualys_time(days_ago):
    return (timezone.localtime() - timedelta(days=days_ago)).strftime("%b %d, %Y %I:%M %p")


def _run(batch):
    services.run_batch(batch.pk, sleep=lambda _: None)
    batch.refresh_from_db()
    return batch


@pytest.fixture
def cloud_app(administrator):
    """APP-1 with two open cloud findings (one Critical past SLO, one High) and support + owner contacts."""
    import_salus(
        [
            salus_row(
                "CLD-1",
                App_ID="APP-1",
                Severity="Critical",
                Package="=cmd()",
                SLO_Date=_salus_day(3),
                Alert_Opened=_salus_day(20),
                Last_Scan=_salus_day(1),
            ),
            salus_row(
                "CLD-2",
                App_ID="APP-1",
                Severity="High",
                Asset_ID="i-0002",
                SLO_Date=_salus_day(-20),
                Alert_Opened=_salus_day(5),
                Last_Scan=_salus_day(1),
            ),
        ],
        administrator,
    )
    app = Application.objects.get(app_id="APP-1")
    # Herald's own Support team replaces the one Salus filled in from its Technical contact.
    app.contacts.filter(role=ContactRole.SUPPORT).delete()
    make_contact(app, "support@example.com", ContactRole.SUPPORT)
    make_contact(app, "owner@example.com", ContactRole.OWNER)
    make_contact(app, "cc@example.com", ContactRole.OTHER)
    dashboard_services.refresh()
    return app


@pytest.fixture
def server_app(administrator):
    """APP-S with an active server (one Critical past SLO) and a retired server (one High)."""
    app = make_app("APP-S", name="Payments")
    make_contact(app, "srv-team@example.com", ContactRole.SUPPORT)
    make_contact(app, "srv-owner@example.com", ContactRole.OWNER)
    make_server("srv-live", app, ip_addresses=["192.0.2.10"])
    make_server("srv-old", app, operational_status="Retired", ip_addresses=["192.0.2.11"])
    import_qualys(
        [
            qualys_row(
                "10",
                38173,
                Asset_Name="srv-live",
                Asset_IPV4="192.0.2.10",
                Severity="5",
                Port="443",
                Protocol="TCP",
                First_Detected=_qualys_time(20),
                Last_Detected=_qualys_time(1),
            ),
            qualys_row(
                "11",
                38174,
                Asset_Name="srv-old",
                Asset_IPV4="192.0.2.11",
                Severity="4",
                First_Detected=_qualys_time(5),
                Last_Detected=_qualys_time(1),
            ),
        ],
        administrator,
    )
    dashboard_services.refresh()
    return app


# Recipients and email content -------------------------------------------------------------------------------------


def test_recipients_go_to_support_copy_also_notify_and_deduplicate():
    app = make_app("APP-R")
    make_contact(app, "group@example.com", ContactRole.GROUP)
    make_contact(app, "other@example.com", ContactRole.OTHER)
    # Group contacts are never emailed: without a Support team there is nobody to send to.
    assert content.recipients(app) == ([], ["other@example.com"])

    make_contact(app, "support@example.com", ContactRole.SUPPORT)
    make_contact(app, "support@example.com", ContactRole.OTHER)
    assert content.recipients(app) == (["support@example.com"], ["other@example.com"])

    make_contact(app, "owner@example.com", ContactRole.OWNER)
    make_contact(app, "owner@example.com", ContactRole.OTHER)
    assert content.recipients(app, to_owner=True) == (
        ["owner@example.com"],
        ["support@example.com", "other@example.com"],
    )


def test_cloud_email_has_html_text_and_formula_safe_csv(cloud_app, administrator, smtp):
    batch = services.queue(
        actor=administrator,
        source=Source.CLOUD,
        app_ids=["APP-1"],
        remark="Please patch before Friday.",
    )
    _run(batch)

    assert len(mail.outbox) == 1
    msg = mail.outbox[0]
    assert msg.to == ["support@example.com"]
    assert msg.cc == ["cc@example.com"]
    assert msg.reply_to == [administrator.email]
    assert "[Herald] APP-1: 2 open cloud findings (1 past SLO)" == msg.subject
    assert "Please patch before Friday." in msg.body
    assert len(msg.alternatives) == 1
    html, mime = msg.alternatives[0]
    assert mime == "text/html"
    assert "APP-1" in html
    assert "Please patch before Friday." in html

    assert len(msg.attachments) == 1
    filename, raw, mimetype = msg.attachments[0]
    assert filename.endswith(".csv")
    assert mimetype == "text/csv"
    text = raw.decode("utf-8-sig") if isinstance(raw, bytes) else raw.lstrip("\ufeff")
    assert "'=cmd()" in text  # formula-safe CSV


def test_server_email_excludes_retired_servers_and_notes_count(server_app, administrator, smtp):
    batch = services.queue(actor=administrator, source=Source.SERVER, app_ids=["APP-S"])
    _run(batch)

    assert len(mail.outbox) == 1
    msg = mail.outbox[0]
    assert "[Herald] APP-S: 1 open server finding (1 past SLO)" == msg.subject
    assert "srv-live" in msg.body
    assert "srv-old" not in msg.body
    assert "1 open finding on servers CMDB marks retired is not included." in msg.body

    _, raw, _ = msg.attachments[0]
    csv_text = raw.decode("utf-8-sig") if isinstance(raw, bytes) else raw.lstrip("\ufeff")
    assert "srv-live" in csv_text
    assert "srv-old" not in csv_text


def test_attachment_zips_then_falls_back_to_link_only(cloud_app, smtp, monkeypatch):
    site = SiteSettings.load()
    # Force raw CSV over the limit so it compresses to ZIP.
    msg = mail.EmailMultiAlternatives(subject="t", body="", from_email=site.smtp_sender, to=["a@example.com"])
    attached, label = content.attach_csv(msg, cloud_app, Source.CLOUD, limit_mb=0, now=timezone.now())
    assert attached is False
    assert label.startswith("Link only (")
    assert msg.attachments == []

    # Force a size where raw CSV exceeds the limit, but ZIP fits.
    big_rows = [["x" * 200] * 10 for _ in range(40)]
    monkeypatch.setattr(content, "cloud_rows", lambda qs: (["c"] * 10, iter(big_rows)))
    msg2 = mail.EmailMultiAlternatives(
        subject="t", body="", from_email=site.smtp_sender, to=["a@example.com"]
    )
    attached2, label2 = content.attach_csv(msg2, cloud_app, Source.CLOUD, limit_mb=0.05, now=timezone.now())
    assert attached2 is True
    assert label2.startswith("ZIP ")
    name, data, mime = msg2.attachments[0]
    assert name.endswith(".zip")
    assert mime == "application/zip"
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        assert len(zf.namelist()) == 1


# Queueing, sending, throttling and failure handling ---------------------------------------------------------------


def test_queue_deduplicates_case_insensitively_and_skips_unknown(
    cloud_app, administrator, jobs, django_capture_on_commit_callbacks
):
    with django_capture_on_commit_callbacks(execute=True):
        batch = services.queue(
            actor=administrator,
            source=Source.CLOUD,
            app_ids=["app-1", "APP-1", "NO-SUCH-APP", ""],
            description="Test batch",
        )
    assert batch.total == 2
    items = list(batch.items.order_by("position"))
    assert items[0].app_id == "APP-1"
    assert items[0].status == NotificationStatus.WAITING
    assert items[1].app_id == "NO-SUCH-APP"
    assert items[1].status == NotificationStatus.SKIPPED
    assert "registered" in items[1].reason
    assert len(queued(jobs, "send_batch")) == 1
    assert AuditEvent.objects.filter(action="notifications.queued", target_id=str(batch.pk)).exists()


def test_queue_rejects_empty_app_list(administrator):
    with pytest.raises(ValidationError):
        services.queue(actor=administrator, source=Source.CLOUD, app_ids=["", "  "])


def test_first_email_opens_follow_up_and_second_sends_reminder(cloud_app, administrator, smtp):
    b1 = _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    assert b1.status == BatchStatus.DONE
    item1 = b1.items.get()
    assert item1.status == NotificationStatus.SENT
    assert item1.kind == NotificationKind.NOTICE
    assert item1.open_count == 2
    assert item1.overdue_count == 1

    f = FollowUp.objects.get(application=cloud_app, source=Source.CLOUD)
    assert f.status == FollowUpStatus.WAITING
    assert f.reminders == 0
    assert f.first_open == 2
    assert f.last_open == 2
    original_wait = f.waiting_since - timedelta(days=5)
    FollowUp.objects.filter(pk=f.pk).update(waiting_since=original_wait)

    # A second send becomes a reminder and preserves waiting_since while still WAITING.
    b2 = _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"], remark="Ping"))
    item2 = b2.items.get()
    assert item2.kind == NotificationKind.REMINDER
    assert item2.subject.startswith("[Herald] Reminder: APP-1:")
    f.refresh_from_db()
    assert f.reminders == 1
    assert f.status == FollowUpStatus.WAITING
    assert f.waiting_since == original_wait
    assert list(f.events.values_list("kind", flat=True)) == [EventKind.SENT, EventKind.REMINDER]


def test_send_skips_when_no_open_findings_or_no_recipients(administrator, smtp):
    app_no_findings = make_app("APP-EMPTY")
    make_contact(app_no_findings, "team@example.com", ContactRole.SUPPORT)
    make_app("APP-NOCONTACT")
    import_salus([salus_row("NC-1", App_ID="APP-NOCONTACT", OMNI_Technical_Contact="")], administrator)

    batch = _run(
        services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-EMPTY", "APP-NOCONTACT"])
    )
    items = {i.app_id: i for i in batch.items.all()}
    assert items["APP-EMPTY"].status == NotificationStatus.SKIPPED
    assert "no open cloud findings" in items["APP-EMPTY"].reason
    assert items["APP-NOCONTACT"].status == NotificationStatus.SKIPPED
    assert "no Support team email" in items["APP-NOCONTACT"].reason
    assert mail.outbox == []
    assert FollowUp.objects.count() == 0


def test_throttle_and_time_slice_requeue(administrator, smtp, jobs):
    for n in (1, 2, 3):
        import_salus([salus_row(f"T-{n}", App_ID=f"APP-T{n}")], administrator)
    site = SiteSettings.load()
    site.emails_per_minute = 30  # 2-second gap
    site.save()

    batch = services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-T1", "APP-T2", "APP-T3"])
    now = [0.0]
    sleeps = []

    def fake_clock():
        return now[0]

    def fake_sleep(dt):
        sleeps.append(dt)
        now[0] += dt

    # Slice of 3 seconds: first at t=0, second at t=2 (after 2s sleep), then at third check t=2 <= 3 so third
    # runs at t=4; set slice to 1.5 seconds so after 2 emails (t=2.0 > 1.5) the 3rd is re-queued.
    services.run_batch(batch.pk, seconds=1.5, sleep=fake_sleep, clock=fake_clock)
    batch.refresh_from_db()
    assert batch.status == BatchStatus.RUNNING
    assert sleeps == [pytest.approx(2.0)]
    assert batch.items.filter(status=NotificationStatus.SENT).count() == 2
    assert batch.items.filter(status=NotificationStatus.WAITING).count() == 1
    assert len(queued(jobs, "send_batch")) == 1

    # Running the next slice sends the 3rd email and finishes the batch.
    services.run_batch(batch.pk, seconds=60, sleep=fake_sleep, clock=fake_clock)
    batch.refresh_from_db()
    assert batch.status == BatchStatus.DONE
    assert batch.items.filter(status=NotificationStatus.SENT).count() == 3


def test_interrupted_item_marked_check_and_not_resent(cloud_app, administrator, smtp):
    batch = services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"])
    item = batch.items.get()
    item.status = NotificationStatus.SENDING
    item.save(update_fields=["status"])

    _run(batch)
    item.refresh_from_db()
    assert item.status == NotificationStatus.CHECK
    assert "Herald stopped" in item.reason
    assert mail.outbox == []
    assert batch.status == BatchStatus.DONE


def test_missing_smtp_or_open_error_fails_waiting_items(cloud_app, administrator, monkeypatch):
    # No SMTP configured
    batch = _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    assert batch.status == BatchStatus.DONE
    item = batch.items.get()
    assert item.status == NotificationStatus.FAILED
    assert "Settings > Email" in item.reason

    # SMTP configured, but connection.open() raises
    site = SiteSettings.load()
    site.smtp_host = "smtp.example.com"
    site.smtp_sender = "herald@example.com"
    site.save()

    class BrokenConn:
        def open(self):
            raise ConnectionRefusedError("SMTP down")

        def close(self):
            pass

    monkeypatch.setattr(services, "smtp_connection", lambda s: BrokenConn())
    batch2 = _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    assert batch2.status == BatchStatus.DONE
    item2 = batch2.items.get()
    assert item2.status == NotificationStatus.FAILED
    assert "ConnectionRefusedError" in item2.reason
    assert FollowUp.objects.count() == 0


def test_failed_send_never_changes_follow_up(cloud_app, administrator, smtp, monkeypatch):
    def boom(self):
        raise OSError("temporary 450")

    monkeypatch.setattr(mail.EmailMultiAlternatives, "send", boom)
    batch = _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    item = batch.items.get()
    assert item.status == NotificationStatus.FAILED
    assert "temporary 450" in item.reason
    assert FollowUp.objects.count() == 0


# Follow-up workflow: response, remark, escalation, close ----------------------------------------------------------


def test_response_remark_escalation_and_close_lifecycle(cloud_app, administrator, smtp):
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    f = FollowUp.objects.get(application=cloud_app, source=Source.CLOUD)

    # Record response
    services.record_response(
        actor=administrator,
        follow_up=f,
        responder="Jane",
        responded_on=timezone.localdate(),
        text="Patch scheduled next Tuesday.",
    )
    f.refresh_from_db()
    assert f.status == FollowUpStatus.RESPONDED

    # Escalating after a response requires a remark.
    with pytest.raises(ValidationError, match="reason to escalate"):
        services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"], escalate=True)

    # A reminder after a response flips back to WAITING and resets waiting_since.
    FollowUp.objects.filter(pk=f.pk).update(waiting_since=timezone.now() - timedelta(days=10))
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    f.refresh_from_db()
    assert f.status == FollowUpStatus.WAITING
    assert f.days_waiting == 0

    # Escalate to the application owner.
    mail.outbox.clear()
    _run(
        services.queue(
            actor=administrator,
            source=Source.CLOUD,
            app_ids=["APP-1"],
            remark="No progress after 2 weeks.",
            escalate=True,
        )
    )
    f.refresh_from_db()
    assert f.status == FollowUpStatus.ESCALATED
    assert f.escalated_by == administrator
    assert len(mail.outbox) == 1
    assert mail.outbox[0].to == ["owner@example.com"]
    assert set(mail.outbox[0].cc) == {"support@example.com", "cc@example.com"}
    assert "ESCALATION:" in mail.outbox[0].subject

    # Cannot escalate again while already escalated.
    with pytest.raises(ValidationError, match="already escalated"):
        services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"], escalate=True)

    # Subsequent reminder goes to the owner too.
    mail.outbox.clear()
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    assert mail.outbox[0].to == ["owner@example.com"]

    # Add remark and close (verifying close returns updated object).
    services.add_remark(actor=administrator, follow_up=f, text="Reviewed on weekly call.")
    closed = services.close(actor=administrator, follow_up=f, text="All patched.")
    assert closed.status == FollowUpStatus.CLOSED
    assert closed.closed_by == administrator
    assert closed.closed_at is not None

    # Next email opens a fresh follow-up.
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    assert FollowUp.objects.filter(application=cloud_app, source=Source.CLOUD).count() == 2
    assert services.open_follow_up(cloud_app, Source.CLOUD).pk != closed.pk


def test_response_with_close_closes_follow_up(cloud_app, administrator, smtp):
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    f = FollowUp.objects.get(application=cloud_app, source=Source.CLOUD)
    services.record_response(
        actor=administrator,
        follow_up=f,
        responder="Ops",
        responded_on=timezone.localdate(),
        text="Fixed in prod.",
        close=True,
    )
    f.refresh_from_db()
    assert f.status == FollowUpStatus.CLOSED
    assert list(f.events.values_list("kind", flat=True)) == [
        EventKind.SENT,
        EventKind.RESPONSE,
        EventKind.CLOSED,
    ]


# Batch controls ---------------------------------------------------------------------------------------------------


def test_pause_resume_and_cancel_batch(
    cloud_app, administrator, smtp, jobs, django_capture_on_commit_callbacks
):
    batch = services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"])

    services.pause(actor=administrator, batch=batch)
    batch.refresh_from_db()
    assert batch.status == BatchStatus.PAUSED
    # Worker does nothing while paused.
    _run(batch)
    assert batch.status == BatchStatus.PAUSED
    assert mail.outbox == []

    with django_capture_on_commit_callbacks(execute=True):
        services.resume(actor=administrator, batch=batch)
    batch.refresh_from_db()
    assert batch.status == BatchStatus.QUEUED
    assert len(queued(jobs, "send_batch")) >= 1

    services.cancel(actor=administrator, batch=batch)
    batch.refresh_from_db()
    assert batch.status == BatchStatus.CANCELLED
    item = batch.items.get()
    assert item.status == NotificationStatus.SKIPPED
    assert "cancelled" in item.reason.lower()

    with pytest.raises(ValidationError):
        services.pause(actor=administrator, batch=batch)
    with pytest.raises(ValidationError):
        services.cancel(actor=administrator, batch=batch)


# Selectors --------------------------------------------------------------------------------------------------------


def test_candidates_scopes_and_severity_floor(cloud_app, administrator, smtp):
    import_salus(
        [salus_row("LOW-1", App_ID="APP-LOW", Severity="Low", OMNI_Technical_Contact="")],
        administrator,
    )
    dashboard_services.refresh()

    # Both APP-1 (Critical) and APP-LOW (Low, no contacts) are "new".
    rows = selectors.candidates(Source.CLOUD, scope="new", min_severity=0)
    assert [r["app"].app_id for r in rows] == ["APP-1", "APP-LOW"]
    assert rows[0]["to"] == ["support@example.com"]
    assert rows[1]["to"] == []
    assert "Support team" in rows[1]["reason"]

    # High+ excludes APP-LOW.
    high_only = selectors.candidates(Source.CLOUD, scope="new", min_severity=4)
    assert [r["app"].app_id for r in high_only] == ["APP-1"]

    # Notify APP-1 and backdate waiting_since so it becomes overdue.
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    FollowUp.objects.filter(application=cloud_app).update(waiting_since=timezone.now() - timedelta(days=10))

    assert [r["app"].app_id for r in selectors.candidates(Source.CLOUD, scope="new")] == ["APP-LOW"]
    assert [r["app"].app_id for r in selectors.candidates(Source.CLOUD, scope="due")] == ["APP-1"]
    assert [r["app"].app_id for r in selectors.candidates(Source.CLOUD, scope="all")] == ["APP-1", "APP-LOW"]


# Views and permissions --------------------------------------------------------------------------------------------


def test_permissions_for_user_operation_and_admin(cloud_app, administrator, operation, plain_user, smtp):
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    f = FollowUp.objects.get(application=cloud_app, source=Source.CLOUD)
    batch = SendBatch.objects.first()

    # Plain user is blocked from all notifications pages and doesn't see the dashboard follow-ups tile.
    user_client = signed_in(plain_user)
    for url in (
        reverse("notifications:follow_ups"),
        reverse("notifications:follow_up", args=[f.pk]),
        reverse("notifications:send"),
        reverse("notifications:batches"),
        reverse("notifications:batch", args=[batch.pk]),
        reverse("notifications:log"),
    ):
        assert user_client.get(url).status_code == 403
    assert b"Follow-ups with application teams" not in user_client.get(reverse("core:home")).content

    # Operation can view follow-ups, batches, log and dashboard tile, but cannot send or act.
    ops_client = signed_in(operation)
    assert ops_client.get(reverse("notifications:follow_ups")).status_code == 200
    assert ops_client.get(reverse("notifications:follow_up", args=[f.pk])).status_code == 200
    assert ops_client.get(reverse("notifications:batches")).status_code == 200
    assert ops_client.get(reverse("notifications:batch", args=[batch.pk])).status_code == 200
    assert ops_client.get(reverse("notifications:log")).status_code == 200
    assert b"Follow-ups with application teams" in ops_client.get(reverse("core:home")).content
    assert ops_client.get(reverse("notifications:send")).status_code == 403
    assert (
        ops_client.post(reverse("notifications:notify_app", args=["APP-1"]), {"source": "cloud"}).status_code
        == 403
    )
    assert ops_client.post(reverse("notifications:close", args=[f.pk])).status_code == 403
    assert ops_client.post(reverse("notifications:batch_cancel", args=[batch.pk])).status_code == 403


def test_notify_app_and_send_and_follow_up_views(cloud_app, administrator, smtp):
    client = signed_in(administrator)

    # Application page shows notify box.
    detail = client.get(reverse("applications:detail", args=["APP-1"]))
    assert detail.status_code == 200
    assert b"Notify the team" in detail.content

    # Bulk send review page lists APP-1, and POST queues a batch.
    review = client.get(
        reverse("notifications:send"), {"source": "cloud", "scope": "new", "min_severity": "0"}
    )
    assert review.status_code == 200
    assert b"APP-1" in review.content

    # POST without ticking any app shows error and redirects back cleanly.
    empty = client.post(
        reverse("notifications:send"),
        {"source": "cloud", "description": "d", "query": "source=cloud&scope=new"},
        follow=True,
    )
    assert b"Choose at least one application." in empty.content

    # POST from application detail queues a batch of one.
    resp = client.post(
        reverse("notifications:notify_app", args=["APP-1"]),
        {"source": "cloud", "remark": "First notice"},
    )
    assert resp.status_code == 302
    batch = SendBatch.objects.first()
    _run(batch)

    # Batch detail works as full page and HTMX partial.
    assert client.get(reverse("notifications:batch", args=[batch.pk])).status_code == 200
    hx = client.get(reverse("notifications:batch", args=[batch.pk]), HTTP_HX_REQUEST="true")
    assert hx.status_code == 200
    assert b"<!DOCTYPE html>" not in hx.content

    # Email log filters work.
    log_resp = client.get(
        reverse("notifications:log"),
        {"app_id": "APP-1", "status": "sent", "kind": "notice", "source": "cloud"},
    )
    assert log_resp.status_code == 200
    assert b"APP-1" in log_resp.content

    # Follow-up actions via HTTP.
    f = FollowUp.objects.get(application=cloud_app, source=Source.CLOUD)
    r = client.post(
        reverse("notifications:respond", args=[f.pk]),
        {"responder": "Dev", "responded_on": timezone.localdate().isoformat(), "text": "On it."},
    )
    assert r.status_code == 302
    assert (
        client.post(reverse("notifications:remark", args=[f.pk]), {"text": "Internal note"}).status_code
        == 302
    )

    # Escalation without reason fails with 400 when responded.
    bad_esc = client.post(reverse("notifications:escalate", args=[f.pk]), {"remark": ""})
    assert bad_esc.status_code == 400
    assert b"reason to escalate" in bad_esc.content

    # Close and verify remind on closed follow-up returns 400 without queueing a batch.
    assert client.post(reverse("notifications:close", args=[f.pk]), {"text": "Done"}).status_code == 302
    batches_before = SendBatch.objects.count()
    closed_remind = client.post(
        reverse("notifications:remind", args=[f.pk]), {"source": "cloud", "remark": ""}
    )
    assert closed_remind.status_code == 400
    assert SendBatch.objects.count() == batches_before


def test_notify_app_escalated_without_owner_reports_owner_missing(cloud_app, administrator, smtp):
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"], escalate=True))
    # Remove the owner contact after escalation.
    cloud_app.contacts.filter(role=ContactRole.OWNER).delete()

    client = signed_in(administrator)
    detail = client.get(reverse("applications:detail", args=["APP-1"]))
    assert b"No Application owner email." in detail.content

    resp = client.post(
        reverse("notifications:notify_app", args=["APP-1"]),
        {"source": "cloud"},
        follow=True,
    )
    assert b"no Application owner email" in resp.content


def test_notification_settings_validation(administrator):
    client = signed_in(administrator)
    resp = client.post(
        reverse("settings:email"),
        {
            "smtp_host": "smtp.example.com",
            "smtp_port": 587,
            "smtp_security": "starttls",
            "smtp_username": "",
            "smtp_sender": "herald@example.com",
            "smtp_timeout": 20,
            "emails_per_minute": 0,
            "max_attachment_mb": 99,
        },
    )
    assert resp.status_code == 200
    assert b"Enter a number from 1 to 600." in resp.content
    assert b"Enter a number from 1 to 50." in resp.content

    policy_resp = client.post(
        reverse("settings:policy"),
        {
            "slo_critical_days": 15,
            "slo_high_days": 30,
            "slo_medium_days": 90,
            "slo_low_days": 180,
            "not_seen_days": 90,
            "follow_up_overdue_days": 0,
        },
    )
    assert policy_resp.status_code == 200
    assert b"Enter a number of days from 1 to 3650." in policy_resp.content


def test_bulk_send_batch_controls_and_follow_up_filters(cloud_app, server_app, administrator, smtp):
    client = signed_in(administrator)

    # Bulk send POST queues a batch and redirects to its detail page.
    resp = client.post(
        reverse("notifications:send"),
        {
            "source": "cloud",
            "description": "Cloud findings: Not yet notified",
            "remark": "Weekly batch",
            "app_ids": ["APP-1"],
        },
    )
    assert resp.status_code == 302
    batch = SendBatch.objects.first()
    assert resp["Location"] == reverse("notifications:batch", args=[batch.pk])

    # Pause, resume, and cancel via HTTP views.
    assert client.post(reverse("notifications:batch_pause", args=[batch.pk])).status_code == 302
    batch.refresh_from_db()
    assert batch.status == BatchStatus.PAUSED

    assert client.post(reverse("notifications:batch_resume", args=[batch.pk])).status_code == 302
    batch.refresh_from_db()
    assert batch.status == BatchStatus.QUEUED

    assert client.post(reverse("notifications:batch_cancel", args=[batch.pk])).status_code == 302
    batch.refresh_from_db()
    assert batch.status == BatchStatus.CANCELLED

    # Send cloud and server notices, then remind and escalate via HTTP views.
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    _run(services.queue(actor=administrator, source=Source.SERVER, app_ids=["APP-S"]))
    cloud_fu = FollowUp.objects.get(application=cloud_app, source=Source.CLOUD)
    server_fu = FollowUp.objects.get(application=server_app, source=Source.SERVER)

    rem = client.post(
        reverse("notifications:remind", args=[cloud_fu.pk]), {"source": "cloud", "remark": "Checking in"}
    )
    assert rem.status_code == 302
    _run(SendBatch.objects.first())

    esc = client.post(reverse("notifications:escalate", args=[cloud_fu.pk]), {"remark": "Past due"})
    assert esc.status_code == 302
    _run(SendBatch.objects.first())

    # Backdate server follow-up so it is overdue, and verify filter combinations on follow_ups list.
    FollowUp.objects.filter(pk=server_fu.pk).update(waiting_since=timezone.now() - timedelta(days=10))
    overdue_page = client.get(reverse("notifications:follow_ups"), {"status": "overdue"})
    assert b"APP-S" in overdue_page.content
    assert b"APP-1" not in overdue_page.content

    esc_page = client.get(
        reverse("notifications:follow_ups"), {"status": "escalated", "source": "cloud", "q": "APP-1"}
    )
    assert b"APP-1" in esc_page.content
    assert b"APP-S" not in esc_page.content


def test_copy_list_gets_every_team_email_as_bcc_by_default(cloud_app, administrator, smtp):
    smtp.copy_emails = "Security.Reports@example.com\nsupport@example.com"
    smtp.save()
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    first = mail.outbox[0]
    # Bcc, so the team doesn't see it; someone already on the email isn't added twice.
    assert first.bcc == ["security.reports@example.com"] and "security.reports@example.com" not in first.cc
    sent = FollowUp.objects.get(application=cloud_app).emails.get()
    assert sent.bcc == ["security.reports@example.com"]

    # Escalations to the owner get the copy too.
    mail.outbox.clear()
    _run(
        services.queue(
            actor=administrator, source=Source.CLOUD, app_ids=["APP-1"], escalate=True, remark="Late"
        )
    )
    assert mail.outbox[0].to == ["owner@example.com"] and mail.outbox[0].bcc == [
        "security.reports@example.com"
    ]


def test_copy_list_as_cc_is_visible_to_the_team(cloud_app, administrator, smtp):
    smtp.copy_emails, smtp.copy_as = "security.reports@example.com", "cc"
    smtp.save()
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    assert "security.reports@example.com" in mail.outbox[0].cc and mail.outbox[0].bcc == []


def test_copy_list_is_set_and_checked_in_email_settings(administrator, smtp):
    client = signed_in(administrator)
    form = {"smtp_host": "smtp.example.com", "smtp_port": 587, "smtp_security": "none", "smtp_sender": "h@example.com",
            "smtp_timeout": 20, "emails_per_minute": 20, "max_attachment_mb": 10, "copy_as": "bcc"}  # fmt: skip
    response = client.post(reverse("settings:email"), {**form, "copy_emails": "a@example.com, not-an-email"})
    assert "not-an-email isn&#x27;t an email address" in response.content.decode()
    client.post(
        reverse("settings:email"), {**form, "copy_emails": "A@example.com; b@example.com\na@example.com"}
    )
    assert SiteSettings.load().copy_email_list() == ["a@example.com", "b@example.com"]


def test_application_page_shows_follow_up_timeline_by_source(cloud_app, administrator, smtp):
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"], remark="Please patch"))
    f = FollowUp.objects.get(application=cloud_app, source=Source.CLOUD)
    client = signed_in(administrator)
    page = client.get(reverse("applications:detail", args=["APP-1"])).content.decode()
    assert "Support follow-up" in page and f"Follow-up #{f.pk}" in page
    assert "Please patch" in page and "Included in the email" in page
    # The findings tabs and the side cards switch together (herald.js) and open on cloud here.
    assert page.count('data-source="cloud"') == 3 and page.count('data-source="server"') == 3
    assert 'id="follow-up-respond-cloud"' in page and 'id="follow-up-respond-server"' not in page

    # Actions on the page come back to it.
    response = client.post(
        reverse("notifications:remark", args=[f.pk]),
        {"text": "Chased on Teams", "next": reverse("applications:detail", args=["APP-1"])},
    )
    assert response.url == reverse("applications:detail", args=["APP-1"])
    page = client.get(reverse("applications:detail", args=["APP-1"])).content.decode()
    assert "Chased on Teams" in page and "Internal, not emailed" in page


def _duplicate_ids(html):
    import re
    from collections import Counter

    return sorted(i for i, n in Counter(re.findall(r'\sid="([^"]+)"', html)).items() if n > 1)


def test_follow_up_buttons_on_application_page_open_their_own_modal(cloud_app, administrator, smtp):
    """Regression: "Add remark" only greyed the page. Its data-bs-target (#remark-cloud) also named the message box of
    the Notifications card, which comes first in the page, so Bootstrap opened that textarea as the "modal"."""
    import re

    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    page = signed_in(administrator).get(reverse("applications:detail", args=["APP-1"])).content.decode()
    assert "Send a reminder" in page  # the Notifications card's message box is on the page too
    assert _duplicate_ids(page) == []
    targets = re.findall(r'data-bs-toggle="modal" data-bs-target="#([^"]+)"', page)
    assert {"follow-up-respond-cloud", "follow-up-remark-cloud", "follow-up-escalate-cloud"} <= set(targets)
    for target in targets:
        assert re.search(rf'<div class="modal fade" id="{re.escape(target)}"', page), target
    # Each label points at the field in its own form.
    remark = re.search(r'<div class="modal fade" id="follow-up-remark-cloud".*?</form>', page, re.S).group(0)
    field_id = re.search(r'<textarea name="text"[^>]*id="([^"]+)"', remark).group(1)
    assert f'for="{field_id}"' in remark


def test_follow_up_page_has_unique_field_ids(cloud_app, administrator, smtp):
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    f = FollowUp.objects.get(application=cloud_app, source=Source.CLOUD)
    client = signed_in(administrator)
    assert _duplicate_ids(client.get(reverse("notifications:follow_up", args=[f.pk])).content.decode()) == []
    # A form sent back with an error keeps the same ids.
    bad = client.post(reverse("notifications:remark", args=[f.pk]), {"text": " "})
    assert bad.status_code == 400
    assert _duplicate_ids(bad.content.decode()) == []


def test_record_response_date_is_filled_with_today(cloud_app, administrator, smtp):
    # A date box only shows an ISO date (2026-12-18); the site's en-gb format (18/12/2026) left it blank.
    _run(services.queue(actor=administrator, source=Source.CLOUD, app_ids=["APP-1"]))
    f = FollowUp.objects.get(application=cloud_app, source=Source.CLOUD)
    client = signed_in(administrator)
    today = timezone.localdate().isoformat()
    for url in (
        reverse("notifications:follow_up", args=[f.pk]),
        reverse("applications:detail", args=["APP-1"]),
    ):
        page = client.get(url).content.decode()
        assert f'type="date" name="responded_on" value="{today}"' in page, url
