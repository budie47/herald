"""Queueing and sending notification emails, and the follow-up that records each conversation.

A failed email is logged but never changes a follow-up. Nothing is locked while an email is being sent, so a slow mail
server doesn't hold up other work; the follow-up is updated afterwards, under a lock, from what was actually sent.
"""

import logging
import time

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models.functions import Upper
from django.utils import timezone

from apps.applications.models import Application
from apps.core import audit
from apps.core.crypto import SecretUnreadable
from apps.core.email import EmailNotConfigured, smtp_connection
from apps.core.models import SiteSettings

from . import content
from .models import (
    BatchStatus,
    EventKind,
    FollowUp,
    FollowUpEvent,
    FollowUpStatus,
    Notification,
    NotificationKind,
    NotificationStatus,
    SendBatch,
)

log = logging.getLogger(__name__)

SLICE_SECONDS = 60
INTERRUPTED = (
    "Herald stopped while sending this email, so it may or may not have gone out. Check with the team or in the mail "
    "server before sending it again."
)


def _of(target):
    """Filter arguments for an application's or a resolver team's follow-ups and emails."""
    return {"team": target} if content.is_team(target) else {"application": target}


def open_follow_up(app, source, lock=False):
    """The open follow-up with an application, or with a resolver team."""
    qs = FollowUp.objects.filter(source=source, **_of(app)).exclude(status=FollowUpStatus.CLOSED)
    return (qs.select_for_update() if lock else qs).first()


def escalation_problem(follow_up, remark=""):
    """Why this follow-up can't be escalated now, or None."""
    if follow_up is None or not follow_up.is_open:
        return "Only an open follow-up can be escalated. Notify the team first."
    if follow_up.status == FollowUpStatus.ESCALATED:
        return "This follow-up is already escalated. Send a reminder instead; it goes to the owner."
    if follow_up.status == FollowUpStatus.RESPONDED and not remark.strip():
        return "The team has responded, so give a reason to escalate."
    to, _ = content.recipients(follow_up.target, to_owner=True)
    if not to:
        return content.missing_recipient_reason(follow_up.target, to_owner=True)
    return None


# Queueing ---------------------------------------------------------------------------------------------------------


def queue(*, actor, source, app_ids, remark="", description="", escalate=False, request=None):
    """Save a batch of emails and hand it to the worker. Duplicate App IDs are sent once."""
    seen = {}
    for raw in app_ids:
        cleaned = raw.strip() if raw else ""
        if cleaned:
            seen.setdefault(cleaned.upper(), cleaned)
    app_ids = list(seen.values())
    if not app_ids:
        raise ValidationError("Choose at least one application.")
    apps = {
        a.app_id.upper(): a
        for a in Application.objects.annotate(app_id_upper=Upper("app_id")).filter(
            app_id_upper__in=list(seen)
        )
    }
    if escalate:
        if len(app_ids) != 1 or app_ids[0].upper() not in apps:
            raise ValidationError("Escalate one registered application at a time.")
        problem = escalation_problem(open_follow_up(apps[app_ids[0].upper()], source), remark)
        if problem:
            raise ValidationError(problem)
    with transaction.atomic():
        batch = SendBatch.objects.create(
            source=source,
            remark=remark.strip(),
            description=description[:255],
            total=len(app_ids),
            created_by=actor,
        )
        items = []
        for position, app_id in enumerate(app_ids, start=1):
            app = apps.get(app_id.upper())
            item = Notification(
                batch=batch,
                position=position,
                application=app,
                app_id=app.app_id if app else app_id,
                source=source,
                requested=NotificationKind.ESCALATION if escalate else NotificationKind.NOTICE,
                remark=batch.remark,
                created_by=actor,
            )
            if app is None:
                item.status, item.reason = NotificationStatus.SKIPPED, f"{app_id} isn't a registered App ID."
            items.append(item)
        Notification.objects.bulk_create(items)
        audit.record(
            "notifications.queued",
            actor=actor,
            target=batch,
            request=request,
            source=source,
            applications=len(app_ids),
            escalation=escalate,
        )
        transaction.on_commit(lambda: _defer(batch.pk))
    return batch


def queue_team(*, actor, source, team, remark="", escalate=False, request=None):
    """One email to a resolver team: its open findings from every application (Phase 8)."""
    if escalate:
        problem = escalation_problem(open_follow_up(team, source), remark)
        if problem:
            raise ValidationError(problem)
    with transaction.atomic():
        batch = SendBatch.objects.create(
            source=source,
            remark=remark.strip(),
            description=f"{'Escalation' if escalate else 'Email'} to team {team.name}"[:255],
            total=1,
            created_by=actor,
        )
        Notification.objects.create(
            batch=batch,
            position=1,
            team=team,
            team_name=team.name,
            source=source,
            requested=NotificationKind.ESCALATION if escalate else NotificationKind.NOTICE,
            remark=batch.remark,
            created_by=actor,
        )
        audit.record(
            "notifications.queued",
            actor=actor,
            target=batch,
            request=request,
            source=source,
            team=team.name,
            escalation=escalate,
        )
        transaction.on_commit(lambda: _defer(batch.pk))
    return batch


def _lock_target(item):
    """The application or team an email is for, locked; None if it was deleted."""
    from apps.teams.models import ResolverTeam

    if item.team_id or item.team_name:
        return ResolverTeam.objects.select_for_update().filter(pk=item.team_id).first()
    return Application.objects.select_for_update().filter(pk=item.application_id).first()


def _defer(batch_id):
    from .tasks import send_batch

    try:
        send_batch.configure(queueing_lock=f"batch-{batch_id}").defer(batch_id=batch_id)
    except Exception as exc:  # AlreadyEnqueued: the batch is already waiting for the worker
        if type(exc).__name__ != "AlreadyEnqueued":
            raise


# Sending ----------------------------------------------------------------------------------------------------------


class Throttle:
    """Keeps emails at least `gap` seconds apart. One worker sends all email (the task holds a lock), so the time of
    the last email is shared by every batch."""

    last = None

    def __init__(self, gap, sleep=time.sleep, clock=time.monotonic):
        self.gap, self.sleep, self.clock = gap, sleep, clock

    def wait(self):
        if Throttle.last is not None:
            remaining = self.gap - (self.clock() - Throttle.last)
            if remaining > 0:
                self.sleep(remaining)
        Throttle.last = self.clock()


def run_batch(batch_id, *, seconds=SLICE_SECONDS, sleep=time.sleep, clock=time.monotonic):
    """Worker: send the waiting emails in order, until done, paused, cancelled or the time slice is over; then queue
    the rest behind other jobs, so a long batch doesn't hold up imports."""
    with transaction.atomic():
        batch = SendBatch.objects.select_for_update().get(pk=batch_id)
        if batch.status not in (BatchStatus.QUEUED, BatchStatus.RUNNING):
            return
        batch.status = BatchStatus.RUNNING
        batch.started_at = batch.started_at or timezone.now()
        batch.save(update_fields=["status", "started_at"])
        # An email left "sending" means the worker stopped part-way through it.
        batch.items.filter(status=NotificationStatus.SENDING).update(
            status=NotificationStatus.CHECK, reason=INTERRUPTED
        )
    site = SiteSettings.load()
    try:
        connection = smtp_connection(site)
        connection.open()
    except (EmailNotConfigured, SecretUnreadable) as exc:
        batch.items.filter(status=NotificationStatus.WAITING).update(
            status=NotificationStatus.FAILED, reason=str(exc)
        )
        _finish(batch_id)
        return
    except Exception as exc:
        log.warning("Could not open SMTP connection for batch %s: %s", batch_id, exc)
        batch.items.filter(status=NotificationStatus.WAITING).update(
            status=NotificationStatus.FAILED, reason=f"{type(exc).__name__}: {exc}"[:1000]
        )
        _finish(batch_id)
        return
    throttle = Throttle(60 / max(1, site.emails_per_minute), sleep=sleep, clock=clock)
    started = clock()
    try:
        while True:
            status = SendBatch.objects.values_list("status", flat=True).get(pk=batch_id)
            if status != BatchStatus.RUNNING:
                return
            item = batch.items.filter(status=NotificationStatus.WAITING).order_by("position").first()
            if item is None:
                break
            if clock() - started > seconds:
                _defer(batch_id)
                return
            send_one(item, connection, throttle, site)
    finally:
        connection.close()
    _finish(batch_id)


def _finish(batch_id):
    SendBatch.objects.filter(pk=batch_id, status=BatchStatus.RUNNING).update(
        status=BatchStatus.DONE, finished_at=timezone.now()
    )


def _skip(item, reason):
    item.status, item.reason = NotificationStatus.SKIPPED, reason
    item.save(update_fields=["status", "reason"])


def send_one(item, connection, throttle, site):
    """Decide who gets the email, send it, then record it on the follow-up."""
    with transaction.atomic():
        app = _lock_target(item)
        if app is None:
            if item.team_name:
                return _skip(item, f"Team {item.team_name} was deleted.")
            return _skip(item, f"{item.app_id} isn't a registered App ID any more.")
        follow_up = open_follow_up(app, item.source)
        if item.requested == NotificationKind.ESCALATION:
            problem = escalation_problem(follow_up, item.remark)
            if problem:
                return _skip(item, problem)
            kind = NotificationKind.ESCALATION
        else:
            kind = NotificationKind.REMINDER if follow_up else NotificationKind.NOTICE
        to_owner = kind == NotificationKind.ESCALATION or (
            follow_up is not None and follow_up.status == FollowUpStatus.ESCALATED
        )
        to, cc = content.recipients(app, to_owner)
        if not to:
            return _skip(item, content.missing_recipient_reason(app, to_owner))
        cc, bcc = content.with_copies(site, to, cc)
        item.kind, item.to, item.cc, item.bcc, item.follow_up = kind, to, cc, bcc, follow_up
        item.status = NotificationStatus.SENDING
        item.save(update_fields=["kind", "to", "cc", "bcc", "follow_up", "status"])
    try:
        message, meta = content.build(
            app=app,
            source=item.source,
            kind=kind,
            to=to,
            cc=cc,
            bcc=bcc,
            sender=item.created_by.email if item.created_by else site.smtp_sender,
            remark=item.remark,
            follow_up=follow_up,
            site=site,
        )
    except content.NotSent as exc:
        return _skip(item, str(exc))
    except Exception as exc:
        log.exception("Building the email for %s failed", item.label)
        item.status, item.reason = (
            NotificationStatus.FAILED,
            f"Herald couldn't build this email ({type(exc).__name__}).",
        )
        item.save(update_fields=["status", "reason"])
        return
    for field, value in meta.items():
        setattr(item, field, value)
    message.connection = connection
    throttle.wait()
    try:
        message.send()
    except Exception as exc:
        log.warning("Email to %s failed: %s", item.label, exc)
        item.status, item.reason = NotificationStatus.FAILED, f"{type(exc).__name__}: {exc}"[:1000]
        item.save(update_fields=["status", "reason", *meta])
        return
    item.status, item.sent_at = NotificationStatus.SENT, timezone.now()
    item.save(update_fields=["status", "sent_at", *meta])
    _record_sent(item)


@transaction.atomic
def _record_sent(item):
    """Open the follow-up, or count a reminder or the escalation on the open one. Re-read under the lock, because
    another send may have opened a follow-up while this email went out."""
    app = _lock_target(item)
    if app is None:  # deleted while the email went out
        return
    follow_up = open_follow_up(app, item.source, lock=True)
    now = timezone.now()
    actor = item.created_by
    if follow_up is None:
        follow_up = FollowUp.objects.create(
            **_of(app),
            team_name=app.name if content.is_team(app) else "",
            source=item.source,
            opened_at=now,
            opened_by=actor,
            waiting_since=now,
            first_open=item.open_count,
            last_open=item.open_count,
            last_sent_at=now,
        )
        kind = EventKind.SENT
    else:
        follow_up.last_open, follow_up.last_sent_at = item.open_count, now
        if item.kind == NotificationKind.ESCALATION:
            follow_up.status, follow_up.escalated_at, follow_up.escalated_by = (
                FollowUpStatus.ESCALATED,
                now,
                actor,
            )
            follow_up.waiting_since = now
            kind = EventKind.ESCALATED
        else:
            follow_up.reminders += 1
            if follow_up.status == FollowUpStatus.RESPONDED:  # asking again after an answer starts a new wait
                follow_up.status, follow_up.waiting_since = FollowUpStatus.WAITING, now
            kind = EventKind.REMINDER
        follow_up.save()
    FollowUpEvent.objects.create(
        follow_up=follow_up,
        kind=kind,
        actor=actor,
        text=item.remark,
        in_email=bool(item.remark),
        notification=item,
    )
    if item.follow_up_id != follow_up.pk:
        item.follow_up = follow_up
        item.save(update_fields=["follow_up"])


# Batch controls ---------------------------------------------------------------------------------------------------


@transaction.atomic
def pause(*, actor, batch, request=None):
    batch = SendBatch.objects.select_for_update().get(pk=batch.pk)
    if not batch.is_active:
        raise ValidationError("Only a queued or sending batch can be paused.")
    batch.status = BatchStatus.PAUSED
    batch.save(update_fields=["status"])
    audit.record("notifications.batch_paused", actor=actor, target=batch, request=request)
    return batch


@transaction.atomic
def resume(*, actor, batch, request=None):
    batch = SendBatch.objects.select_for_update().get(pk=batch.pk)
    if batch.status != BatchStatus.PAUSED:
        raise ValidationError("Only a paused batch can be resumed.")
    batch.status = BatchStatus.QUEUED
    batch.save(update_fields=["status"])
    audit.record("notifications.batch_resumed", actor=actor, target=batch, request=request)
    transaction.on_commit(lambda: _defer(batch.pk))
    return batch


@transaction.atomic
def cancel(*, actor, batch, request=None):
    batch = SendBatch.objects.select_for_update().get(pk=batch.pk)
    if batch.status in (BatchStatus.DONE, BatchStatus.CANCELLED):
        raise ValidationError("This batch has finished.")
    n = batch.items.filter(status=NotificationStatus.WAITING).update(
        status=NotificationStatus.SKIPPED, reason="The batch was cancelled."
    )
    batch.status, batch.finished_at = BatchStatus.CANCELLED, timezone.now()
    batch.save(update_fields=["status", "finished_at"])
    audit.record("notifications.batch_cancelled", actor=actor, target=batch, request=request, not_sent=n)
    return batch


# Follow-up actions ------------------------------------------------------------------------------------------------


def _locked_open(follow_up):
    follow_up = FollowUp.objects.select_for_update().get(pk=follow_up.pk)
    if not follow_up.is_open:
        raise ValidationError("This follow-up is closed.")
    return follow_up


@transaction.atomic
def record_response(*, actor, follow_up, responder, responded_on, text, close=False, request=None):
    follow_up = _locked_open(follow_up)
    if not text.strip():
        raise ValidationError("Write what the team said.")
    FollowUpEvent.objects.create(
        follow_up=follow_up,
        kind=EventKind.RESPONSE,
        actor=actor,
        text=text.strip(),
        responder=responder.strip(),
        responded_on=responded_on,
    )
    follow_up.status = FollowUpStatus.RESPONDED
    follow_up.save(update_fields=["status"])
    audit.record("follow_up.response", actor=actor, target=follow_up, request=request, responder=responder)
    if close:
        _close(follow_up, actor, "", request)
    return follow_up


@transaction.atomic
def add_remark(*, actor, follow_up, text, request=None):
    follow_up = FollowUp.objects.select_for_update().get(pk=follow_up.pk)
    if not text.strip():
        raise ValidationError("Write a remark.")
    FollowUpEvent.objects.create(follow_up=follow_up, kind=EventKind.REMARK, actor=actor, text=text.strip())
    audit.record("follow_up.remark", actor=actor, target=follow_up, request=request)
    return follow_up


def _close(follow_up, actor, text, request):
    follow_up.status, follow_up.closed_at, follow_up.closed_by = FollowUpStatus.CLOSED, timezone.now(), actor
    follow_up.save(update_fields=["status", "closed_at", "closed_by"])
    FollowUpEvent.objects.create(follow_up=follow_up, kind=EventKind.CLOSED, actor=actor, text=text.strip())
    audit.record("follow_up.closed", actor=actor, target=follow_up, request=request)


def close_for_deleted_team(*, actor, team, request=None):
    """Before a team is deleted: close its open follow-ups. They stay, with its name, as history."""
    for follow_up in (
        FollowUp.objects.select_for_update().filter(team=team).exclude(status=FollowUpStatus.CLOSED)
    ):
        _close(follow_up, actor, f"Team {team.name} was deleted.", request)


@transaction.atomic
def close(*, actor, follow_up, text="", request=None):
    follow_up = _locked_open(follow_up)
    _close(follow_up, actor, text, request)
    return follow_up
