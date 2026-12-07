"""Bulk sends from the Applications page, one application at a time.

Each application is a checklist row (SendItem) whose result is saved as soon as its email is sent, so the batch page
shows progress and a worker restart carries on from the next waiting row. The worker sends for at most SLICE_SECONDS,
then queues the rest of the batch behind any other waiting jobs, so imports aren't held up by a long batch.

Emails go out no faster than Settings > Email > Emails per minute, over one mail server connection per slice.
"""
import logging
import time
from datetime import timedelta

from django.conf import settings
from django.core.mail import EmailMessage, get_connection
from django.db import InterfaceError, OperationalError, transaction
from django.db.models import Count, Q, Sum
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from core.models import EmailSettings

from . import followups
from .models import CONTAINERS, SERVERS, Application, Job, Notification, SendBatch, SendItem
from .notify import NotificationNotAllowed

log = logging.getLogger(__name__)

SLICE_SECONDS = 60
RECENT_SINGLE_MINUTES = 5
INTERRUPTED = (
    "Herald stopped while sending this email, so it may or may not have gone out. Check with the team or the mail "
    "server before sending it again."
)


def create(app_ids, module, remark, include, user, source=SendBatch.BULK, follow_up=None, team=None):
    """Saves the batch and its rows, then queues it. Duplicate App IDs are sent once.

    A send from an application's page is a batch of one (source SINGLE, or ESCALATION with its follow-up), so it
    goes through the same queue and limit, and the page doesn't wait for the mail server. A send from a resolver
    team's page is a batch of one row for that team.
    """
    from . import jobs

    app_ids = [] if team else list(dict.fromkeys(a for a in app_ids if a))
    with transaction.atomic():
        batch = SendBatch.objects.create(
            module=SERVERS if module == SERVERS else CONTAINERS, remark=remark, include=include,
            total=1 if team else len(app_ids), created_by=user, source=source, follow_up=follow_up,
        )
        if team:
            SendItem.objects.create(batch=batch, position=1, app_id="", team=team)
        SendItem.objects.bulk_create(
            SendItem(batch=batch, position=n, app_id=app_id) for n, app_id in enumerate(app_ids, start=1)
        )
    jobs.enqueue(jobs.SEND_BATCH, {"batch": batch.pk}, user)
    return batch


def counts(batch):
    """How many rows are in each status, plus done (finished) and the total."""
    totals = batch.items.aggregate(
        **{status: Count("id", filter=Q(status=status)) for status, _ in SendItem.STATUS_CHOICES}
    )
    totals["done"] = sum(totals[s] for s in SendItem.FINISHED)
    totals["total"] = batch.total
    return totals


def summary(batch):
    c = counts(batch)
    text = f"Batch #{batch.pk}: sent {c['sent']}, failed {c['failed']}, skipped {c['skipped']}"
    return text + (f", {c['check']} to check." if c["check"] else ".")


def interval():
    """Seconds between two emails, from Settings > Email > Emails per minute."""
    return 60 / max(1, EmailSettings.load().emails_per_minute)


class Throttle:
    """Spaces emails by the per-minute limit, at the moment each goes to the mail server, so rows that are skipped
    (and send nothing) don't wait.

    The time of the last email is shared by every batch, because one worker process sends them all: a single send
    queued between two slices of a bulk send still keeps to the limit.
    """

    last = None

    def __init__(self, connection, gap, sleep=time.sleep):
        self.gap, self.sleep = gap, sleep
        self._send = connection.send_messages
        connection.send_messages = self.send_messages

    @classmethod
    def reset(cls):
        cls.last = None

    def next_send(self):
        return None if Throttle.last is None else Throttle.last + self.gap

    def send_messages(self, messages):
        if Throttle.last is not None:
            wait = self.gap - (time.monotonic() - Throttle.last)
            if wait > 0:
                self.sleep(wait)
        Throttle.last = time.monotonic()
        return self._send(messages)


def run(batch_id, seconds=SLICE_SECONDS, sleep=time.sleep):
    """Sends waiting rows until the batch is done, paused or the slice is over, then queues the rest."""
    batch = SendBatch.objects.get(pk=batch_id)
    if batch.status in (SendBatch.DONE, SendBatch.PAUSED):
        return summary(batch)
    if batch.status == SendBatch.QUEUED:
        batch.status = SendBatch.RUNNING
        batch.started_at = batch.started_at or timezone.now()
        batch.save(update_fields=["status", "started_at"])
    resolve_interrupted(batch)
    deadline = time.monotonic() + seconds
    connection = get_connection()
    throttle = Throttle(connection, interval(), sleep)
    handled = 0  # every slice handles at least one row, so a batch always moves forward
    try:
        while True:
            batch.refresh_from_db(fields=["status"])
            if batch.status == SendBatch.PAUSED:
                return f"Batch #{batch.pk} paused. {_done_text(batch)}"
            if batch.status == SendBatch.DONE:  # cancelled while this slice ran
                return summary(batch)
            if not batch.items.filter(status=SendItem.WAITING).exists():
                _finish(batch)
                email_summary(batch)
                return summary(batch)
            next_send = throttle.next_send()
            if handled and (time.monotonic() >= deadline or (next_send is not None and next_send >= deadline)):
                requeue(batch)
                return f"Batch #{batch.pk}: {_done_text(batch)} The rest is queued."
            item = _claim(batch)
            if item is None:  # the last row was cancelled or claimed meanwhile
                continue
            handled += 1
            if _send(batch, item, connection) == SendItem.FAILED:
                connection.close()  # a refused or broken connection: open a fresh one for the next email
    finally:
        connection.close()


def _done_text(batch):
    c = counts(batch)
    return f"{c['done']} of {c['total']} done so far."


def _finish(batch):
    batch.status, batch.finished_at = SendBatch.DONE, timezone.now()
    batch.save(update_fields=["status", "finished_at"])


def requeue(batch):
    """Queues the batch again unless a job for it is already waiting, so it never runs twice at once."""
    from . import jobs

    if not active_job(batch, exclude_running=True):
        jobs.enqueue(jobs.SEND_BATCH, {"batch": batch.pk}, batch.created_by)


def active_job(batch, exclude_running=False):
    statuses = [Job.QUEUED] if exclude_running else [Job.QUEUED, Job.RUNNING]
    return Job.objects.filter(kind="send_batch", payload__batch=batch.pk, status__in=statuses).exists()


def _claim(batch):
    with transaction.atomic():
        item = (
            batch.items.select_for_update(skip_locked=True).filter(status=SendItem.WAITING).order_by("position").first()
        )
        if item is not None:
            item.status, item.started_at = SendItem.SENDING, timezone.now()
            item.save(update_fields=["status", "started_at"])
        return item


def _send(batch, item, connection=None):
    """Sends one row and returns its new status."""
    try:
        if batch.source == SendBatch.ESCALATION:
            if batch.follow_up is None:
                raise NotificationNotAllowed("The follow-up was deleted before the escalation was sent.")
            log = followups.escalate(batch.follow_up, batch.created_by, batch.remark, batch.include, connection)
        elif item.team_id:
            log = followups.notify_support(item.team, batch.created_by, batch.remark, batch.include, batch.module, connection)
        elif item.team_id is None and not item.app_id:
            raise NotificationNotAllowed("The team was deleted before the email was sent.")
        else:
            app = Application.objects.filter(app_id=item.app_id).first()
            log = followups.notify_support(app, batch.created_by, batch.remark, batch.include, batch.module, connection)
    except NotificationNotAllowed as exc:
        item.status, item.note = SendItem.SKIPPED, str(exc)
    except (OperationalError, InterfaceError):
        raise  # the database is unavailable: the worker waits, then resumes this batch
    except Exception as exc:  # anything else stops only this row, not the whole batch
        item.status, item.note = SendItem.FAILED, str(exc) or exc.__class__.__name__
    else:
        _record(item, log)
    item.finished_at = timezone.now()
    item.save()
    return item.status


def _record(item, log):
    item.notification = log
    item.status = SendItem.SENT if log.status == Notification.SENT else SendItem.FAILED
    item.kind, item.recipients, item.vuln_count = log.kind, log.recipients, log.vuln_count
    item.attachment, item.note = log.attachment, log.error


def resolve_interrupted(batch, note=INTERRUPTED):
    """Rows left "sending" by a restart. If the Notification log has the attempt, use it; otherwise ask to check.

    An email cut off mid-send is never sent again automatically, because Herald can't know whether it went out.
    """
    for item in batch.items.filter(status=SendItem.SENDING):
        target = {"team_id": item.team_id} if item.team_id else {"app_id": item.app_id, "team__isnull": True}
        log = (
            Notification.objects.filter(
                **target, module=batch.module, sent_by=batch.created_by, sent_at__gte=item.started_at,
            ).order_by("sent_at").first()
            if item.started_at else None
        )
        if log:
            _record(item, log)
        else:
            item.status, item.note = SendItem.CHECK, note
        item.finished_at = timezone.now()
        item.save()


def progress(batch):
    """Counts, percentages and an estimate of the time left, for the batch page."""
    c = counts(batch)
    total = max(c["total"], 1)
    per_minute = EmailSettings.load().emails_per_minute
    remaining = c["waiting"] + c["sending"]
    return {
        **c,
        "percent": round(c["done"] * 100 / total),
        "widths": {key: c[key] * 100 / total for key in ("sent", "failed", "check", "skipped", "cancelled")},
        "remaining": remaining,
        "eta_minutes": max(1, round(remaining / per_minute)) if remaining else 0,
        "per_minute": per_minute,
    }


# --- actions on the batch page ----------------------------------------------------------


def _wake(batch):
    """Starts sending again if there is something to send and no job is already on it."""
    from . import jobs

    if batch.status == SendBatch.PAUSED or not batch.items.filter(status=SendItem.WAITING).exists():
        return
    if batch.status == SendBatch.DONE:
        batch.status, batch.finished_at = SendBatch.RUNNING, None
        batch.save(update_fields=["status", "finished_at"])
    if not active_job(batch):
        jobs.enqueue(jobs.SEND_BATCH, {"batch": batch.pk}, batch.created_by)


def pause(batch):
    """Stops after the email being sent now. Nothing is lost: Resume carries on from the next row."""
    with transaction.atomic():
        batch = SendBatch.objects.select_for_update().get(pk=batch.pk)
        if batch.status in (SendBatch.QUEUED, SendBatch.RUNNING):
            batch.status = SendBatch.PAUSED
            batch.save(update_fields=["status"])
    return batch


def resume(batch):
    with transaction.atomic():
        batch = SendBatch.objects.select_for_update().get(pk=batch.pk)
        if batch.status == SendBatch.PAUSED:
            batch.status = SendBatch.RUNNING
            batch.save(update_fields=["status"])
    _wake(batch)
    return batch


def cancel(batch, user):
    """Cancels every row not sent yet. The email being sent now, if any, still finishes."""
    with transaction.atomic():
        batch = SendBatch.objects.select_for_update().get(pk=batch.pk)
        cancelled = batch.items.filter(status=SendItem.WAITING).update(
            status=SendItem.CANCELLED, note=f"Cancelled by {user.email}.", finished_at=timezone.now()
        )
        if batch.status != SendBatch.DONE and not batch.items.filter(status=SendItem.SENDING).exists():
            _finish(batch)
    return cancelled


def _reset(rows):
    return rows.update(
        status=SendItem.WAITING, kind="", recipients="", vuln_count=0, attachment="", note="", notification=None,
        started_at=None, finished_at=None,
    )


def retry_failed(batch):
    """Queues the failed rows again. Their earlier attempts stay in the Notification log."""
    with transaction.atomic():
        batch = SendBatch.objects.select_for_update().get(pk=batch.pk)
        count = _reset(batch.items.filter(status=SendItem.FAILED))
    _wake(batch)
    return count


def send_again(item):
    """Queues one row marked Check. Only after someone confirmed the first email didn't arrive."""
    with transaction.atomic():
        batch = SendBatch.objects.select_for_update().get(pk=item.batch_id)
        count = _reset(batch.items.filter(pk=item.pk, status=SendItem.CHECK))
    _wake(batch)
    return count


# --- the check before sending -----------------------------------------------------------

SKIP_REASONS = {
    "unregistered": "not registered in Herald",
    "bad_id": "App ID contains '/'",
    "no_email": "no team email",
    "nothing_open": "no open vulnerabilities",
}
LARGEST_SHOWN = 5


def preview(app_ids, module):
    """What a bulk send would do, from the precomputed counts. Nothing is locked or sent.

    Herald decides again for each application when it actually sends, so the batch can differ slightly if data
    changes in between.
    """
    from servers.models import ServerSummary

    from .models import AlertSummary, FollowUp

    app_ids = list(dict.fromkeys(a for a in app_ids if a))
    module = SERVERS if module == SERVERS else CONTAINERS
    apps = {a.app_id: a for a in Application.objects.filter(app_id__in=app_ids)}
    follow_ups = {
        f.application.app_id: f
        for f in FollowUp.objects.filter(application__app_id__in=app_ids, module=module)
        .exclude(status=FollowUp.CLOSED).select_related("application")
    }
    summary_model, key = (ServerSummary, "app_id") if module == SERVERS else (AlertSummary, "owner_app_id")
    open_counts = {
        row[key]: int(row["n"] or 0)
        for row in summary_model.objects.filter(**{f"{key}__in": app_ids}, status="open", handed_over=False)
        .values(key).annotate(n=Sum("total"))
    }
    result = {"first": [], "reminder": [], "escalated": [], "skipped": {reason: [] for reason in SKIP_REASONS}}
    for app_id in app_ids:
        app = apps.get(app_id)
        if app is None:
            result["skipped"]["unregistered"].append(app_id)
        elif "/" in app_id:
            result["skipped"]["bad_id"].append(app_id)
        elif not app.has_email:
            result["skipped"]["no_email"].append(app_id)
        elif not open_counts.get(app_id):
            result["skipped"]["nothing_open"].append(app_id)
        elif app_id not in follow_ups:
            result["first"].append(app_id)
        elif follow_ups[app_id].status == FollowUp.ESCALATED:
            result["escalated"].append(app_id)
        else:
            result["reminder"].append(app_id)
    to_send = result["first"] + result["reminder"] + result["escalated"]
    per_minute = EmailSettings.load().emails_per_minute
    return {
        **result,
        "app_ids": app_ids,
        "module": module,
        "to_send": len(to_send),
        "reminders": len(result["reminder"]) + len(result["escalated"]),
        "skipped_total": sum(len(v) for v in result["skipped"].values()),
        "skip_rows": [(SKIP_REASONS[r], ids) for r, ids in result["skipped"].items() if ids],
        "largest": sorted(((open_counts[a], a) for a in to_send), reverse=True)[:LARGEST_SHOWN],
        "minutes": max(1, round(len(to_send) / per_minute)) if to_send else 0,
        "per_minute": per_minute,
        "max_attachment_mb": EmailSettings.load().max_attachment_mb,
    }


# --- sends from an application's page -------------------------------------------------------

def check_single(app_id, module):
    """Raises NotificationNotAllowed if an application can't be emailed, so its page can say so straight away."""
    plan = preview([app_id], module)
    noun = "server" if plan["module"] == SERVERS else "container"
    reasons = {
        "unregistered": "This App ID is not registered.",
        "bad_id": f"{app_id} contains '/'. Correct the App ID first.",
        "no_email": f"{app_id} has no team email. Add one to the application first.",
        "nothing_open": f"{app_id} has no open {noun} vulnerabilities.",
    }
    for reason, ids in plan["skipped"].items():
        if ids:
            raise NotificationNotAllowed(reasons[reason])


def check_team(team, module):
    """Raises NotificationNotAllowed if a resolver team can't be emailed, so its page can say so straight away."""
    from .teams import team_findings

    noun = "server" if module == SERVERS else "container"
    if not team.has_email:
        raise NotificationNotAllowed(f"{team.name} has no team email. Add one to the team first.")
    if not team_findings(team, module).filter(status="open", disposition__isnull=True).exists():
        raise NotificationNotAllowed(f"{team.name} has no open {noun} vulnerabilities.")


def recent_single_sends(app_id, module, team=None):
    """This application's (or team's) sends from its page that are still waiting, or finished in the last few
    minutes."""
    since = timezone.now() - timedelta(minutes=RECENT_SINGLE_MINUTES)
    target = {"team": team} if team else {"app_id": app_id, "team__isnull": True}
    return list(
        SendItem.objects.filter(
            **target, batch__module=module, batch__source__in=[SendBatch.SINGLE, SendBatch.ESCALATION]
        )
        .filter(Q(status__in=[SendItem.WAITING, SendItem.SENDING]) | Q(finished_at__gte=since))
        .select_related("batch", "batch__created_by").order_by("-id")[:5]
    )


def bulk_send_running():
    return SendBatch.objects.filter(source=SendBatch.BULK, status=SendBatch.RUNNING).exists()


def active_bulk_batch():
    """The bulk send to show in the top bar: one that is sending, waiting to start, or paused."""
    batch = (
        SendBatch.objects.filter(source=SendBatch.BULK)
        .exclude(status=SendBatch.DONE).order_by("-id").first()
    )
    if batch is None:
        return None
    batch.done = batch.items.filter(status__in=SendItem.FINISHED).count()
    return batch


def email_summary(batch):
    """Tells whoever started a bulk send that it finished with emails needing attention. Quiet otherwise."""
    c = counts(batch)
    user = batch.created_by
    if batch.source != SendBatch.BULK or not (c["failed"] or c["check"]) or not (user and user.email):
        return
    context = {
        "batch": batch, "counts": c, "url": f"{settings.SITE_URL}{reverse('notification_batch', args=[batch.pk])}",
    }
    parts = [f"{c['failed']} failed"] if c["failed"] else []
    parts += [f"{c['check']} to check"] if c["check"] else []
    subject = f"[Herald] Batch #{batch.pk} finished: {' and '.join(parts)}"
    try:
        EmailMessage(subject, render_to_string("emails/batch_summary.txt", context), to=[user.email]).send()
    except Exception:  # the batch page shows the same information, so a failed summary only gets logged
        log.warning("Couldn't email the summary of batch %s to %s", batch.pk, user.email, exc_info=True)
