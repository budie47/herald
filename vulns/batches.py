"""Bulk sends from the Applications page, one application at a time.

Each application is a checklist row (SendItem) whose result is saved as soon as its email is sent, so the batch page
shows progress and a worker restart carries on from the next waiting row. The worker sends for at most SLICE_SECONDS,
then queues the rest of the batch behind any other waiting jobs, so imports aren't held up by a long batch.
"""
import time

from django.db import InterfaceError, OperationalError, transaction
from django.db.models import Count, Q
from django.utils import timezone

from . import followups
from .models import CONTAINERS, SERVERS, Application, Notification, SendBatch, SendItem
from .notify import NotificationNotAllowed

SLICE_SECONDS = 60
INTERRUPTED = (
    "Herald stopped while sending this email, so it may or may not have gone out. Check with the team or the mail "
    "server before sending it again."
)


def create(app_ids, module, remark, include, user):
    """Saves the batch and its rows, then queues it. Duplicate App IDs are sent once."""
    from . import jobs

    app_ids = list(dict.fromkeys(a for a in app_ids if a))
    with transaction.atomic():
        batch = SendBatch.objects.create(
            module=SERVERS if module == SERVERS else CONTAINERS, remark=remark, include=include, total=len(app_ids),
            created_by=user,
        )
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


def run(batch_id, seconds=SLICE_SECONDS):
    """Sends waiting rows until the batch is done or the slice is over, then queues the rest."""
    from . import jobs

    batch = SendBatch.objects.get(pk=batch_id)
    if batch.status == SendBatch.DONE:
        return summary(batch)
    if batch.status == SendBatch.QUEUED:
        batch.status, batch.started_at = SendBatch.RUNNING, timezone.now()
        batch.save(update_fields=["status", "started_at"])
    resolve_interrupted(batch)
    deadline = time.monotonic() + seconds
    while True:
        item = _claim(batch)
        if item is None:
            batch.status, batch.finished_at = SendBatch.DONE, timezone.now()
            batch.save(update_fields=["status", "finished_at"])
            return summary(batch)
        _send(batch, item)
        if time.monotonic() >= deadline and batch.items.filter(status=SendItem.WAITING).exists():
            jobs.enqueue(jobs.SEND_BATCH, {"batch": batch.pk}, batch.created_by)
            c = counts(batch)
            return f"Batch #{batch.pk}: {c['done']} of {c['total']} done so far. The rest is queued."


def _claim(batch):
    with transaction.atomic():
        item = (
            batch.items.select_for_update(skip_locked=True).filter(status=SendItem.WAITING).order_by("position").first()
        )
        if item is not None:
            item.status, item.started_at = SendItem.SENDING, timezone.now()
            item.save(update_fields=["status", "started_at"])
        return item


def _send(batch, item):
    app = Application.objects.filter(app_id=item.app_id).first()
    try:
        log = followups.notify_support(app, batch.created_by, batch.remark, batch.include, batch.module)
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
        log = (
            Notification.objects.filter(
                app_id=item.app_id, module=batch.module, sent_by=batch.created_by, sent_at__gte=item.started_at,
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
    sent_or_failed = c["sent"] + c["failed"] + c["check"]
    eta_minutes = rate = None
    if batch.status == SendBatch.RUNNING and batch.started_at and sent_or_failed:
        elapsed = (timezone.now() - batch.started_at).total_seconds()
        per_email = elapsed / sent_or_failed
        rate = round(60 / per_email, 1) if per_email else None
        remaining = c["waiting"] + c["sending"]
        eta_minutes = max(1, round(remaining * per_email / 60)) if remaining else 0
    return {
        **c,
        "percent": round(c["done"] * 100 / total),
        "widths": {key: c[key] * 100 / total for key in ("sent", "failed", "skipped", "check")},
        "eta_minutes": eta_minutes,
        "rate": rate,
    }
