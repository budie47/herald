"""Background jobs: the requester's emails, and keeping findings in line with approvals (daily and after imports)."""

import logging

from django.conf import settings
from django.contrib.auth import get_user_model
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone
from procrastinate.contrib.django import app

from apps.core.email import send_email

from . import services
from .models import Action, Disposition

log = logging.getLogger(__name__)

SUBJECTS = {"approved": "approved", "rejected": "rejected", "revoked": "revoked", "expired": "expired",
            "reminded": "needs review"}  # fmt: skip


def send_update(disposition, action, actor=None, comment=""):
    """Email the person who asked. Raises on failure; callers decide what that means."""
    requester = disposition.requested_by
    if requester is None or not requester.email or not requester.is_active:
        return False
    context = {
        "d": disposition,
        "action": action,
        "actor": actor,
        "comment": comment,
        "url": settings.HERALD_SITE_URL + reverse("dispositions:detail", args=[disposition.pk]),
    }
    subject = (
        f"[Herald] {disposition.get_kind_display()} #{disposition.pk} {SUBJECTS[action]}: "
        f"{disposition.key_label or disposition.scope_label}"
    )
    send_email(
        to=[requester.email],
        subject=subject[:255],
        text=render_to_string("emails/disposition_update.txt", context),
        html=render_to_string("emails/disposition_update.html", context),
    )
    return True


@app.task(queue="email", retry=3)
def email_requester(disposition_id, action, actor_id=None, comment=""):
    disposition = Disposition.objects.select_related("requested_by").filter(pk=disposition_id).first()
    if disposition is None or action not in SUBJECTS:
        return
    actor = get_user_model().objects.filter(pk=actor_id).first() if actor_id else None
    send_update(disposition, action, actor, comment)


def send_reminders():
    """Email requesters whose approval reaches its review date within 14 days, once per review date."""
    sent = 0
    for disposition in services.due_reminders().select_related("requested_by"):
        Disposition.objects.filter(pk=disposition.pk).update(reminded_at=timezone.now())
        try:
            if send_update(disposition, "reminded"):
                services._event(
                    disposition,
                    Action.REMINDED,
                    comment=f"Reminder sent to {disposition.requested_by.email}.",
                )
                sent += 1
        except Exception:
            log.exception("Reminder for disposition %s failed", disposition.pk)
    return sent


@app.task(queue="dispositions", queueing_lock="dispositions-sync", lock="dispositions-sync")
def sync_dispositions():
    services.sync_all()


@app.periodic(cron="15 3 * * *")
@app.task(queue="dispositions", queueing_lock="dispositions-daily", lock="dispositions-sync")
def dispositions_daily(timestamp):
    services.sync_all()
    send_reminders()
