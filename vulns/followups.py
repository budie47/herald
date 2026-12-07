"""Notification follow-ups: support team first, then a manual escalation to the application owner.

A resolver team has follow-ups too: its team email first, then its escalation contact. The functions here take either
an Application or a ResolverTeam (a "party"); both have the same contact attributes.

A failed email is logged but never changes a follow-up's status.
"""
from functools import partial

from django.db import transaction
from django.utils import timezone

from .models import CONTAINERS, SERVERS, Application, FollowUp, FollowUpEvent, Notification, ResolverTeam, unique_emails
from .notify import NotificationNotAllowed, send_app_notification


def is_team(party):
    return isinstance(party, ResolverTeam)


def party_name(party):
    return party.name if is_team(party) else party.app_id


def _party_filter(party):
    return {"team": party} if is_team(party) else {"application": party}


def _sender(module, party=None):
    if is_team(party):
        from .teams import send_team_notification

        return partial(send_team_notification, module=module)
    if module == SERVERS:
        from servers.notify import send_server_notification

        return send_server_notification
    return send_app_notification


def _lock(follow_up):
    return FollowUp.objects.select_for_update().get(pk=follow_up.pk)


def _owner_recipients(app):
    to = unique_emails([app.owner_email])
    return to, unique_emails([*app.support_email_list(), *app.extra_email_list()], exclude=to)


def _event(follow_up, kind, user, remark="", include=False, notification=None, **extra):
    return FollowUpEvent.objects.create(
        follow_up=follow_up, kind=kind, actor=user, remark=remark, include_in_email=include,
        notification=notification, **extra,
    )


def notify_support(app, user, remark="", include=False, module=CONTAINERS, connection=None):
    """Opens a follow-up, or sends a reminder on the one already open for this module. app may be a ResolverTeam.

    The application is locked only to decide who gets the email and, afterwards, to record the result. It is not
    locked while the email is built and sent, so a slow mail server doesn't hold up other work on the application.
    """
    if app is None:
        raise NotificationNotAllowed("This App ID is not registered.")
    with transaction.atomic():
        app = type(app).objects.select_for_update().get(pk=app.pk)
        support = app.support_email_list()
        if not support:
            where = "team" if is_team(app) else "application"
            raise NotificationNotAllowed(f"{party_name(app)} has no team email. Add one to the {where} first.")
        follow_up = FollowUp.objects.filter(**_party_filter(app), module=module).exclude(status=FollowUp.CLOSED).first()
        if follow_up and follow_up.status == FollowUp.ESCALATED:
            to, cc = _owner_recipients(app)
        else:
            to, cc = support, unique_emails(app.extra_email_list(), exclude=support)
        kind = Notification.REMINDER if follow_up else Notification.SUPPORT
    log = _sender(module, app)(
        app, user, kind, to, cc, follow_up=follow_up, remark=remark if include else "", connection=connection
    )
    if log.status != Notification.SENT:
        return log
    with transaction.atomic():
        return _record_sent(app, user, remark, include, module, log)


def _record_sent(app, user, remark, include, module, log):
    """Opens the follow-up, or counts a reminder on the open one. Re-read under the lock, because another send for
    this application may have opened a follow-up while this email was going out."""
    type(app).objects.select_for_update().get(pk=app.pk)
    follow_up = (
        FollowUp.objects.select_for_update().filter(**_party_filter(app), module=module)
        .exclude(status=FollowUp.CLOSED).first()
    )
    now = timezone.now()
    if follow_up is None:
        follow_up = FollowUp.objects.create(
            **_party_filter(app), app_id="" if is_team(app) else app.app_id, module=module, opened_at=now,
            opened_by=user, waiting_since=now, first_vuln_count=log.vuln_count,
        )
        _event(follow_up, FollowUpEvent.SENT, user, remark, include, log)
    else:
        follow_up.reminder_count += 1
        if follow_up.status == FollowUp.RESPONDED:  # a new request after the last answer starts a new wait
            follow_up.status = FollowUp.WAITING
            follow_up.waiting_since = now
        follow_up.save(update_fields=["reminder_count", "status", "waiting_since"])
        _event(follow_up, FollowUpEvent.REMINDER, user, remark, include, log)
    if log.follow_up_id != follow_up.pk:
        log.follow_up = follow_up
        log.save(update_fields=["follow_up"])
    return log


def check_escalation(follow_up, remark=""):
    """Raises NotificationNotAllowed if this follow-up can't be escalated, so the page can say so straight away."""
    app = follow_up.party
    if not follow_up.is_open or app is None:
        raise NotificationNotAllowed("Only an open follow-up can be escalated.")
    if follow_up.status == FollowUp.ESCALATED:
        raise NotificationNotAllowed("This follow-up is already escalated. Send a reminder to the owner instead.")
    if follow_up.status == FollowUp.RESPONDED and not remark:
        raise NotificationNotAllowed("Support has responded, so a reason is required to escalate.")
    if not _owner_recipients(app)[0]:
        contact = "escalation contact" if is_team(app) else "application owner"
        raise NotificationNotAllowed(f"{party_name(app)} has no {contact} email. Add one to escalate.")


def escalate(follow_up, user, remark="", include=False, connection=None):
    """Emails the owner, copying the team. Like notify_support, nothing is locked while the email is sent."""
    with transaction.atomic():
        follow_up = _lock(follow_up)
        check_escalation(follow_up, remark)
        app = follow_up.party
        to, cc = _owner_recipients(app)
        escalation = {
            "first_notified": follow_up.opened_at,
            "reminders": follow_up.reminder_count,
            "first_count": follow_up.first_vuln_count,
            "support_team": app.support_team or "The support team",
            "responded": follow_up.status == FollowUp.RESPONDED,
            "earlier_response": follow_up.events.filter(kind=FollowUpEvent.RESPONSE).exists(),
        }
    log = _sender(follow_up.module, app)(
        app, user, Notification.ESCALATION, to, cc, follow_up=follow_up, remark=remark if include else "",
        escalation=escalation, connection=connection,
    )
    if log.status != Notification.SENT:
        return log
    with transaction.atomic():
        follow_up = _lock(follow_up)
        now = timezone.now()
        if follow_up.is_open:  # someone may have closed it while the email went out; the email still counts
            follow_up.status = FollowUp.ESCALATED
            follow_up.escalated_at = now
            follow_up.escalated_by = user
            follow_up.waiting_since = now
            follow_up.save(update_fields=["status", "escalated_at", "escalated_by", "waiting_since"])
        _event(follow_up, FollowUpEvent.ESCALATED, user, remark, include, log)
    return log


@transaction.atomic
def record_response(follow_up, user, responder, responded_on, response, close=False):
    follow_up = _lock(follow_up)
    if not follow_up.is_open:
        raise NotificationNotAllowed("This follow-up is closed.")
    _event(follow_up, FollowUpEvent.RESPONSE, user, response, responder=responder, responded_on=responded_on)
    follow_up.status = FollowUp.RESPONDED
    follow_up.save(update_fields=["status"])
    if close:
        _close(follow_up, user)
    return follow_up


@transaction.atomic
def add_remark(follow_up, user, remark):
    return _event(_lock(follow_up), FollowUpEvent.REMARK, user, remark)


def _close(follow_up, user, remark=""):
    follow_up.status = FollowUp.CLOSED
    follow_up.closed_at = timezone.now()
    follow_up.closed_by = user
    follow_up.save(update_fields=["status", "closed_at", "closed_by"])
    _event(follow_up, FollowUpEvent.CLOSED, user, remark)


@transaction.atomic
def close(follow_up, user, remark=""):
    follow_up = _lock(follow_up)
    if not follow_up.is_open:
        raise NotificationNotAllowed("This follow-up is already closed.")
    _close(follow_up, user, remark)
    return follow_up


def close_for_deleted_app(app, user):
    for follow_up in FollowUp.objects.select_for_update().filter(application=app).exclude(status=FollowUp.CLOSED):
        _close(follow_up, user, "Application deleted.")


def close_for_deleted_team(team, user):
    for follow_up in FollowUp.objects.select_for_update().filter(team=team).exclude(status=FollowUp.CLOSED):
        _close(follow_up, user, "Team deleted.")


def notify_many(payload, user):
    """Bulk send from the Applications page, run by the worker. Every attempt is in the Notification log."""
    remark, include = payload.get("remark", ""), payload.get("include", False)
    module = SERVERS if payload.get("module") == SERVERS else CONTAINERS
    apps = {a.app_id: a for a in Application.objects.filter(app_id__in=payload.get("app_ids", []))}
    sent, failed, skipped = 0, 0, 0
    for app_id in payload.get("app_ids", []):
        try:
            log = notify_support(apps.get(app_id), user, remark, include, module)
        except NotificationNotAllowed:
            skipped += 1
            continue
        if log.status == Notification.SENT:
            sent += 1
        else:
            failed += 1
    return f"Sent {sent}, failed {failed}, skipped {skipped}."
