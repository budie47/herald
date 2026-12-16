"""Who an application's email goes to, and what it says."""

import csv
import io
import zipfile

from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.db.models import Count, Q
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from apps.applications.models import ContactRole
from apps.core.csvsafe import safe
from apps.findings import policy
from apps.findings.exports import CLOUD_ORDER, SERVER_ORDER, cloud_rows, server_rows
from apps.findings.models import CloudFinding, FindingStatus, ServerFinding, Severity

from .models import NotificationKind, Source

TABLE_LIMIT = 10
SUBJECT_PREFIX = {NotificationKind.REMINDER: "Reminder: ", NotificationKind.ESCALATION: "ESCALATION: "}
NOUN = {Source.CLOUD: "cloud", Source.SERVER: "server"}


class NotSent(Exception):
    """This application can't be emailed now; the message says why."""


def _emails(contacts, *roles):
    seen = []
    for role in roles:
        for c in contacts:
            if c.role == role and c.email not in seen:
                seen.append(c.email)
    return seen


def recipients(app, to_owner=False):
    """(to, cc). The team is the Support team contacts, or the Technical contacts when there is no Support team
    email (Salus fills Technical). To the owner: the Application owner contacts, copying the team."""
    contacts = list(app.contacts.all())
    team = _emails(contacts, ContactRole.SUPPORT) or _emails(contacts, ContactRole.TECHNICAL)
    also = _emails(contacts, ContactRole.OTHER)
    if to_owner:
        to = _emails(contacts, ContactRole.OWNER)
        cc = team + also
    else:
        to, cc = team, also
    return to, [e for e in dict.fromkeys(cc) if e not in to]


def missing_recipient_reason(app, to_owner=False):
    if to_owner:
        return f"{app.app_id} has no Application owner email. Add one to escalate."
    return f"{app.app_id} has no Support team or Technical contact email. Add one to notify it."


def _retired_q():
    return (
        Q(host__server__operational_status__iexact="retired")
        | Q(host__server__operational_status__iexact="non-operational")
        | Q(host__server__install_status__iexact="retired")
    )


def open_findings(app, source):
    """The open findings the application's team is asked to fix. Server findings on retired servers are left out."""
    if source == Source.CLOUD:
        return CloudFinding.objects.filter(application=app, status=FindingStatus.OPEN)
    return ServerFinding.objects.filter(host__server__application=app, status=FindingStatus.OPEN).exclude(
        _retired_q()
    )


def counts(app, source):
    qs = open_findings(app, source)
    overdue = policy.cloud_overdue_q() if source == Source.CLOUD else policy.server_overdue_q()
    agg = qs.aggregate(
        total=Count("id"),
        overdue=Count("id", filter=overdue),
        **{f"s{v}": Count("id", filter=Q(severity=v)) for v in Severity.values},
    )
    agg["by_severity"] = [(Severity(v), agg[f"s{v}"]) for v in sorted(Severity.values, reverse=True)]
    if source == Source.SERVER:
        agg["retired"] = ServerFinding.objects.filter(
            _retired_q(), host__server__application=app, status=FindingStatus.OPEN
        ).count()
    return agg


def _top(app, source):
    qs = open_findings(app, source)
    if source == Source.CLOUD:
        return list(qs.select_related("vulnerability", "account").order_by(*CLOUD_ORDER)[:TABLE_LIMIT])
    rows = policy.with_server_due(qs).select_related("vulnerability", "host__server").order_by(*SERVER_ORDER)
    return list(rows[:TABLE_LIMIT])


def _size(n):
    return f"{max(1, round(n / 1024))} KB" if n < 1024 * 1024 else f"{n / 1024 / 1024:.1f} MB"


def attach_csv(message, app, source, limit_mb, now):
    """Attach every open finding as CSV, zipped if large. Returns a label for the log, e.g. 'CSV 12 KB'."""
    qs = open_findings(app, source)
    header, rows = cloud_rows(qs) if source == Source.CLOUD else server_rows(qs)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    for row in rows:
        writer.writerow([safe(v) for v in row])
    data = ("﻿" + buffer.getvalue()).encode()
    name = f"{app.app_id}_{NOUN[source]}_findings_{now:%Y%m%d}"
    limit = limit_mb * 1024 * 1024 * 3 // 4  # email encoding (base64) grows attachments by a third
    if len(data) <= limit:
        message.attach(f"{name}.csv", data, "text/csv")
        return True, f"CSV {_size(len(data))}"
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(f"{name}.csv", data)
    if zipped.tell() <= limit:
        message.attach(f"{name}.zip", zipped.getvalue(), "application/zip")
        return True, f"ZIP {_size(zipped.tell())}"
    return False, f"Link only ({_size(len(data))})"


def build(*, app, source, kind, to, cc, sender, remark="", follow_up=None, site):
    """The email for one application. Raises NotSent when there is nothing to send."""
    now = timezone.now()
    numbers = counts(app, source)
    if not numbers["total"]:
        raise NotSent(f"{app.app_id} has no open {NOUN[source]} findings.")
    base = settings.HERALD_SITE_URL
    list_url = reverse("cloud_findings:list" if source == Source.CLOUD else "server_findings:list")
    to_owner = kind == NotificationKind.ESCALATION or (
        follow_up is not None and follow_up.status == "escalated"
    )
    context = {
        "app": app,
        "source": source,
        "noun": NOUN[source],
        "kind": kind,
        "to_owner": to_owner,
        "remark": remark,
        "follow_up": follow_up,
        "counts": numbers,
        "findings": _top(app, source),
        "limit": TABLE_LIMIT,
        "app_url": base + reverse("applications:detail", args=[app.app_id]),
        "list_url": f"{base}{list_url}?app_id={app.app_id}",
        "site_url": base,
        "slo_note": (
            "SLO dates come from Salus."
            if source == Source.CLOUD
            else f"SLO: Critical {site.slo_critical_days} days, High {site.slo_high_days}, Medium "
            f"{site.slo_medium_days}, Low {site.slo_low_days} after Qualys first detected the finding."
        ),
        "now": now,
    }
    subject = (
        f"[Herald] {SUBJECT_PREFIX.get(kind, '')}{app.app_id}: {numbers['total']} open {NOUN[source]} "
        f"finding{'s' if numbers['total'] != 1 else ''} ({numbers['overdue']} past SLO)"
    )
    message = EmailMultiAlternatives(
        subject=subject, from_email=site.smtp_sender, to=to, cc=cc, reply_to=[sender]
    )
    context["attached"], label = attach_csv(message, app, source, site.max_attachment_mb, now)
    message.body = render_to_string("emails/findings.txt", context)
    message.attach_alternative(render_to_string("emails/findings.html", context), "text/html")
    return message, {
        "subject": subject,
        "open_count": numbers["total"],
        "overdue_count": numbers["overdue"],
        "attachment": label,
    }
