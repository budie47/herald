"""Who an email goes to, and what it says: to an application's team, or to a resolver team (Phase 8).

An application's email leaves out the findings handed to resolver teams and only counts them; each team's email lists
its findings from every application.
"""

import csv
import io
import zipfile

from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.db.models import Count, F, Q
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from apps.applications.models import ContactRole
from apps.core.csvsafe import safe
from apps.core.models import CopyAs
from apps.findings import policy
from apps.findings.exports import CLOUD_ORDER, SERVER_ORDER, cloud_rows, server_rows
from apps.findings.models import CloudFinding, FindingStatus, ServerFinding, Severity
from apps.teams.models import ResolverTeam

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


def is_team(target):
    return isinstance(target, ResolverTeam)


def label(target):
    return target.name if is_team(target) else target.app_id


def recipients(app, to_owner=False):
    """(to, cc). The team is the Support team contacts, or the Technical contacts when there is no Support team
    email (Salus fills Technical). To the owner: the Application owner contacts, copying the team.

    For a resolver team: its team email, copying "also notify"; escalations go to its escalation email."""
    if is_team(app):
        team, also = app.email_list(), app.extra_email_list()
        if to_owner:
            to = [app.escalation_email.lower()] if app.escalation_email else []
            cc = team + also
        else:
            to, cc = team, also
        return to, [e for e in dict.fromkeys(cc) if e not in to]
    contacts = list(app.contacts.all())
    team = _emails(contacts, ContactRole.SUPPORT) or _emails(contacts, ContactRole.TECHNICAL)
    also = _emails(contacts, ContactRole.OTHER)
    if to_owner:
        to = _emails(contacts, ContactRole.OWNER)
        cc = team + also
    else:
        to, cc = team, also
    return to, [e for e in dict.fromkeys(cc) if e not in to]


def with_copies(site, to, cc):
    """(cc, bcc) with Settings > Email > copy every notification to added, as Cc or Bcc, without repeating anyone."""
    copies = [e for e in site.copy_email_list() if e not in to and e not in cc]
    if site.copy_as == CopyAs.CC:
        return cc + copies, []
    return cc, copies


def missing_recipient_reason(app, to_owner=False):
    if is_team(app):
        if to_owner:
            return f"Team {app.name} has no escalation email. Add one to escalate."
        return f"Team {app.name} has no team email. Add one to notify it."
    if to_owner:
        return f"{app.app_id} has no Application owner email. Add one to escalate."
    return f"{app.app_id} has no Support team or Technical contact email. Add one to notify it."


def _retired_q():
    return (
        Q(host__server__operational_status__iexact="retired")
        | Q(host__server__operational_status__iexact="non-operational")
        | Q(host__server__install_status__iexact="retired")
    )


def _all_open(target, source):
    """Every open finding of the application (handed over or not), or every open finding handed to the team."""
    model = CloudFinding if source == Source.CLOUD else ServerFinding
    if is_team(target):
        return model.objects.filter(resolver_team=target, status=FindingStatus.OPEN)
    owner = {"application": target} if source == Source.CLOUD else {"host__server__application": target}
    return model.objects.filter(status=FindingStatus.OPEN, **owner)


def open_findings(app, source):
    """The open findings this team is asked to fix: an application's own (not those handed to resolver teams), or
    a resolver team's from every application. Server findings on retired servers are left out."""
    return _scope(app, source).filter(disposition__isnull=True)


def _scope(app, source):
    """The open findings this email is about, counted or not (approved false positives and risk acceptances)."""
    qs = _all_open(app, source)
    if not is_team(app):
        qs = qs.filter(resolver_team__isnull=True)
    return qs if source == Source.CLOUD else qs.exclude(_retired_q())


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
        retired = _all_open(app, source).filter(_retired_q())
        if not is_team(app):
            retired = retired.filter(resolver_team__isnull=True)
        agg["retired"] = retired.count()
    from apps.dispositions.services import pending_q

    covered = _scope(app, source).filter(disposition__isnull=False)
    agg["not_counted"] = list(
        covered.values(kind=F("disposition__kind")).annotate(open=Count("id")).order_by("kind")
    )
    agg["not_counted_total"] = sum(row["open"] for row in agg["not_counted"])
    agg["pending"] = qs.filter(pending_q(source)).count()
    if is_team(app):
        app_field = "application__app_id" if source == Source.CLOUD else "host__server__application__app_id"
        agg["by_app"] = list(
            qs.values(app_id=F(app_field))
            .annotate(open=Count("id"), overdue=Count("id", filter=overdue))
            .order_by("-open", "app_id")[:TABLE_LIMIT]
        )
        agg["apps"] = qs.values(app_field).distinct().count()
    else:
        handed = _all_open(app, source).filter(resolver_team__isnull=False, disposition__isnull=True)
        if source == Source.SERVER:
            handed = handed.exclude(_retired_q())
        agg["handed"] = list(
            handed.values(team=F("resolver_team__name")).annotate(open=Count("id")).order_by("-open", "team")
        )
        agg["handed_total"] = sum(row["open"] for row in agg["handed"])
    return agg


def _top(app, source):
    qs = open_findings(app, source)
    if source == Source.CLOUD:
        related = ("vulnerability", "account", "application")
        return list(qs.select_related(*related).order_by(*CLOUD_ORDER)[:TABLE_LIMIT])
    related = ("vulnerability", "host__server__application")
    rows = policy.with_server_due(qs).select_related(*related).order_by(*SERVER_ORDER)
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
    slug = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in label(app))
    name = f"{slug}_{NOUN[source]}_findings_{now:%Y%m%d}"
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


def build(*, app, source, kind, to, cc, sender, remark="", follow_up=None, site, bcc=()):
    """The email for one application. Raises NotSent when there is nothing to send."""
    now = timezone.now()
    numbers = counts(app, source)
    name = label(app)
    team = is_team(app)
    if not numbers["total"]:
        raise NotSent(
            f"Team {name} has no open {NOUN[source]} findings handed to it."
            if team
            else f"{name} has no open {NOUN[source]} findings for its own team."
        )
    base = settings.HERALD_SITE_URL
    list_url = reverse("cloud_findings:list" if source == Source.CLOUD else "server_findings:list")
    to_owner = kind == NotificationKind.ESCALATION or (
        follow_up is not None and follow_up.status == "escalated"
    )
    if team:
        who = "escalation contact of" if to_owner else "team"
        greeting = f"{who} {name}" if to_owner else f"{name} team"
        page_url = base + reverse("teams:detail", args=[app.pk])
        filtered = f"{base}{list_url}?team={app.pk}"
    else:
        greeting = f"{'application owner' if to_owner else 'support team'} of {name}"
        greeting += f" ({app.name})" if app.name else ""
        page_url = base + reverse("applications:detail", args=[app.app_id])
        filtered = f"{base}{list_url}?app_id={app.app_id}&team=app"
    context = {
        "app": app,
        "is_team": team,
        "label": name,
        "greeting": greeting,
        "source": source,
        "noun": NOUN[source],
        "kind": kind,
        "to_owner": to_owner,
        "remark": remark,
        "follow_up": follow_up,
        "counts": numbers,
        "findings": _top(app, source),
        "limit": TABLE_LIMIT,
        "app_url": page_url,
        "list_url": filtered,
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
        f"[Herald] {SUBJECT_PREFIX.get(kind, '')}{name}: {numbers['total']} open {NOUN[source]} "
        f"finding{'s' if numbers['total'] != 1 else ''} ({numbers['overdue']} past SLO)"
    )
    message = EmailMultiAlternatives(
        subject=subject, from_email=site.smtp_sender, to=to, cc=cc, bcc=list(bcc), reply_to=[sender]
    )
    context["attached"], attachment = attach_csv(message, app, source, site.max_attachment_mb, now)
    message.body = render_to_string("emails/findings.txt", context)
    message.attach_alternative(render_to_string("emails/findings.html", context), "text/html")
    return message, {
        "subject": subject,
        "open_count": numbers["total"],
        "overdue_count": numbers["overdue"],
        "attachment": attachment,
    }
