from datetime import timedelta

from django.db.models import Q, Sum
from django.db.models.functions import Coalesce
from django.utils import timezone

from apps.applications.models import Application
from apps.core.models import SiteSettings
from apps.dashboard.models import FindingTotal

from . import content
from .models import OPEN_STATUSES, FollowUp, FollowUpStatus

SCOPES = [
    ("new", "Not yet notified (no open follow-up)"),
    ("due", "Follow-up overdue: send a reminder"),
    ("all", "Every application with open findings"),
]


def overdue_q(days=None):
    days = SiteSettings.load().follow_up_overdue_days if days is None else days
    return Q(
        status__in=[FollowUpStatus.WAITING, FollowUpStatus.ESCALATED],
        waiting_since__lte=timezone.now() - timedelta(days=days),
    )


def filter_follow_ups(qs, *, status="open", source="", q=""):
    if status == "open":
        qs = qs.filter(status__in=OPEN_STATUSES)
    elif status == "overdue":
        qs = qs.filter(overdue_q())
    elif status in FollowUpStatus.values:
        qs = qs.filter(status=status)
    if source:
        qs = qs.filter(source=source)
    if q:
        qs = qs.filter(Q(application__app_id__icontains=q.strip()) | Q(team_name__icontains=q.strip()))
    return qs


def follow_up_counts(source=None):
    qs = FollowUp.objects.filter(status__in=OPEN_STATUSES)
    if source:
        qs = qs.filter(source=source)
    return {
        "waiting": qs.filter(status=FollowUpStatus.WAITING).count(),
        "responded": qs.filter(status=FollowUpStatus.RESPONDED).count(),
        "escalated": qs.filter(status=FollowUpStatus.ESCALATED).count(),
        "overdue": qs.filter(overdue_q()).count(),
    }


def _s(field, **filters):
    return Coalesce(Sum(field, filter=Q(**filters) if filters else None), 0)


def candidates(source, scope="new", min_severity=0):
    """Applications that could be emailed now, from the dashboard's prepared totals, with who would get the email or
    why it can't be sent. Each row: app, open, critical, high, overdue, follow_up, to, reason."""
    # Findings handed to resolver teams go in the teams' emails, not the application's.
    totals = FindingTotal.objects.filter(source=source, application__isnull=False, handed_over=False)
    rows = (
        totals.values("application_id")
        .annotate(
            n_open=_s("open"),
            n_critical=_s("open", severity=5),
            n_high=_s("open", severity=4),
            n_overdue=_s("overdue"),
            n_at_least=_s("open", severity__gte=min_severity or 1),
        )
        .filter(n_open__gt=0, n_at_least__gt=0)
    )
    numbers = {r["application_id"]: r for r in rows}
    follow_ups = {
        f.application_id: f
        for f in FollowUp.objects.filter(source=source, status__in=OPEN_STATUSES, application_id__in=numbers)
    }
    due = set(
        FollowUp.objects.filter(overdue_q(), source=source, application_id__in=numbers).values_list(
            "application_id", flat=True
        )
    )
    if scope == "new":
        ids = [i for i in numbers if i not in follow_ups]
    elif scope == "due":
        ids = [i for i in numbers if i in due]
    else:
        ids = list(numbers)
    out = []
    for app in Application.objects.filter(pk__in=ids).prefetch_related("contacts").order_by("app_id"):
        follow_up = follow_ups.get(app.pk)
        to_owner = follow_up is not None and follow_up.status == FollowUpStatus.ESCALATED
        to, _ = content.recipients(app, to_owner)
        n = numbers[app.pk]
        out.append(
            {
                "app": app,
                "open": n["n_open"],
                "critical": n["n_critical"],
                "high": n["n_high"],
                "overdue": n["n_overdue"],
                "follow_up": follow_up,
                "overdue_follow_up": app.pk in due,
                "to": to,
                "reason": "" if to else content.missing_recipient_reason(app, to_owner),
            }
        )
    out.sort(key=lambda r: (-r["critical"], -r["high"], -r["open"], r["app"].app_id))
    return out
