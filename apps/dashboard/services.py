import logging
import time
from collections import defaultdict
from datetime import datetime, timedelta

from django.db import connection, transaction
from django.db.models import BooleanField, Case, CharField, Count, ExpressionWrapper, F, Q, Value, When
from django.db.models.functions import TruncWeek
from django.utils import timezone

from apps.findings import policy
from apps.findings.models import CloudFinding, FindingStatus, ServerFinding

from .models import FindingTotal, Owner, Refresh, Source, WeeklyFlow

log = logging.getLogger(__name__)

WEEKS = 13
# Open findings an approved false positive or risk acceptance covers don't count (Phase 9).
COUNTED = Q(disposition__isnull=True)
_LOCK = 72_431  # pg advisory lock key: one refresh at a time


def first_week(today):
    """Monday of the oldest week shown (the current week and the 12 before it)."""
    return today - timedelta(days=today.weekday(), weeks=WEEKS - 1)


def request_refresh():
    """Recount the totals in the background once the current transaction commits. Repeated requests collapse."""
    from .tasks import refresh_dashboard

    def defer():
        try:
            refresh_dashboard.defer()
        except (
            Exception
        ) as exc:  # AlreadyEnqueued: a refresh is already waiting, which will see this change too
            if type(exc).__name__ != "AlreadyEnqueued":
                raise

    transaction.on_commit(defer)


def _server_owner():
    return Case(
        When(host__server__isnull=True, then=Value(Owner.UNMATCHED)),
        When(host__server__application__isnull=True, then=Value(Owner.NO_APP)),
        default=Value(Owner.APP),
        output_field=CharField(),
    )


def _handed():
    return ExpressionWrapper(Q(resolver_team__isnull=False), output_field=BooleanField())


def _cloud_owner():
    return Case(
        When(application__isnull=True, then=Value(Owner.UNASSIGNED)),
        default=Value(Owner.APP),
        output_field=CharField(),
    )


def _count_cloud(site, today, totals, flows):
    open_rows = (
        CloudFinding.objects.filter(status=FindingStatus.OPEN)
        .annotate(handed=_handed())
        .values("application_id", "handed", "severity")
        .annotate(
            open=Count("id", filter=COUNTED),
            overdue=Count("id", filter=policy.cloud_overdue_q(today) & COUNTED),
            not_seen=Count("id", filter=policy.cloud_not_seen_q(site, today) & COUNTED),
            excluded=Count("id", filter=~COUNTED),
        )
    )
    for r in open_rows:
        key = (
            Source.CLOUD,
            r["application_id"],
            "" if r["application_id"] else Owner.UNASSIGNED,
            r["handed"],
            r["severity"],
        )
        totals[key].update(
            open=r["open"], overdue=r["overdue"], not_seen=r["not_seen"], excluded=r["excluded"]
        )
    fixed = (
        CloudFinding.objects.filter(
            status=FindingStatus.REMEDIATED, remediated_on__gte=today - timedelta(days=30)
        )
        .annotate(handed=_handed())
        .values("application_id", "handed", "severity")
        .annotate(n=Count("id"))
    )
    for r in fixed:
        key = (
            Source.CLOUD,
            r["application_id"],
            "" if r["application_id"] else Owner.UNASSIGNED,
            r["handed"],
            r["severity"],
        )
        totals[key]["fixed_30d"] = r["n"]
    start = first_week(today)
    for field, date_field, extra in (
        ("found", "first_seen", Q()),
        ("fixed", "remediated_on", Q(status=FindingStatus.REMEDIATED)),
    ):
        rows = (
            CloudFinding.objects.filter(extra, **{f"{date_field}__gte": start})
            .annotate(week=TruncWeek(date_field), owner=_cloud_owner())
            .values("application_id", "owner", "week")
            .annotate(n=Count("id"))
        )
        for r in rows:
            flows[(Source.CLOUD, r["application_id"], r["owner"], r["week"])][field] = r["n"]


def _count_server(site, now, today, totals, flows):
    open_rows = (
        ServerFinding.objects.filter(status=FindingStatus.OPEN)
        .annotate(app=F("host__server__application_id"), owner=_server_owner(), handed=_handed())
        .values("app", "owner", "handed", "severity")
        .annotate(
            open=Count("id", filter=COUNTED),
            overdue=Count("id", filter=policy.server_overdue_q(site, now) & COUNTED),
            not_seen=Count("id", filter=policy.server_not_seen_q(site, now) & COUNTED),
            kev=Count("id", filter=Q(vulnerability__kev=True) & COUNTED),
            excluded=Count("id", filter=~COUNTED),
        )
    )
    for r in open_rows:
        totals[(Source.SERVER, r["app"], r["owner"], r["handed"], r["severity"])].update(
            open=r["open"], overdue=r["overdue"], not_seen=r["not_seen"], kev=r["kev"], excluded=r["excluded"]
        )
    fixed = (
        ServerFinding.objects.filter(
            status=FindingStatus.REMEDIATED, remediated_on__gte=now - timedelta(days=30)
        )
        .annotate(app=F("host__server__application_id"), owner=_server_owner(), handed=_handed())
        .values("app", "owner", "handed", "severity")
        .annotate(n=Count("id"))
    )
    for r in fixed:
        totals[(Source.SERVER, r["app"], r["owner"], r["handed"], r["severity"])]["fixed_30d"] = r["n"]
    tz = timezone.get_current_timezone()
    start = datetime.combine(first_week(today), datetime.min.time(), tzinfo=tz)
    for field, date_field, extra in (
        ("found", "first_seen", Q()),
        ("fixed", "remediated_on", Q(status=FindingStatus.REMEDIATED)),
    ):
        rows = (
            ServerFinding.objects.filter(extra, **{f"{date_field}__gte": start})
            .annotate(
                week=TruncWeek(date_field, tzinfo=tz),
                app=F("host__server__application_id"),
                owner=_server_owner(),
            )
            .values("app", "owner", "week")
            .annotate(n=Count("id"))
        )
        for r in rows:
            week = r["week"].date() if hasattr(r["week"], "date") else r["week"]
            flows[(Source.SERVER, r["app"], r["owner"], week)][field] = r["n"]


def refresh():
    """Count every finding into FindingTotal and WeeklyFlow, replacing what was there."""
    started = time.monotonic()
    site = policy.load()
    now = timezone.now()
    today = timezone.localdate(now)
    totals = defaultdict(dict)
    flows = defaultdict(dict)
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [_LOCK])
        _count_cloud(site, today, totals, flows)
        _count_server(site, now, today, totals, flows)
        FindingTotal.objects.all().delete()
        WeeklyFlow.objects.all().delete()
        FindingTotal.objects.bulk_create(
            FindingTotal(
                source=source,
                application_id=app,
                owner=owner,
                handed_over=handed,
                severity=severity,
                **counts,
            )
            for (source, app, owner, handed, severity), counts in totals.items()
        )
        WeeklyFlow.objects.bulk_create(
            WeeklyFlow(source=source, application_id=app, owner=owner, week=week, **counts)
            for (source, app, owner, week), counts in flows.items()
        )
        seconds = round(time.monotonic() - started, 2)
        Refresh.objects.update_or_create(
            pk=1, defaults={"finished_at": timezone.now(), "day": today, "seconds": seconds}
        )
    log.info("Dashboard totals refreshed in %ss (%s total rows)", seconds, len(totals))


def refresh_if_new_day():
    """SLO and Not seen move with the date, so count again once the local day changes."""
    last = Refresh.load()
    if last.day != timezone.localdate():
        refresh()
        return True
    return False
