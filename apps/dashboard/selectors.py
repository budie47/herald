"""Dashboard numbers, read from the prepared totals (see models.py) and scoped to what the user may see."""

from datetime import timedelta

from django.db.models import IntegerField, OuterRef, Q, Subquery, Sum
from django.db.models.functions import Coalesce
from django.utils import timezone

from apps.accounts.roles import has_capability
from apps.applications.selectors import visible_applications
from apps.core.models import SiteSettings
from apps.findings.models import Severity

from .models import FindingTotal, Owner, Refresh, WeeklyFlow
from .services import WEEKS, first_week


def _sum(field, **filters):
    return Coalesce(Sum(field, filter=Q(**filters) if filters else None), 0)


def dashboard(user, source, app_id=""):
    """Everything one dashboard shows. `user=None` (API tokens) sees everything."""
    totals = FindingTotal.objects.filter(source=source)
    flows = WeeklyFlow.objects.filter(source=source)
    scoped = user is not None and not has_capability(user, "applications.view_all")
    if scoped:
        apps = visible_applications(user)
        totals, flows = totals.filter(application__in=apps), flows.filter(application__in=apps)
        if not SiteSettings.load().show_handed_over:
            # Settings > Findings policy: Users see only what their own team must fix.
            totals = totals.filter(handed_over=False)
    if app_id:
        totals = totals.filter(application__app_id__iexact=app_id)
        flows = flows.filter(application__app_id__iexact=app_id)

    # Aliases can't reuse the column names they sum, hence the "n_" prefix.
    sums = totals.aggregate(
        n_open=_sum("open"),
        n_critical_high=_sum("open", severity__gte=Severity.HIGH),
        n_overdue=_sum("overdue"),
        n_not_seen=_sum("not_seen"),
        n_kev=_sum("kev"),
        n_fixed_30d=_sum("fixed_30d"),
        n_excluded=_sum("excluded"),
    )
    kpis = {key.removeprefix("n_"): value for key, value in sums.items()}
    # Open findings handed to resolver teams (staff and tokens only; included in the numbers above).
    kpis["handed_over"] = 0 if scoped else totals.filter(handed_over=True).aggregate(n=_sum("open"))["n"]
    kpis["apps"] = (
        totals.filter(application__isnull=False, open__gt=0).values("application").distinct().count()
    )

    by_severity = dict(totals.values_list("severity").annotate(n=_sum("open")))
    severities = [(Severity(v), by_severity.get(v, 0)) for v in sorted(Severity.values, reverse=True)]

    gaps = {}
    if not scoped and not app_id:
        for row in (
            totals.exclude(owner=Owner.APP)
            .values("owner")
            .annotate(n_open=_sum("open"), n_critical_high=_sum("open", severity__gte=Severity.HIGH))
        ):
            gaps[row["owner"]] = {"open": row["n_open"], "critical_high": row["n_critical_high"]}

    top_apps = (
        totals.filter(application__isnull=False)
        .values("application__app_id", "application__name")
        .annotate(
            total=_sum("open"),
            critical=_sum("open", severity=Severity.CRITICAL),
            high=_sum("open", severity=Severity.HIGH),
            medium=_sum("open", severity=Severity.MEDIUM),
            low=_sum("open", severity=Severity.LOW),
            overdue=_sum("overdue"),
            not_seen=_sum("not_seen"),
        )
        .filter(total__gt=0)
        .order_by("-critical", "-high", "-total", "application__app_id")[:10]
    )

    weekly = {
        row["week"]: row for row in flows.values("week").annotate(found=_sum("found"), fixed=_sum("fixed"))
    }
    start = first_week(timezone.localdate())
    weeks = []
    for i in range(WEEKS):
        week = start + timedelta(weeks=i)
        row = weekly.get(week, {})
        weeks.append({"week": week, "found": row.get("found", 0), "fixed": row.get("fixed", 0)})

    return {
        "kpis": kpis,
        "severities": severities,
        "gaps": gaps,
        "top_apps": list(top_apps),
        "weeks": weeks,
        "scoped": scoped,
        "refresh": Refresh.load(),
    }


def with_open_totals(qs, user):
    """Annotate an Application queryset with its open findings from the prepared totals (both sources): n_open,
    n_critical, n_high, n_medium, n_low and n_overdue. As fresh as the dashboard (Refresh)."""
    totals = FindingTotal.objects.filter(application=OuterRef("pk"))
    if user is not None and not has_capability(user, "applications.view_all"):
        if not SiteSettings.load().show_handed_over:
            totals = totals.filter(handed_over=False)

    def total(field, **filters):
        rows = totals.filter(**filters).order_by().values("application").annotate(n=Sum(field)).values("n")
        return Coalesce(Subquery(rows[:1], output_field=IntegerField()), 0)

    return qs.annotate(
        n_open=total("open"),
        n_critical=total("open", severity=Severity.CRITICAL),
        n_high=total("open", severity=Severity.HIGH),
        n_medium=total("open", severity=Severity.MEDIUM),
        n_low=total("open", severity=Severity.LOW),
        n_overdue=total("overdue"),
    )
