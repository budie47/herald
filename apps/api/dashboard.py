"""Dashboard totals for other systems: the same prepared numbers the Herald dashboard shows."""

from datetime import date, datetime

from ninja import Field, Schema

from apps.dashboard.models import Owner, Source
from apps.dashboard.selectors import dashboard

from .common import ScopedRouter, caller, requires
from .errors import ERRORS
from .models import Scope

router = ScopedRouter(tags=["dashboard"])


class SeverityOpen(Schema):
    severity: str
    open: int


class AppTotals(Schema):
    app_id: str
    name: str
    open: int
    critical: int
    high: int
    medium: int
    low: int
    past_slo: int
    not_seen: int


class WeekFlow(Schema):
    week_of: date = Field(description="Monday of the week")
    found: int
    remediated: int


class DashboardOut(Schema):
    source: str
    counted_at: datetime | None = Field(description="When the totals were last counted")
    open: int
    critical_high: int
    past_slo: int
    not_seen: int
    known_exploited: int = Field(description="Server findings only: CISA KEV")
    remediated_last_30_days: int
    applications_with_open: int
    by_severity: list[SeverityOpen]
    without_app_id: dict[str, int] = Field(
        description="Open findings that reach nobody, by reason (token callers and staff only)"
    )
    top_applications: list[AppTotals]
    weekly: list[WeekFlow]


@router.get(
    "/dashboard",
    response={200: DashboardOut, **ERRORS},
    summary="Dashboard totals for cloud or server findings",
)
@requires(Scope.FINDINGS)
def get_dashboard(request, source: Source = Source.CLOUD, app_id: str = ""):
    data = dashboard(caller(request), source, app_id=app_id)
    k = data["kpis"]
    return {
        "source": source,
        "counted_at": data["refresh"].finished_at,
        "open": k["open"],
        "critical_high": k["critical_high"],
        "past_slo": k["overdue"],
        "not_seen": k["not_seen"],
        "known_exploited": k["kev"],
        "remediated_last_30_days": k["fixed_30d"],
        "applications_with_open": k["apps"],
        "by_severity": [{"severity": sev.label, "open": n} for sev, n in data["severities"]],
        "without_app_id": {Owner(o).value: row["open"] for o, row in data["gaps"].items()},
        "top_applications": [
            {
                "app_id": r["application__app_id"],
                "name": r["application__name"],
                "open": r["total"],
                "critical": r["critical"],
                "high": r["high"],
                "medium": r["medium"],
                "low": r["low"],
                "past_slo": r["overdue"],
                "not_seen": r["not_seen"],
            }
            for r in data["top_apps"]
        ],
        "weekly": [
            {"week_of": w["week"], "found": w["found"], "remediated": w["fixed"]} for w in data["weeks"]
        ],
    }
