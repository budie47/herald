from django.contrib import messages
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from apps.accounts.decorators import capability_required
from apps.core.models import SiteSettings

from . import services
from .models import Owner, Source
from .selectors import dashboard

SERIES = [("found", "Found", "viz-1"), ("fixed", "Remediated", "viz-2")]


def _chart_data(weeks):
    """What static/js/charts.js draws (it measures the card, so text stays a readable size)."""
    return {
        "series": [{"key": k, "label": label, "css": css} for k, label, css in SERIES],
        "weeks": [
            {
                "label": f"{w['week']:%-d %b}",
                "title": f"Week of {w['week']:%-d %b %Y}",
                "found": w["found"],
                "fixed": w["fixed"],
            }
            for w in weeks
        ],
    }


def home(request):
    source = request.GET.get("source")
    if source not in Source.values:
        source = Source.CLOUD
    data = dashboard(request.user, source)
    site = SiteSettings.load()
    list_url = reverse("cloud_findings:list" if source == Source.CLOUD else "server_findings:list")
    gaps = data["gaps"]
    peak = max([n for _, n in data["severities"]] + [1])
    if source == Source.CLOUD:
        gap_rows = [(Owner.UNASSIGNED, gaps.get(Owner.UNASSIGNED), f"{list_url}?owner=unassigned")]
    else:
        gap_rows = [
            (Owner.UNMATCHED, gaps.get(Owner.UNMATCHED), reverse("server_findings:hosts")),
            (Owner.NO_APP, gaps.get(Owner.NO_APP), f"{list_url}?owner=no_app"),
        ]
    context = {
        **data,
        "source": source,
        "sources": Source.choices,
        "list_url": list_url,
        "site": site,
        "gap_rows": [
            (Owner(o).label, row or {"open": 0, "critical_high": 0}, url) for o, row, url in gap_rows
        ],
        "gap_total": sum((row or {}).get("open", 0) for _, row, _ in gap_rows),
        "severity_rows": [(sev, n, round(n * 100 / peak, 1)) for sev, n in data["severities"]],
        "series": SERIES,
        "chart_data": _chart_data(data["weeks"]),
    }
    if request.user.has_capability("notifications.view"):
        from apps.notifications.selectors import follow_up_counts

        context["follow_ups"] = follow_up_counts(source)
        context["overdue_days"] = site.follow_up_overdue_days
    return render(request, "dashboard/home.html", context)


@require_POST
@capability_required("imports.manage")
def refresh(request):
    services.request_refresh()
    messages.info(request, "Recounting the dashboard. Reload in a moment.")
    return redirect(request.POST.get("next") if request.POST.get("next", "").startswith("/") else "core:home")
