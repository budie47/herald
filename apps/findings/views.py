from django.http import Http404
from django.shortcuts import render

from apps.core.csvsafe import csv_response
from apps.core.models import SiteSettings
from apps.core.pagination import PAGE_SIZES, paginate
from apps.core.sections import cloud_section
from apps.dispositions.models import CLOSED
from apps.dispositions.services import mark_pending

from .chips import filter_chips
from .exports import cloud_rows
from .models import CloudFinding, FindingStatus, Severity
from .selectors import cloud_finding_list, open_counts, visible_cloud_findings
from .team_context import team_context, team_history

FILTERS = [
    "q", "status", "severity", "app_id", "account", "asset_type", "owner", "slo", "seen", "team", "disposition",
]  # fmt: skip


def _filters(request):
    filters = {k: request.GET.get(k, "").strip() for k in FILTERS}
    if "status" not in request.GET:
        filters["status"] = "open"
    return filters


def cloud_findings(request):
    filters = _filters(request)
    findings = cloud_finding_list(request.user, **filters)
    page, size = paginate(request, findings)
    page.object_list = mark_pending("cloud", list(page.object_list))
    context = {
        **filters,
        "not_seen_days": SiteSettings.load().not_seen_days,
        "page": page,
        "size": size,
        "sizes": PAGE_SIZES,
        "severities": Severity.choices,
        "statuses": FindingStatus.choices,
        "asset_types": ["Deployed Image", "Host", "Serverless"],
        "counts": open_counts(visible_cloud_findings(request.user)),
        "query": request.GET.urlencode(),
        **team_context(request),
        "section": cloud_section(request.user),
        "tab": "findings",
    }
    context["chips"] = filter_chips(
        request, filters, not_seen_days=context["not_seen_days"], teams=context["team_choices"]
    )
    template = (
        "findings/_cloud_rows.html" if request.headers.get("HX-Request") else "findings/cloud_list.html"
    )
    return render(request, template, context)


def cloud_findings_csv(request):
    header, rows = cloud_rows(cloud_finding_list(request.user, **_filters(request)))
    return csv_response("cloud-findings.csv", header, rows)


def cloud_finding_detail(request, alert_id):
    finding = (
        visible_cloud_findings(request.user)
        .select_related(
            "vulnerability",
            "application",
            "account",
            "first_import",
            "last_import",
            "remediated_import",
            "resolver_team",
            "routing_rule",
            "disposition",
        )
        .filter(alert_id=alert_id)
        .first()
    )
    if finding is None:
        raise Http404("No such finding.")
    others = (
        CloudFinding.objects.filter(
            account=finding.account, asset_id=finding.asset_id, status=FindingStatus.OPEN
        )
        .exclude(pk=finding.pk)
        .count()
    )
    context = {
        "f": finding,
        "others_on_asset": others,
        "team_history": team_history("cloud", finding.pk),
        "finding_requests": finding.dispositions.filter(status="pending"),
        "earlier_requests": finding.dispositions.filter(status__in=CLOSED).order_by("-pk"),
        **team_context(request),
    }
    return render(request, "findings/cloud_detail.html", context)
