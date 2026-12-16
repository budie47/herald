from django.http import Http404
from django.shortcuts import render

from apps.core.csvsafe import csv_response
from apps.core.models import SiteSettings
from apps.core.pagination import PAGE_SIZES, paginate

from .models import CloudFinding, FindingStatus, Severity
from .selectors import cloud_finding_list, open_counts, visible_cloud_findings

FILTERS = ["q", "status", "severity", "app_id", "account", "asset_type", "owner", "slo", "seen"]


def _filters(request):
    filters = {k: request.GET.get(k, "").strip() for k in FILTERS}
    if "status" not in request.GET:
        filters["status"] = "open"
    return filters


def cloud_findings(request):
    filters = _filters(request)
    findings = cloud_finding_list(request.user, **filters)
    page, size = paginate(request, findings)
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
    }
    template = (
        "findings/_cloud_rows.html" if request.headers.get("HX-Request") else "findings/cloud_list.html"
    )
    return render(request, template, context)


EXPORT_COLUMNS = [
    ("Alert ID", "alert_id"),
    ("Status", "status"),
    ("Severity", "severity"),
    ("CVE", "vulnerability__key"),
    ("App ID", "application__app_id"),
    ("App ID from", "app_source"),
    ("Salus App ID", "salus_app_id"),
    ("Provider", "account__provider"),
    ("Account ID", "account__account_id"),
    ("Account name", "account__name"),
    ("Asset type", "asset_type"),
    ("Asset ID", "asset_id"),
    ("Environment", "environment"),
    ("Cluster", "cluster"),
    ("Instance", "instance"),
    ("Repository", "repository"),
    ("Registry", "registry"),
    ("Image", "image"),
    ("Package", "package"),
    ("Current version", "current_version"),
    ("Recommended version", "fixed_version"),
    ("Package path", "package_path"),
    ("OS", "os"),
    ("OS version", "os_version"),
    ("OS end of life", "os_end_of_life"),
    ("First seen", "first_seen"),
    ("Last seen", "last_seen"),
    ("SLO date", "slo_date"),
    ("Remediated on", "remediated_on"),
    ("CVE link", "vulnerability__link"),
]


def cloud_findings_csv(request):
    findings = cloud_finding_list(request.user, **_filters(request)).order_by("-severity", "slo_date", "id")
    severity = dict(Severity.choices)
    status = dict(FindingStatus.choices)

    def rows():
        for values in findings.values_list(*[f for _, f in EXPORT_COLUMNS]).iterator(chunk_size=2000):
            values = list(values)
            values[1] = status.get(values[1], values[1])
            values[2] = severity.get(values[2], values[2])
            yield values

    return csv_response("cloud-findings.csv", [h for h, _ in EXPORT_COLUMNS], rows())


def cloud_finding_detail(request, alert_id):
    finding = (
        visible_cloud_findings(request.user)
        .select_related(
            "vulnerability", "application", "account", "first_import", "last_import", "remediated_import"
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
    return render(request, "findings/cloud_detail.html", {"f": finding, "others_on_asset": others})
