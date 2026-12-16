from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db.models import Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from apps.accounts.decorators import capability_required
from apps.core.csvsafe import csv_response
from apps.core.models import SiteSettings
from apps.core.pagination import PAGE_SIZES, paginate

from . import policy, services
from .models import DetectionType, FindingStatus, MatchMethod, QualysHost, Severity
from .selectors import open_counts, server_finding_list, unmatched_hosts, visible_server_findings

FILTERS = [
    "q",
    "status",
    "severity",
    "detection_type",
    "app_id",
    "server",
    "host",
    "owner",
    "kev",
    "patchable",
    "os",
    "slo",
    "seen",
]


def _filters(request):
    filters = {k: request.GET.get(k, "").strip() for k in FILTERS}
    if "status" not in request.GET:
        filters["status"] = "open"
    return filters


def server_findings(request):
    filters = _filters(request)
    page, size = paginate(request, server_finding_list(request.user, **filters))
    visible = visible_server_findings(request.user)
    context = {
        **filters,
        "not_seen_days": SiteSettings.load().not_seen_days,
        "page": page,
        "size": size,
        "sizes": PAGE_SIZES,
        "severities": Severity.choices,
        "statuses": FindingStatus.choices,
        "types": DetectionType.choices,
        "counts": open_counts(visible, kind="server"),
        "unmatched_open": visible.filter(status=FindingStatus.OPEN, host__server__isnull=True).count(),
        "query": request.GET.urlencode(),
    }
    template = (
        "findings/_server_rows.html" if request.headers.get("HX-Request") else "findings/server_list.html"
    )
    return render(request, template, context)


EXPORT_COLUMNS = [
    ("QID", "vulnerability__key"),
    ("Title", "vulnerability__title"),
    ("Status", "status"),
    ("Qualys status", "qualys_status"),
    ("Severity", "severity"),
    ("Type", "detection_type"),
    ("App ID", "host__server__application__app_id"),
    ("CMDB server", "host__server__name"),
    ("Qualys host", "host__name"),
    ("Qualys asset ID", "host__qualys_id"),
    ("IPv4", "host__ipv4"),
    ("Operating system", "host__os"),
    ("Ports", "ports"),
    ("QDS", "qds"),
    ("TruRisk", "trurisk"),
    ("CISA KEV", "vulnerability__kev"),
    ("Patchable", "vulnerability__patchable"),
    ("Category", "vulnerability__category"),
    ("First detected", "first_seen"),
    ("Last detected", "last_seen"),
    ("Remediated on", "remediated_on"),
    ("SLO due", "slo_due"),
    ("Solution", "vulnerability__solution"),
    ("Results", "results"),
]


def server_findings_csv(request):
    findings = policy.with_server_due(server_finding_list(request.user, **_filters(request))).order_by(
        "-severity", "-qds", "id"
    )
    severity = dict(Severity.choices)
    status = dict(FindingStatus.choices)
    types = dict(DetectionType.choices)

    def rows():
        for values in findings.values_list(*[f for _, f in EXPORT_COLUMNS]).iterator(chunk_size=2000):
            values = list(values)
            values[2] = status.get(values[2], values[2])
            values[4] = severity.get(values[4], values[4])
            values[5] = types.get(values[5], values[5])
            for i in (15, 16):
                values[i] = {True: "Yes", False: "No"}.get(values[i], "")
            yield values

    return csv_response("server-findings.csv", [h for h, _ in EXPORT_COLUMNS], rows())


def server_finding_detail(request, pk):
    finding = (
        policy.with_server_due(visible_server_findings(request.user))
        .select_related(
            "vulnerability", "host__server__application", "first_import", "last_import", "remediated_import"
        )
        .filter(pk=pk)
        .first()
    )
    if finding is None:
        raise Http404("No such finding.")
    overdue = finding.is_open and finding.slo_due is not None and finding.slo_due < timezone.now()
    return render(request, "findings/server_detail.html", {"f": finding, "overdue": overdue})


@capability_required("servers.assign")
def hosts(request):
    """Qualys hosts not matched to a CMDB server: their findings reach nobody until they are."""
    q = request.GET.get("q", "").strip()
    qs = unmatched_hosts().order_by("-open_findings", "name")
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(ipv4=q))
    page, size = paginate(request, qs)
    manual = QualysHost.objects.filter(match_method=MatchMethod.MANUAL).select_related("server", "matched_by")
    context = {"page": page, "size": size, "sizes": PAGE_SIZES, "q": q, "manual": manual[:200]}
    return render(request, "findings/hosts.html", context)


@require_POST
@capability_required("servers.assign")
def host_match(request, pk):
    host = get_object_or_404(QualysHost, pk=pk)
    try:
        host = services.match_host(
            actor=request.user, host=host, server_name=request.POST.get("server", ""), request=request
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        if host.server_id:
            messages.success(request, f"{host.name} is now {host.server.name}.")
        else:
            messages.warning(request, f"{host.name} isn't matched: {host.match_note}")
    return redirect(request.POST.get("next") if _safe(request.POST.get("next")) else "server_findings:hosts")


def _safe(url):
    return bool(url) and url.startswith("/") and not url.startswith("//")
