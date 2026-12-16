"""Read endpoints for findings. Tokens see everything; signed-in users see their applications' findings."""

from datetime import date, datetime

from django.shortcuts import get_object_or_404
from ninja import Field, Query, Router, Schema
from ninja.pagination import paginate

from apps.findings import policy
from apps.findings.models import FindingStatus, Severity
from apps.findings.selectors import (
    filter_cloud_findings,
    filter_server_findings,
    open_counts,
    visible_cloud_findings,
    visible_server_findings,
)

from .directory import Page, _is_token

router = Router(tags=["cloud findings"])


def _findings(request):
    qs = visible_cloud_findings(None if _is_token(request) else request.auth)
    return qs.select_related("vulnerability", "application", "account")


class CloudFindingOut(Schema):
    alert_id: str
    status: str
    severity: str
    cve: str
    app_id: str | None
    app_id_from: str = Field(
        description="'finding' (Salus App ID), 'account' (its cloud account) or '' (unassigned)"
    )
    provider: str
    account_id: str
    account_name: str
    asset_type: str
    asset_id: str
    environment: str
    cluster: str
    instance: str
    repository: str
    registry: str
    image: str
    package: str
    current_version: str
    fixed_version: str
    os: str
    os_version: str
    os_end_of_life: date | None
    first_seen: date
    last_seen: date
    slo_date: date | None
    remediated_on: date | None
    reopened_on: date | None

    @staticmethod
    def resolve_severity(obj):
        return Severity(obj.severity).label

    @staticmethod
    def resolve_cve(obj):
        return obj.vulnerability.key

    @staticmethod
    def resolve_app_id(obj):
        return obj.application.app_id if obj.application_id else None

    @staticmethod
    def resolve_app_id_from(obj):
        return obj.app_source

    @staticmethod
    def resolve_provider(obj):
        return obj.account.provider

    @staticmethod
    def resolve_account_id(obj):
        return obj.account.account_id

    @staticmethod
    def resolve_account_name(obj):
        return obj.account.name


class CloudFindingDetailOut(CloudFindingOut):
    package_path: str
    description: str
    link: str
    details: dict[str, str]

    @staticmethod
    def resolve_description(obj):
        return obj.vulnerability.description

    @staticmethod
    def resolve_link(obj):
        return obj.vulnerability.link


class CloudFindingFilters(Schema):
    q: str = Field("", description="CVE, package, image, repository, cluster, asset or Alert ID")
    status: str = Field("open", description="'open', 'remediated' or 'all'")
    severity: str = Field("", description="5 Critical, 4 High, 3 Medium, 2 Low, 1 Info")
    app_id: str = ""
    account: str = Field("", description="Cloud account ID")
    asset_type: str = Field("", description="Deployed Image, Host or Serverless")
    owner: str = Field("", description="'unassigned' or 'assigned'")
    slo: str = Field("", description="'overdue' for open findings past their SLO date")
    seen: str = Field("", description="'not_seen' for open findings the scanner hasn't reported recently")


@router.get("/cloud-findings", response=list[CloudFindingOut], summary="List cloud findings (Salus)")
@paginate(Page)
def list_cloud_findings(request, filters: Query[CloudFindingFilters]):
    return filter_cloud_findings(_findings(request), **filters.dict()).order_by("-severity", "slo_date", "id")


class SeverityCount(Schema):
    severity: str
    open: int


class CloudSummaryOut(Schema):
    open: int
    past_slo: int
    by_severity: list[SeverityCount]


@router.get("/cloud-findings/summary", response=CloudSummaryOut, summary="Open cloud findings by severity")
def cloud_findings_summary(request, app_id: str = "", account: str = ""):
    qs = filter_cloud_findings(_findings(request), status=FindingStatus.OPEN, app_id=app_id, account=account)
    counts = open_counts(qs)
    return {
        "open": counts["total"],
        "past_slo": counts["overdue"],
        "by_severity": [{"severity": sev.label, "open": n} for sev, n in counts["by_severity"]],
    }


@router.get("/cloud-findings/{path:alert_id}", response=CloudFindingDetailOut, summary="One cloud finding")
def get_cloud_finding(request, alert_id: str):
    return get_object_or_404(_findings(request), alert_id=alert_id)


# Server findings (Qualys) --------------------------------------------------------------------------------------

server_router = Router(tags=["server findings"])


def _server_findings(request):
    qs = visible_server_findings(None if _is_token(request) else request.auth)
    return policy.with_server_due(qs).select_related("vulnerability", "host__server__application")


class ServerFindingOut(Schema):
    id: int
    qid: int
    title: str
    status: str
    qualys_status: str
    severity: str
    detection_type: str
    app_id: str | None
    server: str | None = Field(description="CMDB server name; null when the Qualys host isn't matched")
    qualys_host: str
    qualys_asset_id: str
    ipv4: str
    operating_system: str
    ports: str
    qds: int | None
    trurisk: int | None
    kev: bool
    patchable: bool | None
    first_detected: datetime
    last_detected: datetime
    remediated_on: datetime | None
    reopened_on: datetime | None
    slo_due: datetime | None = Field(description="First detected + the SLO days for its severity (Settings)")

    @staticmethod
    def resolve_qid(obj):
        return int(obj.vulnerability.key.removeprefix("QID-"))

    @staticmethod
    def resolve_title(obj):
        return obj.vulnerability.title

    @staticmethod
    def resolve_severity(obj):
        return Severity(obj.severity).label

    @staticmethod
    def resolve_app_id(obj):
        server = obj.host.server
        return server.application.app_id if server and server.application_id else None

    @staticmethod
    def resolve_server(obj):
        return obj.host.server.name if obj.host.server_id else None

    @staticmethod
    def resolve_qualys_host(obj):
        return obj.host.name

    @staticmethod
    def resolve_qualys_asset_id(obj):
        return obj.host.qualys_id

    @staticmethod
    def resolve_ipv4(obj):
        return obj.host.ipv4

    @staticmethod
    def resolve_operating_system(obj):
        return obj.host.os

    @staticmethod
    def resolve_kev(obj):
        return obj.vulnerability.kev

    @staticmethod
    def resolve_patchable(obj):
        return obj.vulnerability.patchable

    @staticmethod
    def resolve_first_detected(obj):
        return obj.first_seen

    @staticmethod
    def resolve_last_detected(obj):
        return obj.last_seen


class ServerFindingDetailOut(ServerFindingOut):
    category: str
    threat: str
    solution: str
    results: str
    threat_indicators: str

    @staticmethod
    def resolve_category(obj):
        return obj.vulnerability.category

    @staticmethod
    def resolve_threat(obj):
        return obj.vulnerability.description

    @staticmethod
    def resolve_solution(obj):
        return obj.vulnerability.solution

    @staticmethod
    def resolve_threat_indicators(obj):
        return obj.vulnerability.threat_flags


class ServerFindingFilters(Schema):
    q: str = Field("", description="QID, title, server, Qualys host or IPv4")
    status: str = Field("open", description="'open', 'remediated' or 'all'")
    severity: str = Field("", description="5 Critical, 4 High, 3 Medium, 2 Low, 1 Info")
    detection_type: str = Field("", description="'confirmed', 'potential' or 'information'")
    app_id: str = ""
    server: str = Field("", description="CMDB server name")
    os: str = Field("", description="Part of the operating system name, e.g. 'Windows Server 2012'")
    owner: str = Field(
        "", description="'unmatched' (host not matched to CMDB) or 'no_app' (server without App ID)"
    )
    kev: str = Field("", description="'true' for CISA known exploited vulnerabilities only")
    slo: str = Field("", description="'overdue' for open findings past their SLO")
    seen: str = Field("", description="'not_seen' for open findings the scanner hasn't reported recently")


@server_router.get(
    "/server-findings", response=list[ServerFindingOut], summary="List server findings (Qualys)"
)
@paginate(Page)
def list_server_findings(request, filters: Query[ServerFindingFilters]):
    return filter_server_findings(_server_findings(request), **filters.dict()).order_by(
        "-severity", "-qds", "id"
    )


class ServerSummaryOut(Schema):
    open: int
    by_severity: list[SeverityCount]


@server_router.get(
    "/server-findings/summary", response=ServerSummaryOut, summary="Open server findings by severity"
)
def server_findings_summary(request, app_id: str = "", server: str = ""):
    qs = filter_server_findings(
        _server_findings(request), status=FindingStatus.OPEN, app_id=app_id, server=server
    )
    counts = open_counts(qs, kind="server")
    return {
        "open": counts["total"],
        "by_severity": [{"severity": sev.label, "open": n} for sev, n in counts["by_severity"]],
    }


@server_router.get(
    "/server-findings/{int:finding_id}", response=ServerFindingDetailOut, summary="One server finding"
)
def get_server_finding(request, finding_id: int):
    return get_object_or_404(_server_findings(request), pk=finding_id)
