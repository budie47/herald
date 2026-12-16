"""Read endpoints for findings. Tokens with findings:read see everything; signed-in users see their applications'
findings."""

from datetime import date, datetime

from ninja import Field, Query, Schema

from apps.findings import policy
from apps.findings.models import FindingStatus, Severity
from apps.findings.selectors import (
    filter_cloud_findings,
    filter_server_findings,
    open_counts,
    visible_cloud_findings,
    visible_server_findings,
)

from .common import PageParams, ScopedRouter, SyncFilter, caller, keyset, page_of, requires
from .errors import ERRORS, not_found
from .models import Scope

router = ScopedRouter(tags=["cloud findings"])

TEAM_DOC = (
    "The resolver team that fixes it instead of the application team; null when the application team does"
)
PLACED_DOC = (
    "'person' or 'rule' (a routing rule) when a resolver team has it or a person placed it; else null"
)
TEAM_FILTER_DOC = (
    "'app' (the application team fixes it), 'any' (a resolver team does) or a resolver team's id"
)


DISPOSITION_DOC = "The approved false positive or risk acceptance that stops it counting until review_by; null when it counts"
DISPOSITION_FILTER_DOC = (
    "'counted', 'excluded' (not counted), 'false_positive', 'risk_accepted', 'pending' (waiting for approval) or "
    "a request's id"
)


class DispositionRef(Schema):
    id: int
    kind: str = Field(description="'false_positive' or 'risk_accepted'")
    review_by: date


def placed_by(finding):
    if finding.team_locked:
        return "person"
    return "rule" if finding.resolver_team_id else None


def _findings(request):
    qs = visible_cloud_findings(caller(request))
    return qs.select_related("vulnerability", "application", "account", "resolver_team", "disposition")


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
    os_end_of_life: date | None = Field(description="From Salus 'End of Life'")
    first_seen: date
    last_seen: date
    slo_date: date | None
    remediated_on: date | None
    reopened_on: date | None
    resolver_team: str | None = Field(description=TEAM_DOC)
    team_placed_by: str | None = Field(description=PLACED_DOC)
    disposition: DispositionRef | None = Field(description=DISPOSITION_DOC)
    updated_at: datetime

    @staticmethod
    def resolve_severity(obj):
        return Severity(obj.severity).label

    @staticmethod
    def resolve_resolver_team(obj):
        return obj.resolver_team.name if obj.resolver_team_id else None

    @staticmethod
    def resolve_team_placed_by(obj):
        return placed_by(obj)

    @staticmethod
    def resolve_disposition(obj):
        return obj.disposition if obj.disposition_id else None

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


class CloudFindingFilters(SyncFilter):
    q: str = Field("", description="CVE, package, image, repository, cluster, asset or Alert ID")
    status: str = Field("open", description="'open', 'remediated' or 'all'")
    severity: str = Field("", description="5 Critical, 4 High, 3 Medium, 2 Low, 1 Info")
    app_id: str = ""
    account: str = Field("", description="Cloud account ID (AWS account or Azure subscription)")
    provider: str = Field("", description="aws, azure, gcp or other")
    asset_type: str = Field("", description="Deployed Image, Host or Serverless")
    asset_id: str = Field("", description="Exact asset ID")
    os: str = Field("", description="Part of the asset's OS name, e.g. 'Ubuntu'")
    eol_before: date | None = Field(None, description="OS end of life on or before this date (e.g. today)")
    owner: str = Field("", description="'unassigned' or 'assigned'")
    slo: str = Field("", description="'overdue' for open findings past their SLO date")
    seen: str = Field("", description="'not_seen' for open findings the scanner hasn't reported recently")
    team: str = Field("", description=TEAM_FILTER_DOC)
    disposition: str = Field("", description=DISPOSITION_FILTER_DOC)


@router.get(
    "/cloud-findings",
    response={200: page_of(CloudFindingOut), **ERRORS},
    summary="List cloud findings (Salus)",
    description="Open findings unless `status` says otherwise. For a sync, use `status=all` with `updated_since`: "
    "a finding that is remediated, reopened or moves to another App ID gets a new `updated_at`.",
)
@requires(Scope.FINDINGS)
def list_cloud_findings(request, filters: Query[CloudFindingFilters], page: Query[PageParams]):
    qs = filter_cloud_findings(_findings(request), **filters.dict(exclude={"updated_since"}))
    return keyset(qs, page, filters.updated_since)


class SeverityCount(Schema):
    severity: str
    open: int


class CloudSummaryOut(Schema):
    open: int
    past_slo: int
    by_severity: list[SeverityCount]


@router.get(
    "/cloud-findings/summary",
    response={200: CloudSummaryOut, **ERRORS},
    summary="Open cloud findings by severity",
)
@requires(Scope.FINDINGS)
def cloud_findings_summary(request, app_id: str = "", account: str = "", asset_id: str = ""):
    qs = filter_cloud_findings(
        _findings(request), status=FindingStatus.OPEN, app_id=app_id, account=account, asset_id=asset_id
    )
    counts = open_counts(qs)
    return {
        "open": counts["total"],
        "past_slo": counts["overdue"],
        "by_severity": [{"severity": sev.label, "open": n} for sev, n in counts["by_severity"]],
    }


@router.get(
    "/cloud-findings/{path:alert_id}",
    response={200: CloudFindingDetailOut, **ERRORS},
    summary="One cloud finding by Salus Alert ID",
)
@requires(Scope.FINDINGS)
def get_cloud_finding(request, alert_id: str):
    finding = _findings(request).filter(alert_id=alert_id).first()
    if finding is None:
        raise not_found(f"No cloud finding with Alert ID {alert_id}.")
    return finding


# Server findings (Qualys) --------------------------------------------------------------------------------------

server_router = ScopedRouter(tags=["server findings"])


def _server_findings(request):
    qs = visible_server_findings(caller(request))
    return policy.with_server_due(qs).select_related(
        "vulnerability", "host__server__application", "resolver_team", "disposition"
    )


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
    ci_id: str | None = Field(description="The CMDB server's CI ID")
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
    resolver_team: str | None = Field(description=TEAM_DOC)
    team_placed_by: str | None = Field(description=PLACED_DOC)
    disposition: DispositionRef | None = Field(description=DISPOSITION_DOC)
    updated_at: datetime

    @staticmethod
    def resolve_resolver_team(obj):
        return obj.resolver_team.name if obj.resolver_team_id else None

    @staticmethod
    def resolve_team_placed_by(obj):
        return placed_by(obj)

    @staticmethod
    def resolve_disposition(obj):
        return obj.disposition if obj.disposition_id else None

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
    def resolve_ci_id(obj):
        return obj.host.server.ci_id if obj.host.server_id else None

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


class ServerFindingFilters(SyncFilter):
    q: str = Field("", description="QID, title, server, Qualys host or IPv4")
    status: str = Field("open", description="'open', 'remediated' or 'all'")
    severity: str = Field("", description="5 Critical, 4 High, 3 Medium, 2 Low, 1 Info")
    detection_type: str = Field("", description="'confirmed', 'potential' or 'information'")
    app_id: str = ""
    server: str = Field("", description="CMDB server name")
    hostname: str = Field("", description="CMDB name, FQDN, name without domain, or Qualys host name")
    ci_id: str = Field("", description="CMDB CI ID of the server")
    os: str = Field("", description="Part of the operating system name, e.g. 'Windows Server 2012'")
    owner: str = Field(
        "", description="'unmatched' (host not matched to CMDB) or 'no_app' (server without App ID)"
    )
    kev: str = Field("", description="'true' for CISA known exploited vulnerabilities only")
    slo: str = Field("", description="'overdue' for open findings past their SLO")
    seen: str = Field("", description="'not_seen' for open findings the scanner hasn't reported recently")
    team: str = Field("", description=TEAM_FILTER_DOC)
    disposition: str = Field("", description=DISPOSITION_FILTER_DOC)


@server_router.get(
    "/server-findings",
    response={200: page_of(ServerFindingOut), **ERRORS},
    summary="List server findings (Qualys)",
    description="Open findings unless `status` says otherwise. For a sync, use `status=all` with `updated_since`: "
    "a finding that is fixed, reopened or moves to another server or App ID gets a new `updated_at`.",
)
@requires(Scope.FINDINGS)
def list_server_findings(request, filters: Query[ServerFindingFilters], page: Query[PageParams]):
    qs = filter_server_findings(_server_findings(request), **filters.dict(exclude={"updated_since"}))
    return keyset(qs, page, filters.updated_since)


class ServerSummaryOut(Schema):
    open: int
    past_slo: int
    by_severity: list[SeverityCount]


@server_router.get(
    "/server-findings/summary",
    response={200: ServerSummaryOut, **ERRORS},
    summary="Open server findings by severity",
)
@requires(Scope.FINDINGS)
def server_findings_summary(request, app_id: str = "", server: str = "", hostname: str = "", ci_id: str = ""):
    qs = filter_server_findings(
        _server_findings(request),
        status=FindingStatus.OPEN,
        app_id=app_id,
        server=server,
        hostname=hostname,
        ci_id=ci_id,
    )
    counts = open_counts(qs, kind="server")
    return {
        "open": counts["total"],
        "past_slo": counts["overdue"],
        "by_severity": [{"severity": sev.label, "open": n} for sev, n in counts["by_severity"]],
    }


@server_router.get(
    "/server-findings/{int:finding_id}",
    response={200: ServerFindingDetailOut, **ERRORS},
    summary="One server finding by its Herald ID",
)
@requires(Scope.FINDINGS)
def get_server_finding(request, finding_id: int):
    finding = _server_findings(request).filter(pk=finding_id).first()
    if finding is None:
        raise not_found(f"No server finding {finding_id}.")
    return finding
