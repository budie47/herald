"""Read endpoints for findings. Tokens see everything; signed-in users see their applications' findings."""

from datetime import date

from django.shortcuts import get_object_or_404
from ninja import Field, Query, Router, Schema
from ninja.pagination import paginate

from apps.findings.models import FindingStatus, Severity
from apps.findings.selectors import filter_cloud_findings, open_counts, visible_cloud_findings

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
