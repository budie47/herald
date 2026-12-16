"""Who sees which findings, and the filters shared by the pages, the CSV export and the API."""

from datetime import date

from django.db.models import Count, Q

from apps.accounts.roles import has_capability
from apps.applications.selectors import visible_applications

from .models import CloudFinding, FindingStatus, Severity


def visible_cloud_findings(user):
    """Staff see every finding, Unassigned ones included. Users see those of their applications."""
    qs = CloudFinding.objects.all()
    if user is None or has_capability(user, "applications.view_all"):
        return qs
    return qs.filter(application__in=visible_applications(user))


def filter_cloud_findings(
    qs, *, q="", status="open", severity="", app_id="", account="", asset_type="", owner="", slo=""
):
    if status in FindingStatus.values:
        qs = qs.filter(status=status)
    if severity.isdigit() and int(severity) in Severity.values:
        qs = qs.filter(severity=int(severity))
    if app_id:
        qs = qs.filter(application__app_id__iexact=app_id)
    if account:
        qs = qs.filter(account__account_id=account)
    if asset_type:
        qs = qs.filter(asset_type__iexact=asset_type)
    if owner == "unassigned":
        qs = qs.filter(application__isnull=True)
    elif owner == "assigned":
        qs = qs.filter(application__isnull=False)
    if slo == "overdue":
        qs = qs.filter(status=FindingStatus.OPEN, slo_date__lt=date.today())
    if q:
        term = q.strip()
        qs = qs.filter(
            Q(vulnerability__key__iexact=term)
            | Q(alert_id=term)
            | Q(asset_id__icontains=term)
            | Q(package__icontains=term)
            | Q(image__icontains=term)
            | Q(repository__icontains=term)
            | Q(cluster__icontains=term)
        )
    return qs


def cloud_finding_list(user, **filters):
    qs = filter_cloud_findings(visible_cloud_findings(user), **filters)
    return qs.select_related("vulnerability", "application", "account")


def open_counts(qs):
    """{'total': n, 'overdue': n, 5: n, 4: n, ...} for open findings in qs."""
    today = date.today()
    agg = qs.filter(status=FindingStatus.OPEN).aggregate(
        total=Count("id"),
        overdue=Count("id", filter=Q(slo_date__lt=today)),
        **{f"s{value}": Count("id", filter=Q(severity=value)) for value in Severity.values},
    )
    return {
        "total": agg["total"],
        "overdue": agg["overdue"],
        "by_severity": [(Severity(v), agg[f"s{v}"]) for v in sorted(Severity.values, reverse=True)],
    }
