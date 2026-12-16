"""Who sees which findings, and the filters shared by the pages, the CSV export and the API."""

from django.db.models import Count, Q

from apps.accounts.roles import has_capability
from apps.applications.selectors import visible_applications
from apps.core.models import SiteSettings

from . import policy
from .models import CloudFinding, DetectionType, FindingStatus, QualysHost, ServerFinding, Severity


def _scope(user, app_path):
    """What a User sees: their applications' findings (without those handed to resolver teams when Settings says
    so), and the findings handed to the resolver teams they are on."""
    from apps.teams.selectors import teams_of

    mine = Q(**{f"{app_path}__in": visible_applications(user)})
    if not SiteSettings.load().show_handed_over:
        mine &= Q(resolver_team__isnull=True)
    teams = teams_of(user)
    return mine | Q(resolver_team__in=teams) if teams else mine


def visible_cloud_findings(user):
    """Staff see every finding, Unassigned ones included. Users see those of their applications and teams."""
    qs = CloudFinding.objects.all()
    if user is None or has_capability(user, "applications.view_all"):
        return qs
    return qs.filter(_scope(user, "application"))


def filter_team(qs, team):
    """'app': the application team fixes it; 'any': a resolver team does; a team's id: that team does."""
    if team == "app":
        return qs.filter(resolver_team__isnull=True)
    if team == "any":
        return qs.filter(resolver_team__isnull=False)
    if team.isdigit():
        return qs.filter(resolver_team_id=int(team))
    return qs


def filter_cloud_findings(
    qs,
    *,
    q="",
    status="open",
    severity="",
    app_id="",
    account="",
    provider="",
    asset_type="",
    asset_id="",
    owner="",
    slo="",
    seen="",
    os="",
    eol_before=None,
    team="",
    disposition="",
):
    qs = filter_team(qs, team)
    if disposition:
        from apps.dispositions.services import filter_findings

        qs = filter_findings(qs, "cloud", disposition)
    if status in FindingStatus.values:
        qs = qs.filter(status=status)
    if severity.isdigit() and int(severity) in Severity.values:
        qs = qs.filter(severity=int(severity))
    if app_id:
        qs = qs.filter(application__app_id__iexact=app_id)
    if account:
        qs = qs.filter(account__account_id=account)
    if provider:
        qs = qs.filter(account__provider=provider.lower())
    if asset_type:
        qs = qs.filter(asset_type__iexact=asset_type)
    if asset_id:
        qs = qs.filter(asset_id=asset_id)
    if os:
        qs = qs.filter(os__icontains=os)
    if eol_before:
        qs = qs.filter(os_end_of_life__lte=eol_before)
    if owner == "unassigned":
        qs = qs.filter(application__isnull=True)
    elif owner == "assigned":
        qs = qs.filter(application__isnull=False)
    if slo == "overdue":
        qs = qs.filter(policy.cloud_overdue_q())
    if seen == "not_seen":
        qs = qs.filter(policy.cloud_not_seen_q())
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
    return qs.select_related("vulnerability", "application", "account", "resolver_team", "disposition")


def open_counts(qs, kind="cloud"):
    """{'total', 'overdue', 'by_severity': [(Severity, n), ...], 'excluded'} for open findings in qs (cloud or
    server). Findings an approved false positive or risk acceptance covers don't count; `excluded` says how many."""
    overdue = policy.cloud_overdue_q() if kind == "cloud" else policy.server_overdue_q()
    counted = Q(disposition__isnull=True)
    agg = qs.filter(status=FindingStatus.OPEN).aggregate(
        total=Count("id", filter=counted),
        overdue=Count("id", filter=overdue & counted),
        excluded=Count("id", filter=Q(disposition__isnull=False)),
        **{f"s{value}": Count("id", filter=Q(severity=value) & counted) for value in Severity.values},
    )
    return {
        "total": agg["total"],
        "overdue": agg["overdue"],
        "excluded": agg["excluded"],
        "by_severity": [(Severity(v), agg[f"s{v}"]) for v in sorted(Severity.values, reverse=True)],
    }


def visible_server_findings(user):
    """Staff see every server finding, unmatched hosts included. Users see those on their applications' servers, and
    those handed to their resolver teams."""
    qs = ServerFinding.objects.all()
    if user is None or has_capability(user, "applications.view_all"):
        return qs
    return qs.filter(_scope(user, "host__server__application"))


def filter_server_findings(
    qs,
    *,
    q="",
    status="open",
    severity="",
    detection_type="",
    app_id="",
    server="",
    host="",
    hostname="",
    ci_id="",
    owner="",
    kev="",
    patchable="",
    os="",
    slo="",
    seen="",
    team="",
    disposition="",
):
    qs = filter_team(qs, team)
    if disposition:
        from apps.dispositions.services import filter_findings

        qs = filter_findings(qs, "server", disposition)
    if status in FindingStatus.values:
        qs = qs.filter(status=status)
    if severity.isdigit() and int(severity) in Severity.values:
        qs = qs.filter(severity=int(severity))
    if detection_type in DetectionType.values:
        qs = qs.filter(detection_type=detection_type)
    if app_id:
        qs = qs.filter(host__server__application__app_id__iexact=app_id)
    if server:
        qs = qs.filter(host__server__name_key=server.strip().lower())
    if host:
        qs = qs.filter(host__qualys_id=host)
    if hostname:
        name = hostname.strip().lower()
        qs = qs.filter(
            Q(host__server__name_key=name)
            | Q(host__server__fqdn__iexact=name)
            | Q(host__name__iexact=name)
            | Q(host__server__name_key=name.split(".")[0])
        )
    if ci_id:
        qs = qs.filter(host__server__ci_id__iexact=ci_id.strip())
    if owner == "unmatched":
        qs = qs.filter(host__server__isnull=True)
    elif owner == "no_app":
        qs = qs.filter(host__server__isnull=False, host__server__application__isnull=True)
    if kev in {"1", "true", "yes"}:
        qs = qs.filter(vulnerability__kev=True)
    if patchable in {"1", "true", "yes"}:
        qs = qs.filter(vulnerability__patchable=True)
    if os:
        qs = qs.filter(Q(host__os__icontains=os) | Q(host__server__os__icontains=os))
    if slo == "overdue":
        qs = qs.filter(policy.server_overdue_q())
    if seen == "not_seen":
        qs = qs.filter(policy.server_not_seen_q())
    if q:
        term = q.strip()
        qid = term.upper().removeprefix("QID-").removeprefix("QID ").strip()
        match = (
            Q(vulnerability__title__icontains=term)
            | Q(host__name__icontains=term)
            | Q(host__ipv4=term)
            | Q(host__server__name__icontains=term)
        )
        if qid.isdigit():
            match |= Q(vulnerability__key=f"QID-{qid}")
        qs = qs.filter(match)
    return qs


def server_finding_list(user, **filters):
    qs = filter_server_findings(visible_server_findings(user), **filters)
    return qs.select_related("vulnerability", "host__server__application", "resolver_team", "disposition")


def unmatched_hosts():
    return QualysHost.objects.filter(server__isnull=True).annotate(
        open_findings=Count("findings", filter=Q(findings__status=FindingStatus.OPEN))
    )
