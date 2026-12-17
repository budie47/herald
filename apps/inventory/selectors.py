from django.db.models import Exists, OuterRef, Q

from apps.accounts.roles import has_capability
from apps.applications.selectors import visible_applications

from .models import Server


def visible_servers(user):
    qs = Server.objects.select_related("application")
    if has_capability(user, "applications.view_all"):
        return qs
    return qs.filter(application__in=visible_applications(user))


def server_list(user, **filters):
    return filter_servers(visible_servers(user), **filters)


def filter_servers(qs, *, q="", status="", owner="", environment=""):
    if q:
        term = q.strip()
        qs = qs.filter(
            Q(name__icontains=term)
            | Q(fqdn__icontains=term)
            | Q(ci_id__iexact=term)
            | Q(ip_addresses__contains=[term])
            | Q(application__app_id__iexact=term)
            | Q(os__icontains=term)
        )
    if status == "active":
        qs = (
            qs.exclude(operational_status__iexact="retired")
            .exclude(operational_status__iexact="non-operational")
            .exclude(install_status__iexact="retired")
        )
    elif status == "retired":
        qs = qs.filter(
            Q(operational_status__iexact="retired")
            | Q(operational_status__iexact="non-operational")
            | Q(install_status__iexact="retired")
        )
    if owner == "unassigned":
        qs = qs.filter(application__isnull=True)
    elif owner == "needs":
        # No App ID, and open findings that therefore reach nobody.
        from apps.findings.models import ServerFinding

        open_here = ServerFinding.objects.filter(host__server=OuterRef("pk"), status="open")
        qs = qs.filter(application__isnull=True).filter(Exists(open_here))
    elif owner == "assigned":
        qs = qs.filter(application__isnull=False)
    if environment:
        qs = qs.filter(environment__iexact=environment)
    return qs.order_by("name_key")


def servers_by_hostname(qs, hostname):
    """Servers a hostname may mean, best match first: the CMDB name, else the FQDN, else the name without its
    domain (e.g. `web01.example.com` finds `WEB01`), else a Qualys host of that name matched to a server.

    Returns a list: empty when nothing matches, more than one when the hostname is ambiguous.
    """
    key = (hostname or "").strip().lower().rstrip(".")
    if not key:
        return []
    short = key.split(".")[0]
    from apps.findings.models import QualysHost

    for match in (
        Q(name_key=key),
        Q(fqdn__iexact=key),
        Q(name_key=short) | Q(name_key__startswith=f"{short}."),
        Q(pk__in=QualysHost.objects.filter(Q(name__iexact=key) | Q(name__iexact=short)).values("server_id")),
    ):
        found = list(qs.filter(match)[:10])
        if found:
            return found
    return []
