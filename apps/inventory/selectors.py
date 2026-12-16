from django.db.models import Q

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
    elif owner == "assigned":
        qs = qs.filter(application__isnull=False)
    if environment:
        qs = qs.filter(environment__iexact=environment)
    return qs.order_by("name_key")
