"""Read endpoints for applications, contacts, servers and cloud accounts, and look-ups by any ID.

Tokens see everything their scopes allow. Signed-in users see what their role allows, exactly as on the pages.
"""

from datetime import datetime

from django.db.models import Count, Q
from ninja import Field, Query, Schema

from apps.applications.models import Application, CloudAccount, Contact
from apps.applications.selectors import visible_applications, visible_cloud_accounts
from apps.inventory.models import Server
from apps.inventory.selectors import filter_servers, servers_by_hostname, visible_servers
from apps.teams.models import ResolverTeam

from .common import (
    PageParams,
    ScopedRouter,
    SyncFilter,
    check_scope,
    has_scope,
    is_token,
    keyset,
    page_of,
    requires,
)
from .errors import ERRORS, ApiError, not_found
from .models import Scope

router = ScopedRouter()


def _applications(request):
    return Application.objects.all() if is_token(request) else visible_applications(request.auth)


def _servers(request):
    qs = Server.objects.select_related("application") if is_token(request) else visible_servers(request.auth)
    return qs.prefetch_related("qualys_hosts")


def _accounts(request):
    qs = CloudAccount.objects.select_related("application")
    return qs if is_token(request) else visible_cloud_accounts(request.auth)


def _with_contacts(request, qs):
    return qs.prefetch_related("contacts") if has_scope(request, Scope.CONTACTS) else qs


def _one(found, what):
    """The single match, else 404 (none) or 409 (several, listed in `details`)."""
    if not found:
        raise not_found(f"No {what}.")
    if len(found) > 1:
        raise ApiError(
            409,
            "ambiguous",
            f"More than one {what.split(' with ')[0]} matches; narrow the look-up.",
            details=[str(item) for item in found],
        )
    return found[0]


class ContactOut(Schema):
    role: str = Field(description="support, owner, group or other (also notify)")
    email: str
    name: str
    source: str = Field(description="Where it came from: manual (Herald), salus or cmdb")


class ApplicationOut(Schema):
    app_id: str
    name: str
    service: str
    department: str
    portfolio: str
    service_area: str
    data_classification: str
    source: str
    updated_at: datetime = Field(description="Last change to the application or its contacts")
    contacts: list[ContactOut] | None = Field(description="null when the token lacks the contacts:read scope")

    @staticmethod
    def resolve_contacts(obj, context):
        if not has_scope(context["request"], Scope.CONTACTS):
            return None
        return list(obj.contacts.all())


class QualysHostOut(Schema):
    qualys_asset_id: str
    name: str
    ipv4: str
    operating_system: str = Field(description="The OS Qualys detected")
    last_seen: datetime | None

    @staticmethod
    def resolve_qualys_asset_id(obj):
        return obj.qualys_id

    @staticmethod
    def resolve_operating_system(obj):
        return obj.os


class ServerOut(Schema):
    name: str
    app_id: str | None
    app_source: str = Field(description="'cmdb', 'manual' (assigned in Herald) or '' (no App ID)")
    environment: str
    sys_class: str
    os: str = Field(description="CMDB operating system")
    os_version: str = Field(description="CMDB operating system version")
    ip_addresses: list[str]
    fqdn: str
    ci_id: str = Field(description="CMDB CI ID (u_ci_global_id)")
    operational_status: str
    install_status: str
    retired: bool
    hosting_model: str
    updated_at: datetime
    qualys_hosts: list[QualysHostOut] = Field(description="Qualys assets matched to this server")

    @staticmethod
    def resolve_app_id(obj):
        return obj.application.app_id if obj.application_id else None

    @staticmethod
    def resolve_retired(obj):
        return obj.is_retired

    @staticmethod
    def resolve_qualys_hosts(obj):
        return list(obj.qualys_hosts.all())


class ServerDetailOut(ServerOut):
    attributes: dict[str, str] = Field(description="Every CMDB column from the last import")


class CloudAccountOut(Schema):
    provider: str = Field(description="aws, azure, gcp or other")
    account_id: str = Field(description="AWS account ID or Azure subscription ID")
    name: str
    environment: str
    app_id: str | None = Field(
        description="App ID given to the account in Herald; findings without one follow it"
    )
    assigned_at: datetime | None
    updated_at: datetime

    @staticmethod
    def resolve_app_id(obj):
        return obj.application.app_id if obj.application_id else None


class ApplicationDetailOut(ApplicationOut):
    notes: str
    server_count: int
    cloud_accounts: list[CloudAccountOut]

    @staticmethod
    def resolve_server_count(obj):
        return obj.n_servers

    @staticmethod
    def resolve_cloud_accounts(obj):
        return list(obj.cloud_accounts.all())


# Applications ---------------------------------------------------------------------------------------------------


class ApplicationFilters(SyncFilter):
    q: str = Field("", description="Part of the App ID, name, business service or department")
    contact: str = Field("", description="Applications where this email is a contact (needs contacts:read)")


def _get_application(request, app_id):
    qs = _with_contacts(request, _applications(request)).annotate(n_servers=Count("servers"))
    qs = qs.prefetch_related("cloud_accounts__application")
    app = qs.filter(app_id__iexact=app_id.strip()).first()
    if app is None:
        raise not_found(f"No application with App ID {app_id}.")
    return app


@router.get(
    "/applications",
    response={200: page_of(ApplicationOut), **ERRORS},
    tags=["applications"],
    summary="List applications",
)
@requires(Scope.APPLICATIONS)
def list_applications(request, filters: Query[ApplicationFilters], page: Query[PageParams]):
    qs = _with_contacts(request, _applications(request))
    if filters.q:
        qs = qs.filter(
            Q(app_id__icontains=filters.q)
            | Q(name__icontains=filters.q)
            | Q(service__icontains=filters.q)
            | Q(department__icontains=filters.q)
        )
    if filters.contact:
        check_scope(request, Scope.CONTACTS)
        mine = Contact.objects.filter(email=filters.contact.strip().lower()).values("application_id")
        qs = qs.filter(pk__in=mine)
    return keyset(qs, page, filters.updated_since)


@router.get(
    "/applications/{app_id}",
    response={200: ApplicationDetailOut, **ERRORS},
    tags=["applications"],
    summary="One application by App ID (capitals ignored)",
)
@requires(Scope.APPLICATIONS)
def get_application(request, app_id: str):
    return _get_application(request, app_id)


@router.get(
    "/applications/{app_id}/contacts",
    response={200: list[ContactOut], **ERRORS},
    tags=["applications"],
    summary="An application's contacts",
)
@requires(Scope.CONTACTS)
def application_contacts(request, app_id: str):
    app = _applications(request).filter(app_id__iexact=app_id.strip()).first()
    if app is None:
        raise not_found(f"No application with App ID {app_id}.")
    return list(app.contacts.all())


# Servers --------------------------------------------------------------------------------------------------------


class ServerFilters(SyncFilter):
    q: str = Field("", description="Part of the name or FQDN, or an exact IP, App ID or CI ID")
    app_id: str = ""
    hostname: str = Field("", description="Name, FQDN or name without domain (see GET /servers/{hostname})")
    ci_id: str = Field("", description="CMDB CI ID")
    ip: str = Field("", description="One IP address of the server")
    os: str = Field("", description="Part of the OS name, e.g. 'Windows Server 2012'")
    os_version: str = Field("", description="Part of the OS version")
    environment: str = ""
    status: str = Field("", description="'active' or 'retired'")
    assigned: bool | None = Field(None, description="true: with an App ID; false: without")


@router.get(
    "/servers",
    response={200: page_of(ServerOut), **ERRORS},
    tags=["servers"],
    summary="List servers (from CMDB) with OS and version",
)
@requires(Scope.SERVERS)
def list_servers(request, filters: Query[ServerFilters], page: Query[PageParams]):
    qs = filter_servers(
        _servers(request), q=filters.q, status=filters.status, environment=filters.environment
    )
    if filters.app_id:
        qs = qs.filter(application__app_id__iexact=filters.app_id)
    if filters.hostname:
        qs = qs.filter(pk__in=[s.pk for s in servers_by_hostname(_servers(request), filters.hostname)])
    if filters.ci_id:
        qs = qs.filter(ci_id__iexact=filters.ci_id.strip())
    if filters.ip:
        qs = qs.filter(ip_addresses__contains=[filters.ip.strip()])
    if filters.os:
        qs = qs.filter(os__icontains=filters.os)
    if filters.os_version:
        qs = qs.filter(os_version__icontains=filters.os_version)
    if filters.assigned is not None:
        qs = qs.filter(application__isnull=not filters.assigned)
    return keyset(qs, page, filters.updated_since)


@router.get(
    "/servers/by-ci-id/{ci_id}",
    response={200: ServerDetailOut, **ERRORS},
    tags=["servers"],
    summary="One server by CMDB CI ID",
)
@requires(Scope.SERVERS)
def get_server_by_ci_id(request, ci_id: str):
    return _one(
        list(_servers(request).filter(ci_id__iexact=ci_id.strip())[:10]), f"server with CI ID {ci_id}"
    )


@router.get(
    "/servers/{hostname}",
    response={200: ServerDetailOut, **ERRORS},
    tags=["servers"],
    summary="One server by hostname, with every CMDB column",
    description="Tries the CMDB name, then the FQDN, then the name without its domain, then a Qualys host "
    "name. Capitals are ignored. 409 `ambiguous` lists the candidates when more than one server matches.",
)
@requires(Scope.SERVERS)
def get_server(request, hostname: str):
    return _one(servers_by_hostname(_servers(request), hostname), f"server with hostname {hostname}")


# Cloud accounts -------------------------------------------------------------------------------------------------


class CloudAccountFilters(SyncFilter):
    app_id: str = ""
    provider: str = Field("", description="aws, azure, gcp or other")
    assigned: bool | None = Field(None, description="true: with an App ID; false: without")


@router.get(
    "/cloud-accounts",
    response={200: page_of(CloudAccountOut), **ERRORS},
    tags=["cloud accounts"],
    summary="List cloud accounts",
)
@requires(Scope.APPLICATIONS)
def list_cloud_accounts(request, filters: Query[CloudAccountFilters], page: Query[PageParams]):
    qs = _accounts(request)
    if filters.app_id:
        qs = qs.filter(application__app_id__iexact=filters.app_id)
    if filters.provider:
        qs = qs.filter(provider=filters.provider.lower())
    if filters.assigned is not None:
        qs = qs.filter(application__isnull=not filters.assigned)
    return keyset(qs, page, filters.updated_since)


def _find_accounts(request, account_id, provider=""):
    qs = _accounts(request).filter(account_id=account_id.strip())
    if provider:
        qs = qs.filter(provider=provider.lower())
    return list(qs[:10])


@router.get(
    "/cloud-accounts/{account_id}",
    response={200: CloudAccountOut, **ERRORS},
    tags=["cloud accounts"],
    summary="One cloud account by AWS account ID or Azure subscription ID",
)
@requires(Scope.APPLICATIONS)
def get_cloud_account(request, account_id: str, provider: str = ""):
    return _one(_find_accounts(request, account_id, provider), f"cloud account with ID {account_id}")


# Look-up --------------------------------------------------------------------------------------------------------


class LookupOut(Schema):
    matched_by: str = Field(description="app_id, hostname, ci_id or account_id")
    application: ApplicationOut | None = Field(
        description="The owner; null when the server or account has none"
    )
    server: ServerOut | None
    cloud_account: CloudAccountOut | None


@router.get(
    "/lookup",
    response={200: LookupOut, **ERRORS},
    tags=["look-up"],
    summary="Who owns this? Find the application by App ID, hostname, CMDB CI ID or cloud account ID",
    description="Give exactly one of `app_id`, `hostname`, `ci_id` or `account_id` (with `provider` if the same "
    "ID exists for two providers). Hostname and CI ID look-ups also need the servers:read scope. 404 when "
    "nothing matches, 409 `ambiguous` when several do.",
)
@requires(Scope.APPLICATIONS)
def lookup(
    request, app_id: str = "", hostname: str = "", ci_id: str = "", account_id: str = "", provider: str = ""
):
    given = {
        k: v.strip()
        for k, v in dict(app_id=app_id, hostname=hostname, ci_id=ci_id, account_id=account_id).items()
        if v.strip()
    }
    if len(given) != 1:
        raise ApiError(400, "bad_request", "Give exactly one of app_id, hostname, ci_id or account_id.")
    ((kind, value),) = given.items()
    result = {"matched_by": kind, "application": None, "server": None, "cloud_account": None}
    if kind == "app_id":
        result["application"] = _get_application(request, value)
        return result
    if kind in {"hostname", "ci_id"}:
        check_scope(request, Scope.SERVERS)
        if kind == "hostname":
            server = _one(servers_by_hostname(_servers(request), value), f"server with hostname {value}")
        else:
            found = list(_servers(request).filter(ci_id__iexact=value)[:10])
            server = _one(found, f"server with CI ID {value}")
        result["server"] = server
        owner = server.application
    else:
        account = _one(_find_accounts(request, value, provider), f"cloud account with ID {value}")
        result["cloud_account"] = account
        owner = account.application
    if owner is not None:
        result["application"] = _with_contacts(request, Application.objects.filter(pk=owner.pk)).get()
    return result


# Resolver teams -------------------------------------------------------------------------------------------------


class ResolverTeamOut(Schema):
    id: int
    name: str
    description: str
    open_cloud: int = Field(description="Open cloud findings handed to it")
    open_server: int = Field(description="Open server findings handed to it")
    emails: list[str] | None = Field(description="Team email; null without the contacts:read scope")
    escalation_email: str | None = Field(description="null without the contacts:read scope")
    updated_at: datetime

    @staticmethod
    def resolve_emails(obj, context):
        return obj.email_list() if has_scope(context["request"], Scope.CONTACTS) else None

    @staticmethod
    def resolve_escalation_email(obj, context):
        return obj.escalation_email if has_scope(context["request"], Scope.CONTACTS) else None


@router.get(
    "/resolver-teams",
    response={200: list[ResolverTeamOut], **ERRORS},
    tags=["resolver teams"],
    summary="Resolver teams and how many open findings each fixes",
    description="Teams that fix findings for many applications. Findings name their team in `resolver_team`; filter "
    "findings with `team=<id>`.",
)
@requires(Scope.APPLICATIONS)
def list_resolver_teams(request):
    from apps.teams.selectors import open_counts, visible_teams

    teams = list(visible_teams(request.auth) if not is_token(request) else ResolverTeam.objects.all())
    counts = open_counts(teams)
    for team in teams:
        team.open_cloud, team.open_server = counts[team.pk]["cloud"], counts[team.pk]["server"]
    return teams
