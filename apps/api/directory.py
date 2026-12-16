"""Read endpoints for applications, servers and cloud accounts.

Tokens (other systems) see everything. Signed-in users see what their role allows, exactly as on the pages.
"""

from datetime import datetime

from django.db.models import Q
from django.shortcuts import get_object_or_404
from ninja import Field, Query, Router, Schema
from ninja.pagination import PageNumberPagination, paginate

from apps.applications.models import Application, CloudAccount
from apps.applications.selectors import visible_applications, visible_cloud_accounts
from apps.inventory.models import Server
from apps.inventory.selectors import filter_servers, visible_servers

from .models import ApiToken

router = Router()


class Page(PageNumberPagination):
    """?page=N&page_size=M (default 100, at most 500)."""

    def __init__(self, **kwargs):
        super().__init__(page_size=100, max_page_size=500, **kwargs)


def _is_token(request):
    return isinstance(request.auth, ApiToken)


def _applications(request):
    return Application.objects.all() if _is_token(request) else visible_applications(request.auth)


def _servers(request):
    return (
        Server.objects.select_related("application") if _is_token(request) else visible_servers(request.auth)
    )


def _accounts(request):
    qs = CloudAccount.objects.select_related("application")
    return qs if _is_token(request) else visible_cloud_accounts(request.auth)


class ContactOut(Schema):
    role: str
    email: str
    name: str


class ApplicationOut(Schema):
    app_id: str
    name: str
    service: str
    portfolio: str
    service_area: str
    data_classification: str
    source: str
    contacts: list[ContactOut]

    @staticmethod
    def resolve_contacts(obj):
        return list(obj.contacts.all())


class ServerOut(Schema):
    name: str
    app_id: str | None
    app_source: str
    environment: str
    sys_class: str
    os: str
    os_version: str
    ip_addresses: list[str]
    fqdn: str
    ci_id: str
    operational_status: str
    install_status: str
    retired: bool
    hosting_model: str
    updated_at: datetime

    @staticmethod
    def resolve_app_id(obj):
        return obj.application.app_id if obj.application_id else None

    @staticmethod
    def resolve_retired(obj):
        return obj.is_retired


class ServerDetailOut(ServerOut):
    attributes: dict[str, str]


class CloudAccountOut(Schema):
    provider: str
    account_id: str
    name: str
    environment: str
    app_id: str | None

    @staticmethod
    def resolve_app_id(obj):
        return obj.application.app_id if obj.application_id else None


class ApplicationDetailOut(ApplicationOut):
    notes: str
    server_count: int
    cloud_accounts: list[CloudAccountOut]

    @staticmethod
    def resolve_server_count(obj):
        return obj.servers.count()

    @staticmethod
    def resolve_cloud_accounts(obj):
        return list(obj.cloud_accounts.select_related("application"))


@router.get(
    "/applications", response=list[ApplicationOut], tags=["applications"], summary="List applications"
)
@paginate(Page)
def list_applications(request, q: str = ""):
    qs = _applications(request).prefetch_related("contacts")
    if q:
        qs = qs.filter(Q(app_id__icontains=q) | Q(name__icontains=q) | Q(service__icontains=q))
    return qs.order_by("app_id")


@router.get(
    "/applications/{app_id}", response=ApplicationDetailOut, tags=["applications"], summary="One application"
)
def get_application(request, app_id: str):
    return get_object_or_404(_applications(request).prefetch_related("contacts"), app_id__iexact=app_id)


class ServerFilters(Schema):
    q: str = Field("", description="Name, IP, App ID, CI ID or OS")
    app_id: str = ""
    os: str = Field("", description="Part of the OS name, e.g. 'Windows Server 2012'")
    environment: str = ""
    status: str = Field("", description="'active' or 'retired'")


@router.get("/servers", response=list[ServerOut], tags=["servers"], summary="List servers (from CMDB)")
@paginate(Page)
def list_servers(request, filters: Query[ServerFilters]):
    qs = filter_servers(
        _servers(request), q=filters.q, status=filters.status, environment=filters.environment
    )
    if filters.app_id:
        qs = qs.filter(application__app_id__iexact=filters.app_id)
    if filters.os:
        qs = qs.filter(os__icontains=filters.os)
    return qs


@router.get(
    "/servers/{name}",
    response=ServerDetailOut,
    tags=["servers"],
    summary="One server, with every CMDB column",
)
def get_server(request, name: str):
    return get_object_or_404(_servers(request), name_key=name.strip().lower())


@router.get(
    "/cloud-accounts", response=list[CloudAccountOut], tags=["cloud accounts"], summary="List cloud accounts"
)
@paginate(Page)
def list_cloud_accounts(request, app_id: str = "", provider: str = "", assigned: bool | None = None):
    qs = _accounts(request)
    if app_id:
        qs = qs.filter(application__app_id__iexact=app_id)
    if provider:
        qs = qs.filter(provider=provider)
    if assigned is not None:
        qs = qs.filter(application__isnull=not assigned)
    return qs.order_by("provider", "account_id")
