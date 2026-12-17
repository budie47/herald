from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db.models import Count, IntegerField, OuterRef, Subquery
from django.db.models.functions import Coalesce
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST

from apps.accounts.decorators import capability_required
from apps.applications.forms import AssignForm
from apps.core.models import AuditEvent
from apps.core.pagination import PAGE_SIZES, paginate
from apps.core.sections import server_section
from apps.findings.models import FindingStatus, ServerFinding
from apps.findings.selectors import open_counts

from . import services
from .models import Server
from .selectors import server_list, visible_servers


def servers(request):
    filters = {k: request.GET.get(k, "").strip() for k in ("q", "status", "owner", "environment")}
    open_here = ServerFinding.objects.filter(host__server=OuterRef("pk"), status=FindingStatus.OPEN)
    open_count = open_here.order_by().values("host__server").annotate(n=Count("id")).values("n")
    servers = server_list(request.user, **filters).annotate(
        n_open=Coalesce(Subquery(open_count[:1], output_field=IntegerField()), 0)
    )
    page, size = paginate(request, servers)
    environments = (
        visible_servers(request.user)
        .exclude(environment="")
        .order_by()
        .values_list("environment", flat=True)
        .distinct()
    )
    context = {
        **filters,
        "page": page,
        "size": size,
        "sizes": PAGE_SIZES,
        "environments": sorted(environments),
        "section": server_section(request.user),
        "tab": "need" if filters["owner"] == "needs" else "servers",
    }
    template = "inventory/_server_rows.html" if request.headers.get("HX-Request") else "inventory/list.html"
    return render(request, template, context)


def server_detail(request, pk):
    server = visible_servers(request.user).filter(pk=pk).first()
    if server is None:
        raise Http404("No such server.")
    history = AuditEvent.objects.filter(target_type="inventory.server", target_id=str(server.pk))[:20]
    form = AssignForm(initial={"app_id": server.application.app_id if server.application else ""})
    findings = ServerFinding.objects.filter(host__server=server)
    context = {
        "server": server,
        "form": form,
        "history": history,
        "qualys_hosts": server.qualys_hosts.all(),
        "finding_counts": open_counts(findings, kind="server"),
        "top_findings": findings.filter(status="open").select_related("vulnerability")[:20],
    }
    return render(request, "inventory/detail.html", context)


@require_GET
@capability_required("servers.assign")
def server_lookup(request):
    """<option>s of CMDB server names for the host-matching input."""
    q = request.GET.get("server", "").strip()
    names = []
    if q:
        names = (
            Server.objects.filter(name__icontains=q)
            .order_by("name_key")
            .values_list("name", "ip_addresses")[:20]
        )
    return render(request, "inventory/_lookup_options.html", {"names": names})


@require_POST
@capability_required("servers.assign")
def server_assign(request, pk):
    server = get_object_or_404(Server, pk=pk)
    form = AssignForm(request.POST)
    if form.is_valid():
        try:
            services.assign_server(
                actor=request.user, server=server, app_id=form.cleaned_data["app_id"], request=request
            )
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        else:
            messages.success(request, f"{server.name} was updated.")
    return redirect("inventory:detail", pk=server.pk)
