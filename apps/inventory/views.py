from django.contrib import messages
from django.core.exceptions import ValidationError
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from apps.accounts.decorators import capability_required
from apps.applications.forms import AssignForm
from apps.core.models import AuditEvent
from apps.core.pagination import PAGE_SIZES, paginate

from . import services
from .models import Server
from .selectors import server_list, visible_servers


def servers(request):
    filters = {k: request.GET.get(k, "").strip() for k in ("q", "status", "owner", "environment")}
    page, size = paginate(request, server_list(request.user, **filters))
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
    }
    template = "inventory/_server_rows.html" if request.headers.get("HX-Request") else "inventory/list.html"
    return render(request, template, context)


def server_detail(request, pk):
    server = visible_servers(request.user).filter(pk=pk).first()
    if server is None:
        raise Http404("No such server.")
    history = AuditEvent.objects.filter(target_type="inventory.server", target_id=str(server.pk))[:20]
    form = AssignForm(initial={"app_id": server.application.app_id if server.application else ""})
    return render(request, "inventory/detail.html", {"server": server, "form": form, "history": history})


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
