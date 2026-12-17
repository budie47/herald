from django.contrib import messages
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from apps.accounts.decorators import capability_required
from apps.core.csvsafe import csv_response
from apps.core.pagination import paginate

from . import services
from .adapters import get_adapter
from .forms import UploadForm
from .models import ImportRun, RowAction


@capability_required("imports.manage")
def import_list(request):
    # The Cloud and Servers menus link here with ?kind= so the right kind is already chosen.
    form = UploadForm(
        request.POST or None, request.FILES or None, initial={"kind": request.GET.get("kind", "")}
    )
    if request.method == "POST" and form.is_valid():
        try:
            run = services.start_import(
                kind=form.cleaned_data["kind"],
                upload=form.cleaned_data["file"],
                user=request.user,
                request=request,
            )
        except services.ImportRefused as exc:
            form.add_error(None, str(exc))
        else:
            return redirect("ingest:detail", pk=run.pk)
    page, _ = paginate(request, ImportRun.objects.select_related("uploaded_by", "finished_by"))
    return render(request, "ingest/list.html", {"form": form, "page": page})


@capability_required("imports.manage")
def import_detail(request, pk):
    run = get_object_or_404(ImportRun, pk=pk)
    adapter = get_adapter(run.kind)
    tabs = [RowAction(t) for t in adapter.tabs]
    tab = request.GET.get("tab")
    if tab not in adapter.tabs:
        tab = next((t for t in tabs if run.summary.get(t.value)), tabs[0])
    rows, _ = paginate(request, run.rows.filter(action=tab), default=50)
    context = {
        "run": run,
        "tab": tab,
        "tabs": [(t, t.label, run.summary.get(t.value, 0)) for t in tabs],
        "rows": rows,
        "rows_template": adapter.rows_template,
        "notes_template": f"ingest/_notes_{run.kind}.html",
    }
    return render(request, "ingest/detail.html", context)


@capability_required("imports.manage")
def import_status(request, pk):
    """Polled by the detail page while the worker is busy. Reloads the page once it is done."""
    run = get_object_or_404(ImportRun, pk=pk)
    if not run.is_busy:
        response = HttpResponse(status=204)
        response["HX-Refresh"] = "true"
        return response
    return render(request, "ingest/_status.html", {"run": run})


@require_POST
@capability_required("imports.manage")
def import_apply(request, pk):
    run = get_object_or_404(ImportRun, pk=pk)
    try:
        services.request_apply(run=run, user=request.user, request=request)
    except services.ImportRefused as exc:
        messages.error(request, str(exc))
    return redirect("ingest:detail", pk=run.pk)


@require_POST
@capability_required("imports.manage")
def import_discard(request, pk):
    run = get_object_or_404(ImportRun, pk=pk)
    try:
        services.discard_run(run=run, user=request.user, request=request)
    except services.ImportRefused as exc:
        messages.error(request, str(exc))
        return redirect("ingest:detail", pk=run.pk)
    messages.success(request, f"Import {run.pk} was discarded. Nothing was changed.")
    return redirect("ingest:list")


@capability_required("imports.manage")
def import_rejected_csv(request, pk):
    run = get_object_or_404(ImportRun, pk=pk)
    rows = run.rows.filter(action=RowAction.REJECTED).values_list("row_number", "key", "reason")
    return csv_response(f"import-{run.pk}-rejected.csv", ["Row", "Name", "Reason"], rows.iterator())
