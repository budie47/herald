from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import Count
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.html import format_html_join
from django.views.decorators.http import require_GET, require_POST

from apps.accounts.decorators import capability_required
from apps.core.forms import apply_errors
from apps.core.models import AuditEvent
from apps.core.pagination import PAGE_SIZES, paginate
from apps.findings.selectors import open_counts

from . import services
from .forms import ApplicationForm, ContactForm
from .models import Application, Contact, ContactRole, Source
from .selectors import application_list, visible_applications


def _get_visible(request, app_id):
    app = visible_applications(request.user).filter(app_id__iexact=app_id).first()
    if app is None:
        raise Http404("No such application.")
    return app


def app_list(request):
    filters = {k: request.GET.get(k, "").strip() for k in ("q", "contacts", "source")}
    page, size = paginate(request, application_list(request.user, **filters))
    context = {**filters, "page": page, "size": size, "sizes": PAGE_SIZES, "sources": Source.choices}
    template = (
        "applications/_app_rows.html" if request.headers.get("HX-Request") else "applications/list.html"
    )
    return render(request, template, context)


def app_detail(request, app_id):
    app = _get_visible(request, app_id)
    contacts = list(app.contacts.all())
    by_role = [(label, [c for c in contacts if c.role == value]) for value, label in ContactRole.choices]
    servers = app.servers.order_by("name_key")
    accounts = app.cloud_accounts.order_by("provider", "account_id")
    history = AuditEvent.objects.filter(target_type="applications.application", target_id=str(app.pk))[:20]
    context = {
        "app": app,
        "contacts_by_role": [(label, items) for label, items in by_role if items],
        "contact_count": len(contacts),
        "contact_form": ContactForm(),
        "server_count": servers.count(),
        "servers": servers[:50],
        "accounts": accounts,
        "history": history,
        **_finding_counts(request, app),
        "notify": _notify_context(request, app),
    }
    return render(request, "applications/detail.html", context)


def _finding_counts(request, app):
    """Open findings per source: all the user may see, those its own team must fix (what its email covers), and
    those handed to resolver teams, per team."""
    from apps.findings.selectors import visible_cloud_findings, visible_server_findings

    out = {}
    for source, qs, kind in (
        ("cloud", visible_cloud_findings(request.user).filter(application=app), "cloud"),
        ("server", visible_server_findings(request.user).filter(host__server__application=app), "server"),
    ):
        out[f"{source}_counts"] = open_counts(qs, kind=kind)
        out[f"{source}_own"] = open_counts(qs.filter(resolver_team__isnull=True), kind=kind)
        out[f"{source}_handed"] = list(
            qs.filter(status="open", resolver_team__isnull=False)
            .values("resolver_team", "resolver_team__name")
            .annotate(n=Count("id"))
            .order_by("-n", "resolver_team__name")
        )
    return out


def _notify_context(request, app):
    """Follow-up status and who the next email would reach, per source (staff only)."""
    if not request.user.has_capability("notifications.view"):
        return {}
    from apps.notifications.content import recipients
    from apps.notifications.models import Notification, NotificationStatus, Source
    from apps.notifications.services import open_follow_up

    out = {}
    for source in Source.values:
        follow_up = open_follow_up(app, source)
        out[source] = {
            "follow_up": follow_up,
            "to": recipients(app, getattr(follow_up, "status", "") == "escalated"),
            "last": Notification.objects.filter(
                application=app, source=source, status=NotificationStatus.SENT
            ).first(),
        }
    return out


@capability_required("applications.manage")
def app_create(request):
    form = ApplicationForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        try:
            app = services.create_application(actor=request.user, request=request, **form.cleaned_data)
        except ValidationError as exc:
            apply_errors(form, exc)
        else:
            messages.success(request, f"{app.app_id} was registered. Add its contacts next.")
            return redirect("applications:detail", app_id=app.app_id)
    return render(request, "applications/form.html", {"form": form, "creating": True})


@capability_required("applications.manage")
def app_edit(request, app_id):
    app = get_object_or_404(Application, app_id__iexact=app_id)
    form = ApplicationForm(request.POST or None, instance=app, editing=True)
    if request.method == "POST" and form.is_valid():
        fields = {k: form.cleaned_data[k] for k in services.APP_FIELDS}
        app.refresh_from_db()
        services.update_application(actor=request.user, application=app, request=request, **fields)
        messages.success(request, f"{app.app_id} was updated.")
        return redirect("applications:detail", app_id=app.app_id)
    return render(request, "applications/form.html", {"form": form, "app": app})


@capability_required("applications.manage")
def app_delete(request, app_id):
    app = get_object_or_404(Application, app_id__iexact=app_id)
    if request.method == "POST":
        services.delete_application(actor=request.user, application=app, request=request)
        messages.success(request, f"{app.app_id} was deleted.")
        return redirect("applications:list")
    context = {"app": app, "server_count": app.servers.count(), "account_count": app.cloud_accounts.count()}
    return render(request, "applications/delete.html", context)


@require_POST
@capability_required("applications.manage")
def contact_add(request, app_id):
    app = get_object_or_404(Application, app_id__iexact=app_id)
    form = ContactForm(request.POST)
    if form.is_valid():
        try:
            services.add_contact(actor=request.user, application=app, request=request, **form.cleaned_data)
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        else:
            messages.success(request, f"{form.cleaned_data['email']} was added.")
    else:
        errors = format_html_join(" ", "{}", ((e,) for errs in form.errors.values() for e in errs))
        messages.error(request, errors)
    return redirect("applications:detail", app_id=app.app_id)


@require_POST
@capability_required("applications.manage")
def contact_remove(request, app_id, pk):
    contact = get_object_or_404(Contact, pk=pk, application__app_id__iexact=app_id)
    services.remove_contact(actor=request.user, contact=contact, request=request)
    messages.success(request, f"{contact.email} was removed.")
    return redirect("applications:detail", app_id=contact.application.app_id)


@require_GET
def app_lookup(request):
    """<option>s for App ID inputs (datalist), from the applications this user can see."""
    if not (
        request.user.has_capability("cloud_accounts.assign") or request.user.has_capability("servers.assign")
    ):
        raise PermissionDenied
    q = request.GET.get("app_id", "") or request.GET.get("q", "")
    apps = application_list(request.user, q=q.strip())[:20] if q.strip() else []
    return render(request, "applications/_lookup_options.html", {"apps": apps})
