from datetime import timedelta

from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import Count
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from apps.accounts.decorators import capability_required
from apps.core import bulk_import
from apps.core.forms import apply_errors
from apps.core.models import AuditEvent
from apps.core.pagination import PAGE_SIZES, paginate
from apps.findings.selectors import open_counts
from apps.findings.team_context import team_context

from . import importer, services
from .forms import ApplicationForm, contacts_changed
from .models import Application, ContactRole, Source
from .selectors import application_list, visible_applications

DUE_SOON = timedelta(days=7)
RECENT = timedelta(days=30)


def _get_visible(request, app_id):
    app = visible_applications(request.user).filter(app_id__iexact=app_id).first()
    if app is None:
        raise Http404("No such application.")
    return app


SORTS = {
    "risk": ("-n_critical", "-n_high", "-n_open", "app_id"),
    "overdue": ("-n_overdue", "-n_open", "app_id"),
    "app_id": ("app_id",),
}


def app_list(request):
    from apps.dashboard.models import Refresh
    from apps.dashboard.selectors import with_open_totals

    filters = {k: request.GET.get(k, "").strip() for k in ("q", "contacts", "source")}
    findings = request.GET.get("findings", "")
    sort = request.GET.get("sort", "risk")
    sort = sort if sort in SORTS else "risk"
    apps = with_open_totals(application_list(request.user, **filters), request.user)
    if findings == "open":
        apps = apps.filter(n_open__gt=0)
    elif findings == "overdue":
        apps = apps.filter(n_overdue__gt=0)
    page, size = paginate(request, apps.order_by(*SORTS[sort]))
    context = {
        **filters,
        "findings": findings,
        "sort": sort,
        "page": page,
        "size": size,
        "sizes": PAGE_SIZES,
        "sources": Source.choices,
        "refresh": Refresh.load(),
    }
    template = (
        "applications/_app_rows.html" if request.headers.get("HX-Request") else "applications/list.html"
    )
    return render(request, template, context)


def app_detail(request, app_id):
    app = _get_visible(request, app_id)
    contacts = list(app.contacts.all())
    servers = app.servers.order_by("name_key")
    accounts = app.cloud_accounts.order_by("provider", "account_id")
    history = AuditEvent.objects.filter(target_type="applications.application", target_id=str(app.pk))[:20]
    context = {
        "app": app,
        "contacts": _contact_sections(contacts),
        "contact_count": len(contacts),
        "server_count": servers.count(),
        "servers": servers[:50],
        "accounts": accounts,
        "history": history,
        **_finding_counts(request, app),
        **_finding_rows(request, app),
        "notify": _notify_context(request, app),
        **team_context(request),
    }
    context["summary"] = _summary(context)
    # The findings tab, follow-up and notifications cards open on cloud, or on server when only it has findings.
    only_server = not context["cloud_counts"]["total"] and context["server_counts"]["total"]
    context["initial_source"] = "server" if only_server else "cloud"
    return render(request, "applications/detail.html", context)


def _contact_sections(contacts):
    """The Contacts card, in the order of the form's Notification contacts section."""

    def of(role):
        return [c for c in contacts if c.role == role]

    def name(items):
        return next((c.name for c in items if c.name), "")

    support, owners = of(ContactRole.SUPPORT), of(ContactRole.OWNER)
    return {
        "support_name": name(support),
        "support": support,
        "owner_name": name(owners),
        "owners": owners,
        "extra": of(ContactRole.OTHER),
        "group": of(ContactRole.GROUP),
    }


ROWS_ON_PAGE = 25


def _finding_rows(request, app):
    """The open findings shown in the page's tabs (the first ROWS_ON_PAGE; the lists have the rest)."""
    from apps.dispositions.services import mark_pending
    from apps.findings import policy
    from apps.findings.selectors import cloud_finding_list, server_finding_list

    cloud = cloud_finding_list(request.user, app_id=app.app_id, status="open")[:ROWS_ON_PAGE]
    server = policy.with_server_due(server_finding_list(request.user, app_id=app.app_id, status="open"))
    return {
        "cloud_rows": mark_pending("cloud", list(cloud)),
        "server_rows": mark_pending("server", list(server[:ROWS_ON_PAGE])),
    }


def _summary(context):
    """The numbers in the tiles at the top: both sources together."""
    cloud, server = context["cloud_counts"], context["server_counts"]
    by_severity = [
        (sev, n + m) for (sev, n), (_, m) in zip(cloud["by_severity"], server["by_severity"], strict=True)
    ]
    return {
        "open": cloud["total"] + server["total"],
        "critical_high": sum(n for sev, n in by_severity if sev >= 4),
        "by_severity": by_severity,
        "overdue": cloud["overdue"] + server["overdue"],
        "due_soon": context["cloud_due_soon"] + context["server_due_soon"],
        "remediated": context["cloud_remediated"] + context["server_remediated"],
    }


def _finding_counts(request, app):
    """Open findings per source: all the user may see, those its own team must fix (what its email covers), and
    those handed to resolver teams, per team."""
    from apps.findings import policy
    from apps.findings.selectors import visible_cloud_findings, visible_server_findings

    now = timezone.now()
    today = timezone.localdate()
    out = {}
    for source, qs, kind in (
        ("cloud", visible_cloud_findings(request.user).filter(application=app), "cloud"),
        ("server", visible_server_findings(request.user).filter(host__server__application=app), "server"),
    ):
        out[f"{source}_counts"] = open_counts(qs, kind=kind)
        counted = qs.filter(status="open", disposition__isnull=True)
        if kind == "cloud":
            out["cloud_due_soon"] = counted.filter(
                slo_date__gte=today, slo_date__lte=today + DUE_SOON
            ).count()
            out["cloud_remediated"] = qs.filter(
                status="remediated", remediated_on__gte=today - RECENT
            ).count()
        else:
            due = policy.with_server_due(counted)
            out["server_due_soon"] = due.filter(slo_due__gte=now, slo_due__lte=now + DUE_SOON).count()
            out["server_remediated"] = qs.filter(status="remediated", remediated_on__gte=now - RECENT).count()
        out[f"{source}_own"] = open_counts(qs.filter(resolver_team__isnull=True), kind=kind)
        out[f"{source}_handed"] = list(
            qs.filter(status="open", resolver_team__isnull=False)
            .values("resolver_team", "resolver_team__name")
            .annotate(n=Count("id"))
            .order_by("-n", "resolver_team__name")
        )
    return out


def _notify_context(request, app):
    """Per source (staff only): the open follow-up and its state, who the next email would reach, the follow-up
    timeline, and the forms for its actions."""
    if not request.user.has_capability("notifications.view"):
        return {}
    from apps.core.models import SiteSettings
    from apps.notifications import content, services
    from apps.notifications.forms import CloseForm, EscalateForm, RemarkForm, ResponseForm
    from apps.notifications.models import (
        FollowUpEvent,
        FollowUpStatus,
        Notification,
        NotificationStatus,
        Source,
    )

    site = SiteSettings.load()
    out = {
        "overdue_days": site.follow_up_overdue_days,
        "copies": site.copy_email_list(),
        "copy_as": site.copy_as,
    }
    for source in Source.values:
        follow_up = services.open_follow_up(app, source)
        escalated = getattr(follow_up, "status", "") == FollowUpStatus.ESCALATED
        # Two sets of the same forms on one page, and several share field names (text): each needs its own ids, or
        # a label focuses another form's field.
        ids = f"follow-up-{source}-%s-%%s"
        events = list(
            FollowUpEvent.objects.filter(follow_up__application=app, follow_up__source=source)
            .select_related("actor", "notification")
            .order_by("-created_at", "-id")[: TIMELINE_EVENTS + 1]
        )
        out[source] = {
            "follow_up": follow_up,
            "overdue": follow_up is not None and follow_up.is_overdue(site.follow_up_overdue_days),
            "to": content.recipients(app, escalated),
            "owner_to": content.recipients(app, True)[0],
            "escalation_problem": services.escalation_problem(follow_up, "reason") if follow_up else None,
            "last": Notification.objects.filter(
                application=app, source=source, status=NotificationStatus.SENT
            ).first(),
            "events": events[:TIMELINE_EVENTS],
            "more_events": len(events) > TIMELINE_EVENTS,
            "response_form": ResponseForm(auto_id=ids % "respond"),
            "remark_form": RemarkForm(auto_id=ids % "remark"),
            "escalate_form": EscalateForm(auto_id=ids % "escalate"),
            "close_form": CloseForm(auto_id=ids % "close"),
        }
    return out


TIMELINE_EVENTS = 10


@capability_required("applications.manage")
def app_create(request):
    form = ApplicationForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        fields = {k: v for k, v in form.cleaned_data.items() if k not in form.CONTACT_FIELDS}
        try:
            app = services.create_application(
                actor=request.user, request=request, contacts=form.contact_data(), **fields
            )
        except ValidationError as exc:
            apply_errors(form, exc)
        else:
            messages.success(request, f"{app.app_id} was added.")
            return redirect("applications:detail", app_id=app.app_id)
    return render(request, "applications/form.html", {"form": form, "creating": True})


@capability_required("applications.manage")
def app_edit(request, app_id):
    app = get_object_or_404(Application, app_id__iexact=app_id)
    form = ApplicationForm(request.POST or None, instance=app, editing=True)
    if request.method == "POST" and form.is_valid():
        fields = {k: form.cleaned_data[k] for k in services.APP_FIELDS if k in form.cleaned_data}
        app.refresh_from_db()
        services.update_application(actor=request.user, application=app, request=request, **fields)
        if contacts_changed(app, form.contact_data()):
            services.set_contacts(actor=request.user, application=app, request=request, **form.contact_data())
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


# Import ------------------------------------------------------------------------------------------------------------

IMPORT = bulk_import.ImportPages(
    importer=importer,
    session_key="applications_import",
    template="applications/import.html",
    urls={
        "upload": "applications:import",
        "apply": "applications:import_apply",
        "template": "applications:import_template",
    },
    noun="application",
    nouns="applications",
    key_label="App ID",
    key_class="font-monospace",
    existing_label="App IDs already in Herald",
    done_url="applications:list",
    changed_notice="Applications changed since the file was checked. Look over the result again.",
)


@capability_required("applications.manage")
def app_import(request):
    """Upload a CSV or Excel file of applications and their contacts, and see what importing it would do."""
    return IMPORT.upload(request)


@require_POST
@capability_required("applications.manage")
def app_import_apply(request):
    return IMPORT.apply(request)


@capability_required("applications.manage")
def app_import_template(request, fmt):
    """An empty file with the import's columns, as CSV or Excel."""
    return bulk_import.template_response(
        fmt,
        file_stem="herald-applications-template",
        columns=importer.COLUMNS,
        sheet_title="Applications",
        notes=importer.TEMPLATE_NOTES,
    )
