from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from apps.accounts.decorators import capability_required
from apps.applications.models import Application
from apps.core.forms import apply_errors
from apps.core.models import SiteSettings
from apps.core.pagination import PAGE_SIZES, paginate

from . import content, services
from .forms import ChooseForm, CloseForm, EscalateForm, NotifyForm, RemarkForm, ResponseForm, SendForm
from .models import (
    FINISHED,
    FollowUp,
    FollowUpStatus,
    Notification,
    NotificationKind,
    NotificationStatus,
    SendBatch,
    Source,
)
from .selectors import SCOPES, candidates, filter_follow_ups, follow_up_counts


def _source(value):
    return value if value in Source.values else Source.CLOUD


# Follow-ups -------------------------------------------------------------------------------------------------------


@capability_required("notifications.view")
def follow_ups(request):
    filters = {k: request.GET.get(k, "").strip() for k in ("status", "source", "q")}
    filters["status"] = filters["status"] or "open"
    qs = filter_follow_ups(FollowUp.objects.select_related("application", "team"), **filters).order_by(
        "waiting_since"
    )
    page, size = paginate(request, qs)
    return render(
        request,
        "notifications/follow_ups.html",
        {
            **filters,
            "page": page,
            "size": size,
            "sizes": PAGE_SIZES,
            "sources": Source.choices,
            "statuses": [("open", "Open"), ("overdue", "Overdue"), *FollowUpStatus.choices, ("all", "All")],
            "counts": follow_up_counts(),
            "overdue_days": SiteSettings.load().follow_up_overdue_days,
        },
    )


# The follow-up page has several forms with the same field names (remark, text): each gets its own ids.
FORM_IDS = {
    "notify_form": "remind-%s",
    "escalate_form": "escalate-%s",
    "response_form": "respond-%s",
    "remark_form": "remark-%s",
    "close_form": "close-%s",
}


def _follow_up_context(request, follow_up, **forms):
    site = SiteSettings.load()
    target = follow_up.target
    to_owner = follow_up.status == FollowUpStatus.ESCALATED
    return {
        "f": follow_up,
        "app": follow_up.application,
        "team": follow_up.team,
        "events": follow_up.events.select_related("actor", "notification"),
        "overdue": follow_up.is_overdue(site.follow_up_overdue_days),
        "overdue_days": site.follow_up_overdue_days,
        "next_to": content.recipients(target, to_owner) if target else ([], []),
        "site": site,
        "owner_to": content.recipients(target, True)[0] if target else [],
        "escalation_problem": services.escalation_problem(follow_up, "reason") if follow_up.is_open else None,
        "notify_form": forms.get("notify_form")
        or NotifyForm(initial={"source": follow_up.source}, auto_id=FORM_IDS["notify_form"]),
        "escalate_form": forms.get("escalate_form") or EscalateForm(auto_id=FORM_IDS["escalate_form"]),
        "response_form": forms.get("response_form") or ResponseForm(auto_id=FORM_IDS["response_form"]),
        "remark_form": forms.get("remark_form") or RemarkForm(auto_id=FORM_IDS["remark_form"]),
        "close_form": forms.get("close_form") or CloseForm(auto_id=FORM_IDS["close_form"]),
        "emails": follow_up.emails.order_by("-created_at")[:20],
    }


@capability_required("notifications.view")
def follow_up_detail(request, pk):
    follow_up = get_object_or_404(FollowUp.objects.select_related("application", "team"), pk=pk)
    return render(request, "notifications/follow_up.html", _follow_up_context(request, follow_up))


def _follow_up_action(request, pk, form_class, form_name, action, success):
    follow_up = get_object_or_404(FollowUp.objects.select_related("application", "team"), pk=pk)
    form = form_class(request.POST, auto_id=FORM_IDS[form_name])
    if form.is_valid():
        try:
            result = action(follow_up, form.cleaned_data)
        except ValidationError as exc:
            apply_errors(form, exc)
        else:
            messages.success(request, success(result) if callable(success) else success)
            if isinstance(result, SendBatch):
                return redirect("notifications:batch", result.pk)
            # Forms on an application's page come back to it.
            next_url = request.POST.get("next", "")
            if next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect("notifications:follow_up", follow_up.pk)
    context = _follow_up_context(request, follow_up, **{form_name: form})
    return render(request, "notifications/follow_up.html", context, status=400)


def _queue_reminder(request, follow_up, data):
    if not follow_up.is_open:
        raise ValidationError("This follow-up is closed.")
    if follow_up.is_team:
        return services.queue_team(
            actor=request.user,
            source=follow_up.source,
            team=follow_up.team,
            remark=data["remark"],
            request=request,
        )
    return services.queue(
        actor=request.user,
        source=follow_up.source,
        app_ids=[follow_up.application.app_id],
        remark=data["remark"],
        description=f"Reminder from the follow-up page of {follow_up.application.app_id}",
        request=request,
    )


def _queue_escalation(request, follow_up, data):
    if follow_up.is_team:
        return services.queue_team(
            actor=request.user,
            source=follow_up.source,
            team=follow_up.team,
            remark=data["remark"],
            escalate=True,
            request=request,
        )
    return services.queue(
        actor=request.user,
        source=follow_up.source,
        app_ids=[follow_up.application.app_id],
        remark=data["remark"],
        escalate=True,
        description=f"Escalation of {follow_up.application.app_id}",
        request=request,
    )


@require_POST
@capability_required("notifications.send")
def follow_up_remind(request, pk):
    return _follow_up_action(
        request,
        pk,
        NotifyForm,
        "notify_form",
        lambda f, d: _queue_reminder(request, f, d),
        "Reminder queued.",
    )


@require_POST
@capability_required("notifications.send")
def follow_up_escalate(request, pk):
    return _follow_up_action(
        request,
        pk,
        EscalateForm,
        "escalate_form",
        lambda f, d: _queue_escalation(request, f, d),
        "Escalation queued.",
    )


@require_POST
@capability_required("notifications.send")
def follow_up_respond(request, pk):
    return _follow_up_action(
        request,
        pk,
        ResponseForm,
        "response_form",
        lambda f, d: services.record_response(actor=request.user, follow_up=f, request=request, **d),
        "Response recorded.",
    )


@require_POST
@capability_required("notifications.send")
def follow_up_remark(request, pk):
    return _follow_up_action(
        request,
        pk,
        RemarkForm,
        "remark_form",
        lambda f, d: services.add_remark(actor=request.user, follow_up=f, text=d["text"], request=request),
        "Remark added.",
    )


@require_POST
@capability_required("notifications.send")
def follow_up_close(request, pk):
    return _follow_up_action(
        request,
        pk,
        CloseForm,
        "close_form",
        lambda f, d: services.close(actor=request.user, follow_up=f, text=d["text"], request=request),
        "Follow-up closed.",
    )


# Sending ----------------------------------------------------------------------------------------------------------


@require_POST
@capability_required("notifications.send")
def notify_app(request, app_id):
    """The Notify / Send reminder button on an application's page."""
    app = get_object_or_404(Application, app_id=app_id)
    form = NotifyForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose cloud or server findings.")
        return redirect("applications:detail", app.app_id)
    source = form.cleaned_data["source"]
    to_owner = getattr(services.open_follow_up(app, source), "status", "") == FollowUpStatus.ESCALATED
    to, _ = content.recipients(app, to_owner)
    if not to:
        messages.error(request, content.missing_recipient_reason(app, to_owner))
        return redirect("applications:detail", app.app_id)
    batch = services.queue(
        actor=request.user,
        source=source,
        app_ids=[app.app_id],
        remark=form.cleaned_data["remark"],
        description=f"From the page of {app.app_id}",
        request=request,
    )
    messages.success(request, f"Email to {app.app_id} queued.")
    return redirect("notifications:batch", batch.pk)


@capability_required("notifications.send")
def send(request):
    """Choose applications, review who gets what, then queue the batch."""
    if request.method == "POST":
        form = SendForm(request.POST)
        app_ids = request.POST.getlist("app_ids")
        if form.is_valid():
            try:
                batch = services.queue(
                    actor=request.user,
                    source=form.cleaned_data["source"],
                    app_ids=app_ids,
                    remark=form.cleaned_data["remark"],
                    description=form.cleaned_data["description"],
                    request=request,
                )
            except ValidationError as exc:
                for message in exc.messages:
                    messages.error(request, message)
                query = request.POST.get("query", "")
                return redirect(f"{request.path}?{query}" if query else request.path)
            messages.success(request, f"{batch.total} email{'s' if batch.total != 1 else ''} queued.")
            return redirect("notifications:batch", batch.pk)
        messages.error(request, "Check the form and try again.")
        return redirect("notifications:send")
    choose = ChooseForm(request.GET or None)
    rows, send_form, description = None, None, ""
    if choose.is_valid():
        data = choose.cleaned_data
        rows = candidates(data["source"], data["scope"], int(data["min_severity"] or 0))
        scope_label = dict(SCOPES)[data["scope"]]
        description = f"{Source(data['source']).label}: {scope_label}"
        if data["min_severity"] and data["min_severity"] != "0":
            description += (
                f", with {dict(choose.fields['min_severity'].choices)[data['min_severity']]} findings"
            )
        send_form = SendForm(initial={"source": data["source"], "description": description})
    site = SiteSettings.load()
    return render(
        request,
        "notifications/send.html",
        {
            "choose": choose,
            "rows": rows,
            "reachable": sum(1 for r in rows if r["to"]) if rows else 0,
            "send_form": send_form,
            "query": request.GET.urlencode(),
            "site": site,
        },
    )


# Batches and the email log ----------------------------------------------------------------------------------------


@capability_required("notifications.view")
def batches(request):
    qs = (
        SendBatch.objects.select_related("created_by")
        .annotate(
            sent=Count("items", filter=Q(items__status=NotificationStatus.SENT)),
            failed=Count(
                "items", filter=Q(items__status__in=[NotificationStatus.FAILED, NotificationStatus.CHECK])
            ),
            skipped=Count("items", filter=Q(items__status=NotificationStatus.SKIPPED)),
        )
        .order_by("-created_at", "-id")
    )
    page, size = paginate(request, qs)
    return render(request, "notifications/batches.html", {"page": page, "size": size, "sizes": PAGE_SIZES})


def batch_progress(batch):
    by_status = dict(batch.items.values_list("status").annotate(n=Count("id")))
    done = sum(by_status.get(s, 0) for s in FINISHED)
    return {
        "by_status": {label: by_status.get(value, 0) for value, label in NotificationStatus.choices},
        "done": done,
        "pct": round(done * 100 / batch.total) if batch.total else 100,
        "sent": by_status.get(NotificationStatus.SENT, 0),
        "problems": by_status.get(NotificationStatus.FAILED, 0) + by_status.get(NotificationStatus.CHECK, 0),
    }


@capability_required("notifications.view")
def batch_detail(request, pk):
    batch = get_object_or_404(SendBatch.objects.select_related("created_by"), pk=pk)
    items = batch.items.select_related("follow_up").order_by("position")
    page, size = paginate(request, items, default=50)
    context = {
        "batch": batch,
        "progress": batch_progress(batch),
        "page": page,
        "size": size,
        "sizes": PAGE_SIZES,
        "per_minute": SiteSettings.load().emails_per_minute,
    }
    template = (
        "notifications/_batch_live.html" if request.headers.get("HX-Request") else "notifications/batch.html"
    )
    return render(request, template, context)


def _batch_action(request, pk, action, success):
    batch = get_object_or_404(SendBatch, pk=pk)
    try:
        action(actor=request.user, batch=batch, request=request)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(request, success)
    return redirect("notifications:batch", batch.pk)


@require_POST
@capability_required("notifications.send")
def batch_pause(request, pk):
    return _batch_action(
        request, pk, services.pause, "Batch paused. The email being sent now still goes out."
    )


@require_POST
@capability_required("notifications.send")
def batch_resume(request, pk):
    return _batch_action(request, pk, services.resume, "Batch resumed.")


@require_POST
@capability_required("notifications.send")
def batch_cancel(request, pk):
    return _batch_action(request, pk, services.cancel, "Batch cancelled. Emails not yet sent won't be.")


@capability_required("notifications.view")
def email_log(request):
    filters = {k: request.GET.get(k, "").strip() for k in ("app_id", "status", "kind", "source")}
    qs = Notification.objects.exclude(status__in=[NotificationStatus.WAITING]).select_related(
        "batch", "created_by"
    )
    if filters["app_id"]:
        qs = qs.filter(Q(app_id__iexact=filters["app_id"]) | Q(team_name__iexact=filters["app_id"]))
    if filters["status"] in NotificationStatus.values:
        qs = qs.filter(status=filters["status"])
    if filters["kind"] in NotificationKind.values:
        qs = qs.filter(kind=filters["kind"])
    if filters["source"] in Source.values:
        qs = qs.filter(source=filters["source"])
    page, size = paginate(request, qs)
    return render(
        request,
        "notifications/log.html",
        {
            **filters,
            "page": page,
            "size": size,
            "sizes": PAGE_SIZES,
            "statuses": [c for c in NotificationStatus.choices if c[0] != NotificationStatus.WAITING],
            "kinds": NotificationKind.choices,
            "sources": Source.choices,
        },
    )
