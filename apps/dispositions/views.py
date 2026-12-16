"""Pages for false positives and risk acceptances: asking, the approval queue, the register and each request."""

from datetime import timedelta

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db.models import Q
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from apps.core.csvsafe import csv_response
from apps.core.pagination import PAGE_SIZES, paginate

from . import services
from .forms import DecisionForm, DispositionForm
from .models import CLOSED, Evidence, Kind, Scope, Status

TABS = [
    ("pending", "Waiting for approval"),
    ("approved", "Approved"),
    ("expiring", "Expiring in 30 days"),
    ("closed", "Rejected, expired and closed"),
]


def _source(value):
    return value if value in services.SOURCES else "server"


def _safe(url):
    return url if url and url.startswith("/") and not url.startswith("//") else ""


@never_cache
def disposition_new(request):
    """Started from the ticked findings of a list (POST with start=1), or one finding's page (GET)."""
    data = request.POST if request.method == "POST" else request.GET
    source = _source(data.get("source"))
    back = _safe(data.get("next")) or reverse(
        "cloud_findings:list" if source == "cloud" else "server_findings:list"
    )
    try:
        findings = services.selection(request.user, source, data.getlist("ids"))
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return redirect(back)
    options = services.scope_options(request.user, source, findings)
    bound = request.method == "POST" and not request.POST.get("start")
    form = DispositionForm(
        request.POST if bound else None,
        scope_options=options,
        initial={"review_by": services.default_review_by(), "scope": Scope.FINDINGS},
    )
    if bound and form.is_valid():
        try:
            disposition = services.create(
                actor=request.user,
                source=source,
                findings=findings,
                files=request.FILES.getlist("evidence"),
                request=request,
                **{
                    k: form.cleaned_data[k]
                    for k in ("kind", "scope", "reason", "ritm", "explanation", "evidence_link", "review_by")
                },
            )
        except ValidationError as exc:
            form.add_error(None, exc)
        else:
            messages.success(
                request,
                f"Request #{disposition.pk} sent for approval. Until an Administrator approves it, these findings "
                "still count.",
            )
            return redirect(back)
    services.mark_pending(source, findings)
    context = {
        "form": form,
        "source": source,
        "findings": findings[:20],
        "more": max(len(findings) - 20, 0),
        "count": len(findings),
        "skipped": max(len(set(data.getlist("ids"))) - len(findings), 0),
        "ids": [f.pk for f in findings],
        "options": options,
        "next": back,
        "already_pending": sum(1 for f in findings if f.pending_request),
        "min_date": timezone.localdate() + timedelta(days=1),
        "max_date": services.latest_review_by(),
        "max_days": services.REVIEW_MAX_DAYS,
        "max_files": services.EVIDENCE_MAX_FILES,
        "max_mb": services.EVIDENCE_MAX_BYTES // (1024 * 1024),
    }
    return render(request, "dispositions/new.html", context, status=400 if bound and form.errors else 200)


def _filtered(request, qs):
    q = request.GET.get("q", "").strip()
    if q:
        number = q.lstrip("#")
        qs = qs.filter(
            Q(key__icontains=q)
            | Q(title__icontains=q)
            | Q(app_ids__contains=[q.upper()])
            | Q(explanation__icontains=q)
            | Q(ritm__iexact=q)
            | Q(requested_by__email__icontains=q)
            | (Q(pk=int(number)) if number.isdigit() else Q(pk__in=[]))
        )
    for name, values in (("kind", Kind.values), ("source", services.SOURCES), ("scope", Scope.values)):
        if request.GET.get(name) in values:
            qs = qs.filter(**{name: request.GET[name]})
    return qs, q


def _tab(qs, tab):
    soon = timezone.localdate() + timedelta(days=30)
    if tab == "pending":
        return qs.filter(status=Status.PENDING).order_by("requested_at", "id")
    if tab == "expiring":
        return qs.filter(status=Status.APPROVED, review_by__lte=soon).order_by("review_by", "id")
    if tab == "closed":
        return qs.filter(status__in=CLOSED).order_by("-closed_at", "-id")
    return qs.filter(status=Status.APPROVED).order_by("review_by", "id")


def disposition_list(request):
    filtered, q = _filtered(request, services.visible(request.user))
    counts = services.tab_counts(filtered)
    tab = request.GET.get("tab")
    if tab not in dict(TABS):
        tab = "pending" if counts["pending"] else "approved"
    page, size = paginate(request, _tab(filtered, tab))
    context = {
        "page": page,
        "size": size,
        "sizes": PAGE_SIZES,
        "tabs": [(key, label, counts[key]) for key, label in TABS],
        "tab": tab,
        "q": q,
        "kind": request.GET.get("kind", ""),
        "source": request.GET.get("source", ""),
        "scope": request.GET.get("scope", ""),
        "kinds": Kind.choices,
        "scopes": Scope.choices,
        "today": timezone.localdate(),
        "soon": timezone.localdate() + timedelta(days=30),
    }
    return render(request, "dispositions/list.html", context)


def _visible(request, pk):
    return get_object_or_404(services.visible(request.user), pk=pk)


def disposition_detail(request, pk):
    disposition = _visible(request, pk)
    page, size = paginate(request, services.covered(disposition))
    context = {
        "d": disposition,
        "page": page,
        "size": size,
        "sizes": PAGE_SIZES,
        "events": disposition.events.select_related("user"),
        "evidence": disposition.evidence.defer("data"),
        "can_decide": services.can_decide(request.user, disposition),
        "can_revoke": request.user.has_capability("dispositions.decide"),
        "is_requester": disposition.requested_by_id == request.user.pk,
        "decision_form": DecisionForm(),
        "min_date": timezone.localdate() + timedelta(days=1),
        "max_date": services.latest_review_by(),
        "renew_default": services.default_review_by(),
        "wide": disposition.scope == Scope.EVERYWHERE or len(disposition.app_ids) > 1,
        "today": timezone.localdate(),
    }
    return render(request, "dispositions/detail.html", context)


ACTIONS = {
    "approve": (services.approve, "Request #{pk} approved. Its findings don't count until {review_by}."),
    "reject": (services.reject, "Request #{pk} rejected. The requester gets your comment by email."),
    "withdraw": (services.withdraw, "Request #{pk} withdrawn."),
    "renew": (services.renew, "Request #{pk} renewed until {review_by}."),
    "revoke": (services.revoke, "Request #{pk} revoked. Its findings count again."),
}


@require_POST
def disposition_action(request, pk, action):
    if action not in ACTIONS:
        raise Http404
    disposition = _visible(request, pk)
    form = DecisionForm(request.POST)
    form.is_valid()
    data = form.cleaned_data
    service, message = ACTIONS[action]
    kwargs = {"actor": request.user, "disposition": disposition, "request": request}
    if action in ("approve", "reject", "revoke", "renew"):
        kwargs["comment"] = data.get("comment", "")
    if action == "renew":
        kwargs["review_by"] = data.get("review_by")
    try:
        disposition = service(**kwargs)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(
            request, message.format(pk=disposition.pk, review_by=f"{disposition.review_by:%d %b %Y}")
        )
    return redirect("dispositions:detail", pk=pk)


@never_cache
def evidence(request, pk):
    item = get_object_or_404(Evidence.objects.select_related("disposition"), pk=pk)
    if not services.visible(request.user).filter(pk=item.disposition_id).exists():
        raise Http404
    content_type, disposition = services.evidence_headers(item)
    response = HttpResponse(bytes(item.data), content_type=content_type)
    response["Content-Disposition"] = disposition
    response["X-Content-Type-Options"] = "nosniff"
    response["Content-Security-Policy"] = "default-src 'none'; img-src 'self'"
    return response


EXPORT_HEADER = [
    "Request", "Type", "Findings", "QID / CVE", "Title", "Server / asset", "App ID", "Reason", "Explanation",
    "Evidence link", "Exception RITM", "Requested by", "Approved by", "Approved on", "Review by",
]  # fmt: skip


def disposition_export(request):
    """Every finding an approved false positive or risk acceptance covers now, for the scanner owners, so they can
    fix the detection at the source. Streamed, so a large one stays in little memory."""
    approved, _ = _filtered(request, services.visible(request.user).filter(status=Status.APPROVED))

    def rows():
        for d in approved.order_by("source", "id").iterator():
            model = services.finding_model(d.source)
            if d.source == "server":
                where, app = "host__server__name", "host__server__application__app_id"
            else:
                where, app = "asset_id", "application__app_id"
            findings = model.objects.filter(disposition=d).order_by("id")
            for key, title, place, app_id in findings.values_list(
                "vulnerability__key", "vulnerability__title", where, app
            ).iterator(chunk_size=2000):
                yield [
                    d.pk, d.get_kind_display(), d.get_source_display(), key, title or d.title, place or "",
                    app_id or "", d.get_reason_display(), d.explanation, d.evidence_link, d.ritm,
                    d.requested_by.email if d.requested_by else "", d.decided_by.email if d.decided_by else "",
                    d.decided_at, d.review_by,
                ]  # fmt: skip

    return csv_response("false-positives-and-risk-acceptances.csv", EXPORT_HEADER, rows())
