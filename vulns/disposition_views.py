"""Pages for false positives and risk acceptances: asking, the approval queue, the register and each request."""
from datetime import date, timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.http import Http404, HttpResponse, StreamingHttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from . import dispositions
from .dispositions import DispositionError
from .forms import DispositionForm
from .models import CONTAINERS, SERVERS, Disposition, DispositionEvidence
from .notify import stream_vulns_csv
from .queries import paginate
from .views import _safe_next

TABS = [
    ("pending", "Waiting for approval"), ("approved", "Approved"), ("expiring", "Expiring in 30 days"),
    ("closed", "Rejected & expired"),
]


def _module(value):
    return SERVERS if value == SERVERS else CONTAINERS


@login_required
def disposition_new(request):
    data = request.POST if request.method == "POST" else request.GET
    module = _module(data.get("module"))
    back = _safe_next(request) or reverse("disposition_list")
    try:
        findings = dispositions.selection(module, data.getlist("ids"))
    except DispositionError as exc:
        messages.error(request, str(exc))
        return redirect(back)
    if not dispositions.can_request(request.user, module, findings):
        messages.error(request, "You can only ask about vulnerabilities of your own applications or teams.")
        return redirect(back)
    options = dispositions.scope_options(request.user, module, findings)
    form = DispositionForm(
        request.POST or None, scope_options=options, initial={"review_by": dispositions.default_review_by()}
    )
    if request.method == "POST" and form.is_valid():
        files = request.FILES.getlist("evidence")
        try:
            disposition = dispositions.create(
                request.user, module, findings, files=files, **{k: form.cleaned_data[k] for k in (
                    "kind", "scope", "reason", "ritm", "explanation", "evidence_link", "review_by",
                )},
            )
        except DispositionError as exc:
            form.add_error(None, str(exc))
        else:
            messages.success(
                request, f"Request #{disposition.pk} sent for approval. Until an Administrator approves it, these "
                "vulnerabilities still count."
            )
            return redirect(back)
    in_requests = dispositions.mark_pending(module, findings)
    context = {
        "form": form, "module": module, "findings": findings[:20], "more": max(len(findings) - 20, 0),
        "skipped": max(len(set(data.getlist("ids"))) - len(findings), 0),
        "count": len(findings), "all_ids": [f.pk for f in findings], "options": options, "next": back,
        "already_pending": sum(1 for f in in_requests if f.pending_request),
        "max_date": dispositions.latest_review_by(), "min_date": timezone.localdate() + timedelta(days=1),
        "max_days": dispositions.REVIEW_MAX_DAYS, "default_days": dispositions.REVIEW_DEFAULT_DAYS,
        "max_files": dispositions.EVIDENCE_MAX_FILES, "max_mb": dispositions.EVIDENCE_MAX_BYTES // (1024 * 1024),
        "is_servers": module == SERVERS,
    }
    return render(request, "vulns/disposition_new.html", context)


def _filtered(request, qs):
    q = (request.GET.get("q") or "").strip()
    if q:
        qs = qs.filter(
            Q(key__icontains=q) | Q(title__icontains=q) | Q(app_id__iexact=q) | Q(app_ids__contains=[q])
            | Q(explanation__icontains=q) | Q(ritm__iexact=q) | Q(requested_by__email__icontains=q)
            | (Q(pk=int(q.lstrip("#"))) if q.lstrip("#").isdigit() else Q(pk=None))
        )
    if request.GET.get("kind") in (Disposition.FALSE_POSITIVE, Disposition.RISK_ACCEPTED):
        qs = qs.filter(kind=request.GET["kind"])
    if request.GET.get("module") in (SERVERS, CONTAINERS):
        qs = qs.filter(module=request.GET["module"])
    if request.GET.get("scope") in (Disposition.FINDINGS, Disposition.APP, Disposition.EVERYWHERE):
        qs = qs.filter(scope=request.GET["scope"])
    return qs, q


def _tab_query(qs, tab):
    soon = timezone.localdate() + timedelta(days=30)
    if tab == "pending":
        return qs.filter(status=Disposition.PENDING).order_by("requested_at", "id")
    if tab == "expiring":
        return qs.filter(status=Disposition.APPROVED, review_by__lte=soon).order_by("review_by", "id")
    if tab == "closed":
        return qs.filter(status__in=Disposition.CLOSED).order_by("-closed_at", "-id")
    return qs.filter(status=Disposition.APPROVED).order_by("review_by", "id")


@login_required
def disposition_list(request):
    visible = dispositions.scoped(request.user)
    filtered, q = _filtered(request, visible)
    counts = dispositions.tab_counts(filtered)
    tab = request.GET.get("tab")
    if tab not in dict(TABS):
        tab = "pending" if counts["pending"] else "approved"
    listing = paginate(request, _tab_query(filtered, tab))
    context = {
        **listing, "tabs": [(key, label, counts[key]) for key, label in TABS], "tab": tab, "q": q,
        "kind": request.GET.get("kind", ""), "module_filter": request.GET.get("module", ""),
        "scope_filter": request.GET.get("scope", ""), "page_info": listing,
        "soon": timezone.localdate() + timedelta(days=30), "today": timezone.localdate(),
        "filtered": bool(q or request.GET.get("kind") or request.GET.get("module") or request.GET.get("scope")),
    }
    return render(request, "vulns/disposition_list.html", context)


def _visible(request, pk):
    return get_object_or_404(dispositions.scoped(request.user).prefetch_related("evidence"), pk=pk)


@login_required
def disposition_detail(request, pk):
    disposition = _visible(request, pk)
    context = {
        **paginate(request, dispositions.covered(disposition)), "d": disposition, "events": disposition.events.select_related("user"),
        "evidence": disposition.evidence.defer("data"), "can_decide": dispositions.can_decide(request.user, disposition),
        "is_requester": disposition.requested_by_id == request.user.pk, "is_servers": disposition.module == SERVERS,
        "max_date": dispositions.latest_review_by(), "min_date": timezone.localdate() + timedelta(days=1),
        "renew_default": min(timezone.localdate() + timedelta(days=dispositions.REVIEW_DEFAULT_DAYS), dispositions.latest_review_by()),
        "wide": disposition.scope == Disposition.EVERYWHERE or len(disposition.app_ids) > 1,
        "today": timezone.localdate(),
    }
    return render(request, "vulns/disposition_detail.html", context)


def _act(request, pk, action):
    disposition = _visible(request, pk)
    try:
        action(disposition)
    except DispositionError as exc:
        messages.error(request, str(exc))
    return redirect("disposition_detail", pk=disposition.pk)


def _date(value):
    try:
        return date.fromisoformat(value or "")
    except ValueError:
        return None


@login_required
@require_POST
def disposition_approve(request, pk):
    def approve(d):
        dispositions.approve(d, request.user, request.POST.get("comment", ""))
        messages.success(request, f"Request #{d.pk} approved. Its vulnerabilities no longer count until {d.review_by:%Y-%m-%d}.")

    return _act(request, pk, approve)


@login_required
@require_POST
def disposition_reject(request, pk):
    def reject(d):
        dispositions.reject(d, request.user, request.POST.get("comment", ""))
        messages.success(request, f"Request #{d.pk} rejected. The requester gets your comment by email.")

    return _act(request, pk, reject)


@login_required
@require_POST
def disposition_withdraw(request, pk):
    def withdraw(d):
        dispositions.withdraw(d, request.user)
        messages.success(request, f"Request #{d.pk} withdrawn.")

    return _act(request, pk, withdraw)


@login_required
@require_POST
def disposition_renew(request, pk):
    def renew(d):
        review_by = _date(request.POST.get("review_by"))
        if review_by is None:
            raise DispositionError("Pick a new review date.")
        dispositions.renew(d, request.user, review_by, request.POST.get("comment", ""))
        messages.success(request, f"Request #{d.pk} renewed until {review_by:%Y-%m-%d}.")

    return _act(request, pk, renew)


@login_required
@require_POST
def disposition_revoke(request, pk):
    def revoke(d):
        dispositions.revoke(d, request.user, request.POST.get("comment", ""))
        messages.success(request, f"Request #{d.pk} revoked. Its vulnerabilities count again.")

    return _act(request, pk, revoke)


@login_required
def disposition_evidence(request, pk):
    evidence = get_object_or_404(DispositionEvidence.objects.select_related("disposition"), pk=pk)
    if not dispositions.scoped(request.user).filter(pk=evidence.disposition_id).exists():
        raise Http404
    content_type, disposition = dispositions.evidence_response_headers(evidence)
    response = HttpResponse(bytes(evidence.data), content_type=content_type)
    response["Content-Disposition"] = disposition
    response["X-Content-Type-Options"] = "nosniff"
    response["Content-Security-Policy"] = "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'"
    return response


EXPORT_COLUMNS = [
    ("Request", "request_id"), ("Type", "kind_label"), ("Module", "module_label"), ("QID / CVE", "finding_key"),
    ("Title", "finding_title"), ("Server / asset", "finding_where"), ("App ID", "finding_app"), ("Reason", "reason_label"),
    ("Explanation", "explanation"), ("Evidence link", "evidence_link"), ("Exception RITM", "ritm"),
    ("Requested by", "requested_email"), ("Approved by", "approved_email"), ("Approved on", "decided_at"),
    ("Review by", "review_by"),
]


@login_required
def disposition_export(request):
    """Every finding an approved false positive or risk acceptance covers now: the list for the scanner owners, so
    they can fix the detection at the source."""
    approved, _ = _filtered(request, dispositions.scoped(request.user).filter(status=Disposition.APPROVED))

    def rows():
        for d in approved.order_by("module", "id").iterator():
            model = dispositions.finding_model(d.module)
            findings = model.objects.filter(disposition=d)
            findings = findings.select_related("server") if d.module == SERVERS else findings.browse()
            for f in findings.order_by("id").iterator(chunk_size=2000):
                f.request_id, f.kind_label, f.module_label = d.pk, d.get_kind_display(), d.module.capitalize()
                f.finding_key = dispositions.key_of(d.module, f)
                f.finding_title = dispositions.title_of(d.module, f)
                f.finding_where = f.server.name if d.module == SERVERS else (f.instance or f.asset_id)
                f.finding_app = dispositions.app_of(d.module, f)
                f.reason_label, f.explanation, f.evidence_link = d.get_reason_display(), d.explanation, d.evidence_link
                f.ritm = d.ritm  # the request's RITM, not the scanner's
                f.requested_email = d.requested_by.email if d.requested_by else ""
                f.approved_email = d.decided_by.email if d.decided_by else ""
                f.decided_at, f.review_by = d.decided_at, d.review_by
                yield f

    response = StreamingHttpResponse(stream_vulns_csv(rows(), EXPORT_COLUMNS), content_type="text/csv")
    response["Content-Disposition"] = f'attachment; filename="herald_false_positives_{timezone.now():%Y%m%d}.csv"'
    return response
