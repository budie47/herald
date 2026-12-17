from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db.models import Count, IntegerField, OuterRef, Q, Subquery, Sum
from django.db.models.functions import Coalesce
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from apps.accounts.decorators import capability_required
from apps.core.forms import apply_errors
from apps.core.models import AuditEvent
from apps.core.pagination import PAGE_SIZES, paginate
from apps.core.sections import cloud_section
from apps.dispositions.services import mark_pending
from apps.findings.models import CloudFinding, FindingStatus
from apps.findings.selectors import cloud_finding_list, open_counts, visible_cloud_findings
from apps.findings.team_context import team_context

from . import services
from .forms import AssignForm, CloudAccountForm
from .models import CloudAccount, Provider
from .selectors import visible_cloud_accounts

ROWS_ON_PAGE = 15


def account_list(request):
    q = request.GET.get("q", "").strip()
    owner = request.GET.get("owner", "")
    provider = request.GET.get("provider", "")
    visible = visible_cloud_accounts(request.user)
    open_here = CloudFinding.objects.filter(account=OuterRef("pk"), status=FindingStatus.OPEN)
    accounts = visible.annotate(
        n_open=_count(open_here),
        # Open findings with no App ID of their own: they reach nobody while the account has none either.
        n_untagged=_count(open_here.filter(application__isnull=True)),
    )
    if q:
        accounts = accounts.filter(
            Q(account_id__icontains=q) | Q(name__icontains=q) | Q(application__app_id__iexact=q)
        )
    if owner == "unassigned":
        accounts = accounts.filter(application__isnull=True)
    elif owner == "needs":
        accounts = accounts.filter(application__isnull=True, n_untagged__gt=0)
    elif owner == "assigned":
        accounts = accounts.filter(application__isnull=False)
    if provider in Provider.values:
        accounts = accounts.filter(provider=provider)
    order = (
        ("-n_untagged", "-n_open", "provider", "account_id")
        if owner == "needs"
        else ("provider", "account_id")
    )
    page, size = paginate(request, accounts.order_by(*order))
    gaps = (
        visible.filter(application__isnull=True)
        .annotate(n_untagged=_count(open_here.filter(application__isnull=True)))
        .aggregate(
            unassigned=Count("id"),
            need=Count("id", filter=Q(n_untagged__gt=0)),
            reaching_nobody=Coalesce(Sum("n_untagged"), 0),
        )
    )
    context = {
        "page": page,
        "size": size,
        "sizes": PAGE_SIZES,
        "q": q,
        "owner": owner,
        "provider": provider,
        "providers": Provider.choices,
        **gaps,
        "covered": gaps["unassigned"] - gaps["need"],
        "section": cloud_section(request.user),
        "tab": "need" if owner == "needs" else "accounts",
    }
    return render(request, "applications/accounts.html", context)


def _count(findings):
    rows = findings.order_by().values("account").annotate(n=Count("id")).values("n")
    return Coalesce(Subquery(rows[:1], output_field=IntegerField()), 0)


def account_detail(request, pk):
    account = visible_cloud_accounts(request.user).filter(pk=pk).first()
    if account is None:
        raise Http404("No such cloud account.")
    history = AuditEvent.objects.filter(target_type="applications.cloudaccount", target_id=str(account.pk))[
        :20
    ]
    form = AssignForm(initial={"app_id": account.application.app_id if account.application else ""})
    findings = visible_cloud_findings(request.user).filter(account=account)
    open_findings = findings.filter(status=FindingStatus.OPEN)
    by_app = list(
        open_findings.values("application__app_id", "app_source").annotate(n=Count("id")).order_by("-n")
    )
    rows = mark_pending(
        "cloud", list(cloud_finding_list(request.user, status="open").filter(account=account)[:ROWS_ON_PAGE])
    )
    context = {
        "account": account,
        "form": form,
        "history": history,
        "cloud_counts": open_counts(findings),
        "open_total": open_findings.count(),
        "untagged": open_findings.filter(application__isnull=True).count(),
        "remediated": findings.filter(status=FindingStatus.REMEDIATED).count(),
        "breakdown": _breakdown(by_app),
        "suggestion": _suggestion(account, by_app),
        "rows": rows,
        **team_context(request),
    }
    return render(request, "applications/account_detail.html", context)


def _breakdown(by_app):
    """[(app_id or None, n)] for open findings, biggest first, whatever their App ID came from."""
    totals = {}
    for row in by_app:
        totals[row["application__app_id"]] = totals.get(row["application__app_id"], 0) + row["n"]
    return sorted(totals.items(), key=lambda item: -item[1])


def _suggestion(account, by_app):
    """For an account without an App ID: the App ID most of its open findings carry on the Salus alert, if any."""
    if account.application_id:
        return None
    own = [row for row in by_app if row["app_source"] == "finding" and row["application__app_id"]]
    if not own:
        return None
    total = sum(row["n"] for row in by_app)
    return {"app_id": own[0]["application__app_id"], "n": own[0]["n"], "total": total}


@capability_required("cloud_accounts.assign")
def account_create(request):
    form = CloudAccountForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        try:
            account = services.create_cloud_account(actor=request.user, request=request, **form.cleaned_data)
        except ValidationError as exc:
            apply_errors(form, exc)
        else:
            messages.success(request, f"{account} was added. Assign its App ID next.")
            return redirect("cloud_accounts:detail", pk=account.pk)
    return render(request, "applications/account_form.html", {"form": form})


@require_POST
@capability_required("cloud_accounts.assign")
def account_assign(request, pk):
    account = get_object_or_404(CloudAccount, pk=pk)
    form = AssignForm(request.POST)
    if form.is_valid():
        try:
            account = services.assign_cloud_account(
                actor=request.user, account=account, app_id=form.cleaned_data["app_id"], request=request
            )
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        else:
            label = account.application.app_id if account.application else "no App ID"
            messages.success(request, f"{account} now belongs to {label}.")
    next_url = request.POST.get("next")
    if next_url and next_url.startswith("/") and not next_url.startswith("//"):
        return redirect(next_url)
    return redirect("cloud_accounts:detail", pk=account.pk)
