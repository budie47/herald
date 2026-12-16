from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db.models import Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from apps.accounts.decorators import capability_required
from apps.core.forms import apply_errors
from apps.core.models import AuditEvent
from apps.core.pagination import PAGE_SIZES, paginate
from apps.findings.selectors import open_counts

from . import services
from .forms import AssignForm, CloudAccountForm
from .models import CloudAccount, Provider
from .selectors import visible_cloud_accounts


def account_list(request):
    q = request.GET.get("q", "").strip()
    owner = request.GET.get("owner", "")
    provider = request.GET.get("provider", "")
    accounts = visible_cloud_accounts(request.user)
    if q:
        accounts = accounts.filter(
            Q(account_id__icontains=q) | Q(name__icontains=q) | Q(application__app_id__iexact=q)
        )
    if owner == "unassigned":
        accounts = accounts.filter(application__isnull=True)
    elif owner == "assigned":
        accounts = accounts.filter(application__isnull=False)
    if provider in Provider.values:
        accounts = accounts.filter(provider=provider)
    page, size = paginate(request, accounts.order_by("provider", "account_id"))
    unassigned = visible_cloud_accounts(request.user).filter(application__isnull=True).count()
    context = {
        "page": page,
        "size": size,
        "sizes": PAGE_SIZES,
        "q": q,
        "owner": owner,
        "provider": provider,
        "providers": Provider.choices,
        "unassigned": unassigned,
    }
    return render(request, "applications/accounts.html", context)


def account_detail(request, pk):
    account = visible_cloud_accounts(request.user).filter(pk=pk).first()
    if account is None:
        raise Http404("No such cloud account.")
    history = AuditEvent.objects.filter(target_type="applications.cloudaccount", target_id=str(account.pk))[
        :20
    ]
    form = AssignForm(initial={"app_id": account.application.app_id if account.application else ""})
    context = {
        "account": account,
        "form": form,
        "history": history,
        "cloud_counts": open_counts(account.findings.all()),
    }
    return render(request, "applications/account_detail.html", context)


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
