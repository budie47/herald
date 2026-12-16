"""Settings > Service accounts: other systems that call the API, and their tokens (Superadmin and Administrator)."""

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db.models import Count, Max, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from apps.accounts.decorators import capability_required
from apps.core.forms import apply_errors

from . import oauth, services
from .forms import ServiceAccountForm, TokenCreateForm
from .models import ApiToken, ServiceAccount


@never_cache
@capability_required("service_accounts.manage")
def account_list(request):
    form = ServiceAccountForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        try:
            account = services.create_service_account(
                actor=request.user, request=request, **form.cleaned_data
            )
        except ValidationError as exc:
            apply_errors(form, exc)
        else:
            messages.success(request, f"Service account '{account.name}' created. Now create a token for it.")
            return redirect("settings:service_account", pk=account.pk)
    # Same rule as ApiToken.is_usable: not revoked, not expired, and the account enabled.
    usable = Q(is_active=True, tokens__revoked_at__isnull=True) & (
        Q(tokens__expires_at__isnull=True) | Q(tokens__expires_at__gt=timezone.now())
    )
    accounts = ServiceAccount.objects.annotate(
        active_tokens=Count("tokens", filter=usable),
        last_used=Max("tokens__last_used_at"),
    )
    return render(request, "settings/service_accounts.html", {"form": form, "accounts": accounts})


def _detail(request, account, *, form=None, token_form=None, new_key=None, status=200):
    tokens = account.tokens.select_related("created_by", "revoked_by", "service_account")
    context = {
        "account": account,
        "form": form or ServiceAccountForm(instance=account),
        "token_form": token_form or TokenCreateForm(),
        "tokens": tokens,
        "new_key": new_key,
        "oauth_enabled": oauth.enabled(),
    }
    return render(request, "settings/service_account.html", context, status=status)


@never_cache
@capability_required("service_accounts.manage")
def account_detail(request, pk):
    account = get_object_or_404(ServiceAccount, pk=pk)
    if request.method != "POST":
        return _detail(request, account)
    form = ServiceAccountForm(request.POST, instance=ServiceAccount.objects.get(pk=pk))
    if form.is_valid():
        try:
            services.update_service_account(
                actor=request.user, account=account, request=request, **form.cleaned_data
            )
        except ValidationError as exc:
            apply_errors(form, exc)
        else:
            messages.success(request, "Saved.")
            return redirect("settings:service_account", pk=account.pk)
    return _detail(request, account, form=form, status=400)


@require_POST
@capability_required("service_accounts.manage")
def account_toggle(request, pk):
    account = get_object_or_404(ServiceAccount, pk=pk)
    active = not account.is_active
    services.set_service_account_active(actor=request.user, account=account, active=active, request=request)
    if active:
        messages.success(request, f"'{account.name}' is enabled. Its unexpired, unrevoked tokens work again.")
    else:
        messages.success(request, f"'{account.name}' is disabled. Calls with any of its tokens now fail.")
    return redirect("settings:service_account", pk=account.pk)


@never_cache
@require_POST
@capability_required("service_accounts.manage")
def token_create(request, pk):
    account = get_object_or_404(ServiceAccount, pk=pk)
    token_form = TokenCreateForm(request.POST)
    if not token_form.is_valid():
        return _detail(request, account, token_form=token_form, status=400)
    valid_for = token_form.cleaned_data["valid_for"]
    try:
        _token, new_key = services.issue_token(
            actor=request.user,
            account=account,
            name=token_form.cleaned_data["name"],
            scopes=token_form.cleaned_data["scopes"],
            valid_days=int(valid_for) if valid_for else None,
            request=request,
        )
    except ValidationError as exc:
        apply_errors(token_form, exc)
        return _detail(request, account, token_form=token_form, status=400)
    # The new key is rendered straight into this response and never stored, so it can't be shown again.
    return _detail(request, account, new_key=new_key)


@require_POST
@capability_required("service_accounts.manage")
def token_revoke(request, pk):
    token = get_object_or_404(
        ApiToken.objects.select_related("service_account"), pk=pk, revoked_at__isnull=True
    )
    services.revoke_token(actor=request.user, token=token, request=request)
    messages.success(request, f"Token '{token.name}' was revoked. Calls using it now fail.")
    return redirect("settings:service_account", pk=token.service_account_id)
