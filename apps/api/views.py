"""Settings > API tokens (Superadmin only)."""

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from apps.accounts.decorators import capability_required
from apps.core import audit

from .forms import TokenCreateForm
from .models import ApiToken


@never_cache
@capability_required("api_tokens.manage")
def token_list(request):
    form = TokenCreateForm(request.POST or None)
    new_key = None
    if request.method == "POST" and form.is_valid():
        valid_for = form.cleaned_data["valid_for"]
        token, new_key = ApiToken.issue(
            name=form.cleaned_data["name"],
            created_by=request.user,
            valid_days=int(valid_for) if valid_for else None,
        )
        audit.record("api_token.created", request=request, target=token, valid_days=valid_for or None)
        form = TokenCreateForm()
    tokens = ApiToken.objects.select_related("created_by", "revoked_by")
    # The new key is rendered straight into this response and never stored, so it can't be shown again.
    return render(request, "settings/api_tokens.html", {"form": form, "tokens": tokens, "new_key": new_key})


@require_POST
@capability_required("api_tokens.manage")
def token_revoke(request, pk):
    token = get_object_or_404(ApiToken, pk=pk, revoked_at__isnull=True)
    token.revoked_at = timezone.now()
    token.revoked_by = request.user
    token.save(update_fields=["revoked_at", "revoked_by"])
    audit.record("api_token.revoked", request=request, target=token)
    messages.success(request, f"Token '{token.name}' was revoked. Calls using it now fail.")
    return redirect("settings:api_tokens")
