"""Settings > Webhooks (Superadmin and Administrator)."""

import json

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from apps.accounts.decorators import capability_required
from apps.core.forms import apply_errors

from . import services
from .forms import WebhookForm
from .models import Delivery, Webhook


@never_cache
@capability_required("webhooks.manage")
def webhook_list(request):
    form = WebhookForm(request.POST or None, initial={"is_active": True})
    if request.method == "POST" and form.is_valid():
        try:
            webhook, secret = services.create_webhook(
                actor=request.user, request=request, **form.cleaned_data
            )
        except ValidationError as exc:
            apply_errors(form, exc)
        else:
            # The secret is rendered straight into this response and never shown again.
            return _detail(request, webhook, new_secret=secret)
    webhooks = Webhook.objects.all()
    return render(
        request,
        "settings/webhooks.html",
        {"form": form, "webhooks": webhooks},
        status=400 if form.errors else 200,
    )


def _detail(request, webhook, *, form=None, new_secret=None, status=200):
    context = {
        "webhook": webhook,
        "form": form or WebhookForm(instance=webhook),
        "deliveries": webhook.deliveries.all()[:50],
        "new_secret": new_secret,
    }
    return render(request, "settings/webhook.html", context, status=status)


@never_cache
@capability_required("webhooks.manage")
def webhook_detail(request, pk):
    webhook = get_object_or_404(Webhook, pk=pk)
    if request.method != "POST":
        return _detail(request, webhook)
    form = WebhookForm(request.POST, instance=Webhook.objects.get(pk=pk))
    if form.is_valid():
        try:
            services.update_webhook(actor=request.user, webhook=webhook, request=request, **form.cleaned_data)
        except ValidationError as exc:
            apply_errors(form, exc)
        else:
            messages.success(request, "Saved.")
            return redirect("settings:webhook", pk=webhook.pk)
    return _detail(request, webhook, form=form, status=400)


@never_cache
@require_POST
@capability_required("webhooks.manage")
def webhook_rotate(request, pk):
    webhook = get_object_or_404(Webhook, pk=pk)
    secret = services.rotate_secret(actor=request.user, webhook=webhook, request=request)
    return _detail(request, webhook, new_secret=secret)


@require_POST
@capability_required("webhooks.manage")
def webhook_test(request, pk):
    webhook = get_object_or_404(Webhook, pk=pk)
    services.send_test(actor=request.user, webhook=webhook, request=request)
    messages.success(request, "Test event queued. Its result appears under Deliveries in a few seconds.")
    return redirect("settings:webhook", pk=webhook.pk)


@require_POST
@capability_required("webhooks.manage")
def webhook_delete(request, pk):
    webhook = get_object_or_404(Webhook, pk=pk)
    services.delete_webhook(actor=request.user, webhook=webhook, request=request)
    messages.success(request, f"Webhook '{webhook.name}' was deleted.")
    return redirect("settings:webhooks")


@never_cache
@capability_required("webhooks.manage")
def delivery_detail(request, pk):
    delivery = get_object_or_404(Delivery.objects.select_related("webhook"), pk=pk)
    payload_json = json.dumps(delivery.payload, indent=2)
    return render(
        request, "settings/webhook_delivery.html", {"delivery": delivery, "payload_json": payload_json}
    )


@require_POST
@capability_required("webhooks.manage")
def delivery_redeliver(request, pk):
    delivery = get_object_or_404(Delivery, pk=pk)
    services.redeliver(actor=request.user, delivery=delivery, request=request)
    messages.success(request, "Queued to send again.")
    return redirect("settings:webhook_delivery", pk=delivery.pk)
