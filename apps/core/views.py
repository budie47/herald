import logging
from datetime import datetime, time

from django.contrib import messages
from django.contrib.auth.decorators import login_not_required
from django.core.paginator import Paginator
from django.db import connection, transaction
from django.db.models import Q
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from apps.accounts.decorators import capability_required

from . import audit
from .crypto import SecretUnreadable
from .email import EmailNotConfigured, send_email
from .models import AuditEvent, SiteSettings
from .settings_forms import EmailSettingsForm, PolicySettingsForm, TestEmailForm

log = logging.getLogger(__name__)


@login_not_required
@never_cache
@require_GET
def healthz(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
    except Exception:
        log.exception("Health check: database unreachable")
        return JsonResponse({"status": "error", "database": "unreachable"}, status=503)
    return JsonResponse({"status": "ok", "database": "ok"})


def settings_home(request):
    for capability, url in (
        ("settings.manage", "settings:policy"),
        ("users.manage", "settings:users"),
        ("service_accounts.manage", "settings:service_accounts"),
        ("audit.view", "settings:audit"),
    ):
        if request.user.has_capability(capability):
            return redirect(url)
    return redirect("core:home")


@capability_required("settings.manage")
def email_settings(request):
    site = SiteSettings.load()
    form = EmailSettingsForm(request.POST or None, instance=site)
    if request.method == "POST" and form.is_valid():
        changed = [f for f in form.changed_data if f not in {"smtp_password", "clear_password"}]
        if form.cleaned_data.get("smtp_password") or form.cleaned_data.get("clear_password"):
            changed.append("smtp_password")
        form.save()
        audit.record("settings.email_updated", request=request, fields=changed)
        messages.success(request, "Email settings saved.")
        return redirect("settings:email")
    test_form = TestEmailForm(initial={"recipient": request.user.email})
    return render(request, "settings/email.html", {"form": form, "test_form": test_form, "site": site})


@capability_required("settings.manage")
def policy_settings(request):
    from apps.dashboard.services import request_refresh

    site = SiteSettings.load()
    form = PolicySettingsForm(request.POST or None, instance=site)
    if request.method == "POST" and form.is_valid():
        if form.changed_data:
            changes = {f: [form.initial[f], form.cleaned_data[f]] for f in form.changed_data}
            with transaction.atomic():
                form.save()
                audit.record("settings.policy_updated", request=request, **changes)
                request_refresh()
            messages.success(request, "Findings policy saved. The dashboard is being recounted.")
        return redirect("settings:policy")
    slo_fields = [
        (form[f"slo_{name}_days"], severity)
        for name, severity in (("critical", 5), ("high", 4), ("medium", 3), ("low", 2))
    ]
    return render(request, "settings/policy.html", {"form": form, "slo_fields": slo_fields})


@require_POST
@capability_required("settings.manage")
def send_test_email(request):
    form = TestEmailForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Enter a valid email address for the test.")
        return redirect("settings:email")
    recipient = form.cleaned_data["recipient"]
    try:
        send_email(
            to=[recipient],
            subject="Herald test email",
            text="This is a test email from Herald. Your email settings work.",
        )
    except (EmailNotConfigured, SecretUnreadable) as exc:
        messages.error(request, str(exc))
        ok = False
    except Exception as exc:  # SMTP and network errors: show the type and message, never the password
        log.warning("Test email failed: %s", exc)
        messages.error(request, f"The test email failed: {type(exc).__name__}: {exc}")
        ok = False
    else:
        messages.success(request, f"Test email sent to {recipient}.")
        ok = True
    audit.record("settings.test_email_sent", request=request, recipient=recipient, ok=ok)
    return redirect("settings:email")


def _parse_date(value):
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None


@capability_required("audit.view")
def audit_log(request):
    events = AuditEvent.objects.select_related("actor")
    q = request.GET.get("q", "").strip()
    action = request.GET.get("action", "").strip()
    start = _parse_date(request.GET.get("from"))
    end = _parse_date(request.GET.get("to"))
    if q:
        events = events.filter(Q(actor_label__icontains=q) | Q(target_label__icontains=q))
    if action:
        events = events.filter(action__startswith=action)
    tz = timezone.get_current_timezone()
    if start:
        events = events.filter(created_at__gte=timezone.make_aware(datetime.combine(start, time.min), tz))
    if end:
        events = events.filter(created_at__lte=timezone.make_aware(datetime.combine(end, time.max), tz))
    page = Paginator(events, 50).get_page(request.GET.get("page"))
    prefixes = [
        "auth.",
        "user.",
        "settings.",
        "api_token.",
        "application.",
        "contact.",
        "cloud_account.",
        "server.",
        "qualys_host.",
        "import.",
        "notifications.",
        "follow_up.",
    ]
    context = {
        "page": page,
        "q": q,
        "action": action,
        "prefixes": prefixes,
        "from": request.GET.get("from", ""),
        "to": request.GET.get("to", ""),
    }
    return render(request, "settings/audit.html", context)
