import logging
from datetime import datetime, time

from django.contrib import messages
from django.contrib.auth.decorators import login_not_required
from django.core.paginator import Paginator
from django.db import OperationalError, connection, transaction
from django.db.models import Q
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from apps.accounts.decorators import capability_required

from . import audit
from .crypto import SecretUnreadable
from .email import EmailNotConfigured, send_email
from .models import AuditEvent, SiteSettings
from .settings_forms import EmailSettingsForm, PolicySettingsForm, PurgeForm, TestEmailForm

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
        "data.",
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


@never_cache
@require_http_methods(["GET", "POST"])
@capability_required("data.purge")
def purge_data(request):
    """Settings > Purge all data (Superadmin): delete every record, keep users, settings and integrations."""
    from . import purge

    form = PurgeForm(request.POST or None, user=request.user)
    if request.method == "POST":
        if form.is_valid():
            try:
                result = purge.purge_all(
                    actor=request.user, request=request, loaded_at=form.cleaned_data["token"]
                )
            except purge.AlreadyPurged:
                messages.info(
                    request,
                    "Herald was already purged after this page was loaded (a second click, perhaps), so nothing "
                    "more was deleted. The audit log shows that purge.",
                )
                return redirect("settings:purge")
            except OperationalError as exc:
                log.warning("Purge gave up: %s", exc)
                messages.error(
                    request,
                    "Nothing was deleted: Herald was busy with these records (an import or a send, for example). "
                    "Wait for it to finish and try again.",
                )
                return redirect("settings:purge")
            messages.success(
                request,
                f"All data purged: {result.total_rows:,} record{'s' if result.total_rows != 1 else ''} and "
                f"{result.files:,} uploaded file{'s' if result.files != 1 else ''} deleted. Herald is like a new "
                "install; users, settings, service accounts and webhooks are unchanged.",
            )
            if result.files_error:
                messages.warning(
                    request,
                    f"Some uploaded files could not be removed ({result.files_error}). Delete the "
                    f"{purge.UPLOAD_SUBDIR} folder in the upload volume by hand.",
                )
            return redirect("settings:purge")
        # Only a password that was typed and wrong: an empty box is just a form left unfinished.
        if form.has_error("password", code="wrong_password"):
            audit.record("data.purge_refused", request=request, reason="wrong password")
    context = {
        "form": form,
        "phrase": purge.CONFIRM_PHRASE,
        "purged": [(group, n) for group, n in zip(purge.PURGED, purge.counts().values(), strict=True)],
        "kept": purge.KEPT,
        "files": purge.upload_file_count(),
        "busy": purge.busy_work(),
    }
    context["total"] = sum(n for _, n in context["purged"])
    return render(request, "settings/purge.html", context)
