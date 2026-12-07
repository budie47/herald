import logging

from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth import views as auth_views
from django.contrib.auth.forms import PasswordResetForm
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse_lazy
from django.views.decorators.http import require_POST

from accounts.permissions import admin_required, superadmin_required

from .forms import (
    EmailAuthenticationForm,
    StyledPasswordChangeForm,
    StyledSetPasswordForm,
    TemporaryPasswordForm,
    UserCreateForm,
    UserEditForm,
)
from .models import Role, User

log = logging.getLogger(__name__)

RESET_EMAIL = {
    "email_template_name": "accounts/emails/password_reset.txt",
    "html_email_template_name": "accounts/emails/password_reset.html",
    "subject_template_name": "accounts/emails/password_reset_subject.txt",
}


class LoginView(auth_views.LoginView):
    template_name = "accounts/login.html"
    authentication_form = EmailAuthenticationForm
    redirect_authenticated_user = True


class PasswordChangeView(auth_views.PasswordChangeView):
    template_name = "accounts/password_change.html"
    form_class = StyledPasswordChangeForm
    success_url = reverse_lazy("dashboard")

    def form_valid(self, form):
        response = super().form_valid(form)
        user = form.user
        user.must_change_password = False
        user.save(update_fields=["must_change_password"])
        update_session_auth_hash(self.request, user)
        messages.success(self.request, "Your password has been changed.")
        return response


class PasswordResetView(auth_views.PasswordResetView):
    """Django only emails active users that already exist; the response never reveals whether an account exists."""

    template_name = "accounts/password_reset.html"
    success_url = reverse_lazy("password_reset_done")
    email_template_name = RESET_EMAIL["email_template_name"]
    html_email_template_name = RESET_EMAIL["html_email_template_name"]
    subject_template_name = RESET_EMAIL["subject_template_name"]

    def form_valid(self, form):
        try:
            return super().form_valid(form)
        except Exception:
            # Same response either way so the page never leaks whether the account exists.
            log.exception("Password reset email could not be sent")
            return redirect(self.success_url)


class PasswordResetConfirmView(auth_views.PasswordResetConfirmView):
    template_name = "accounts/password_reset_confirm.html"
    form_class = StyledSetPasswordForm
    success_url = reverse_lazy("password_reset_complete")

    def form_valid(self, form):
        response = super().form_valid(form)
        form.user.must_change_password = False
        form.user.save(update_fields=["must_change_password"])
        return response


def send_reset_link(request, user):
    form = PasswordResetForm({"email": user.email})
    form.is_valid()
    form.save(
        request=request,
        use_https=request.is_secure(),
        email_template_name=RESET_EMAIL["email_template_name"],
        html_email_template_name=RESET_EMAIL["html_email_template_name"],
        subject_template_name=RESET_EMAIL["subject_template_name"],
    )


# --- Settings > Users and Roles ---------------------------------------------------------


USER_STATUSES = [("active", "Active"), ("password", "Must change password"), ("disabled", "Disabled")]
STATUS_Q = {
    "active": Q(is_active=True, must_change_password=False),
    "password": Q(is_active=True, must_change_password=True),
    "disabled": Q(is_active=False),
}


def _role_q(value):
    if value == "superadmin":
        return Q(is_superuser=True)
    if value == "none":
        return Q(role__isnull=True)
    return Q(role__key=value)


@admin_required
def user_list(request):
    from vulns.queries import paginate

    q = (request.GET.get("q") or "").strip()
    role = request.GET.get("role") or ""
    status = request.GET.get("status") or ""
    found = User.objects.select_related("role")
    if q:
        found = found.filter(Q(email__icontains=q) | Q(full_name__icontains=q))
    if role:
        found = found.filter(_role_q(role))
    status_counts = found.aggregate(all=Count("pk"), **{key: Count("pk", filter=cond) for key, cond in STATUS_Q.items()})
    if status in STATUS_Q:
        found = found.filter(STATUS_Q[status])
    listing = paginate(request, found.order_by("email"))
    context = {
        **listing,
        "page_info": listing,
        "section": "users",
        "q": q,
        "role": role,
        "status": status,
        "statuses": [(key, label, status_counts[key]) for key, label in USER_STATUSES],
        "status_all": status_counts["all"],
        "roles": Role.objects.all(),
        "user_total": User.objects.count(),
        "filtered": bool(q or role or status),
    }
    return render(request, "settings/users.html", context)


@superadmin_required
def user_create(request):
    form = UserCreateForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save(commit=False)
        user.created_by = request.user
        user.save()
        messages.success(request, f"User {user.email} created. They must change the temporary password at first login.")
        return redirect("settings_users")
    context = {"form": form, "section": "users", "title": "Add user", "roles": Role.objects.all()}
    return render(request, "settings/user_form.html", context)


@superadmin_required
def user_edit(request, pk):
    target = get_object_or_404(User, pk=pk)
    form = UserEditForm(request.POST or None, instance=target)
    password_form = TemporaryPasswordForm()
    if request.method == "POST" and form.is_valid():
        if target == request.user and not form.cleaned_data["is_active"]:
            form.add_error("is_active", "You cannot deactivate your own account.")
        else:
            form.save()
            messages.success(request, f"User {target.email} updated.")
            return redirect("settings_users")
    return render(
        request,
        "settings/user_edit.html",
        {"form": form, "password_form": password_form, "target": target, "section": "users", "roles": Role.objects.all()},
    )


@superadmin_required
@require_POST
def user_set_password(request, pk):
    target = get_object_or_404(User, pk=pk)
    form = TemporaryPasswordForm(request.POST)
    if form.is_valid():
        target.set_password(form.cleaned_data["temporary_password"])
        target.must_change_password = True
        target.save()
        messages.success(request, f"Temporary password set for {target.email}. They must change it at next login.")
    else:
        messages.error(request, " ".join(form.errors.get("temporary_password", ["Invalid password."])))
    return redirect("settings_user_edit", pk=pk)


@superadmin_required
@require_POST
def user_send_reset(request, pk):
    target = get_object_or_404(User, pk=pk)
    try:
        send_reset_link(request, target)
        messages.success(request, f"Password reset link sent to {target.email}.")
    except Exception as exc:
        messages.error(request, f"Could not send the reset email: {exc}")
    return redirect("settings_user_edit", pk=pk)


# What each role can do, for the Roles page. True / False, or "own" (only their own applications) and "team"
# (only the resolver teams their email is on). Keep in step with accounts/permissions.py and the views' decorators.
ROLE_COLUMNS = ["superadmin", Role.ADMINISTRATOR, Role.OPERATION, Role.USER]
CAPABILITIES = [
    ("See", [
        ("Dashboard, applications and their vulnerabilities", [True, True, True, "own"]),
        ("Export vulnerabilities to CSV", [True, True, True, "own"]),
        ("Notification log", [True, True, True, "own"]),
        ("Resolver team pages", [True, True, True, "team"]),
        ("False positives and risk acceptances", [True, True, True, "own"]),
        ("Bulk send progress", [True, True, True, False]),
    ]),
    ("Day-to-day work", [
        ("Assign cloud accounts and servers to App IDs", [True, True, True, False]),
        ("Hand vulnerabilities to a resolver team", [True, True, True, False]),
        ("Record support responses and remarks", [True, True, True, False]),
        ("Ask for a false positive or risk acceptance", [True, True, True, "own"]),
        ("Send emails, escalate and close follow-ups", [True, True, False, False]),
        ("Approve, renew or revoke false positives (not their own)", [True, True, False, False]),
        ("Pause, resume or cancel bulk sends", [True, True, False, False]),
    ]),
    ("Administration", [
        ("Upload scan, CMDB and contact files", [True, True, False, False]),
        ("Add, edit and delete applications", [True, True, False, False]),
        ("Manage resolver teams", [True, True, False, False]),
        ("Manage routing rules", [True, True, False, False]),
        ("Change General and Email settings", [True, True, False, False]),
        ("See users and roles", [True, True, False, False]),
        ("Add users, change roles and reset passwords", [True, False, False, False]),
    ]),
]
ROLE_LOOK = {
    "superadmin": ("bi-shield-lock", "dark"),
    Role.ADMINISTRATOR: ("bi-gear", "primary"),
    Role.OPERATION: ("bi-tools", "info"),
    Role.USER: ("bi-person", "secondary"),
}


@admin_required
def role_list(request):
    roles = {role.key: role for role in Role.objects.annotate(user_count=Count("users"))}
    columns = []
    for key in ROLE_COLUMNS:
        icon, color = ROLE_LOOK[key]
        if key == "superadmin":
            name = "Superadmin"
            description = "An Administrator who can also add users, change their roles and reset passwords."
            count = User.objects.filter(is_superuser=True).count()
        elif key in roles:
            name, description, count = roles[key].name, roles[key].description, roles[key].user_count
        else:
            continue
        columns.append({"key": key, "name": name, "description": description, "count": count, "icon": icon, "color": color})
    keys = [c["key"] for c in columns]
    groups = [
        (group, [(label, [v for k, v in zip(ROLE_COLUMNS, values) if k in keys]) for label, values in rows])
        for group, rows in CAPABILITIES
    ]
    no_role = User.objects.filter(role__isnull=True, is_superuser=False).count()
    return render(request, "settings/roles.html", {"columns": columns, "groups": groups, "no_role": no_role, "section": "roles"})
