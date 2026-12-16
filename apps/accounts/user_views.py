"""Settings > Users and Settings > Roles (Superadmin only)."""

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from . import services
from .decorators import capability_required
from .forms import TemporaryPasswordForm, UserCreateForm, UserEditForm
from .models import User
from .roles import CAPABILITIES, ROLE_DESCRIPTIONS, Role


def _apply_errors(form, exc):
    if hasattr(exc, "error_dict"):
        for field, errors in exc.error_dict.items():
            for error in errors:
                form.add_error(field if field in form.fields else None, error)
    else:
        for error in exc.messages:
            form.add_error(None, error)


@capability_required("users.manage")
def user_list(request):
    users = User.objects.all()
    q = request.GET.get("q", "").strip()
    role = request.GET.get("role", "")
    status = request.GET.get("status", "")
    if q:
        users = users.filter(Q(email__icontains=q) | Q(full_name__icontains=q))
    if role in Role.values:
        users = users.filter(role=role)
    if status == "active":
        users = users.filter(is_active=True)
    elif status == "inactive":
        users = users.filter(is_active=False)
    elif status == "temporary":
        users = users.filter(must_change_password=True)
    page = Paginator(users, 25).get_page(request.GET.get("page"))
    context = {"page": page, "q": q, "role": role, "status": status, "roles": Role.choices}
    template = "settings/_user_rows.html" if request.headers.get("HX-Request") else "settings/users.html"
    return render(request, template, context)


@capability_required("users.manage")
def user_create(request):
    form = UserCreateForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        try:
            user = services.create_user(actor=request.user, request=request, **form.cleaned_data)
        except ValidationError as exc:
            _apply_errors(form, exc)
        else:
            messages.success(
                request, f"{user.email} was added. They must change the temporary password at first sign-in."
            )
            return redirect("settings:users")
    return render(request, "settings/user_form.html", {"form": form})


@capability_required("users.manage")
def user_edit(request, pk):
    user = get_object_or_404(User, pk=pk)
    form = UserEditForm(
        request.POST or None,
        initial={"full_name": user.full_name, "role": user.role, "is_active": user.is_active},
    )
    if request.method == "POST" and form.is_valid():
        try:
            services.update_user(actor=request.user, user=user, request=request, **form.cleaned_data)
        except ValidationError as exc:
            _apply_errors(form, exc)
        else:
            messages.success(request, f"{user.email} was updated.")
            return redirect("settings:users")
    context = {
        "form": form,
        "subject": user,
        "password_form": TemporaryPasswordForm(),
        "is_self": user == request.user,
    }
    return render(request, "settings/user_edit.html", context)


@require_POST
@capability_required("users.manage")
def user_set_password(request, pk):
    user = get_object_or_404(User, pk=pk)
    form = TemporaryPasswordForm(request.POST)
    if form.is_valid():
        try:
            services.set_temporary_password(
                actor=request.user, user=user, request=request, **form.cleaned_data
            )
        except ValidationError as exc:
            _apply_errors(form, exc)
        else:
            messages.success(request, f"Temporary password set. {user.email} must change it at next sign-in.")
            return redirect("settings:user_edit", pk=user.pk)
    edit_form = UserEditForm(
        initial={"full_name": user.full_name, "role": user.role, "is_active": user.is_active}
    )
    context = {"form": edit_form, "subject": user, "password_form": form, "is_self": user == request.user}
    return render(request, "settings/user_edit.html", context, status=400)


@require_POST
@capability_required("users.manage")
def user_send_reset_link(request, pk):
    user = get_object_or_404(User, pk=pk)
    try:
        services.send_password_reset_link(actor=request.user, user=user, request=request)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(request, f"A password reset link is on its way to {user.email}.")
    return redirect("settings:user_edit", pk=user.pk)


@capability_required("users.manage")
def roles(request):
    rows = [
        {"name": name, "description": description, "roles": allowed}
        for name, (description, allowed) in CAPABILITIES.items()
    ]
    context = {"roles": [(r, ROLE_DESCRIPTIONS[r]) for r in Role], "capabilities": rows}
    return render(request, "settings/roles.html", context)
