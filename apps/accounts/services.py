"""User management. Views and the API call these functions; they check the rules and write the audit log."""

from urllib.parse import urlsplit

from django.conf import settings
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.db import transaction

from apps.core import audit

from .models import User
from .roles import Role


def _would_leave_no_superadmin(user):
    others = User.objects.select_for_update().filter(role=Role.SUPERADMIN, is_active=True).exclude(pk=user.pk)
    return not others.exists()


@transaction.atomic
def create_user(*, actor, email, full_name, role, temporary_password, request=None):
    email = email.strip().lower()
    if User.objects.filter(email__iexact=email).exists():
        raise ValidationError({"email": "A user with this email already exists."})
    validate_password(temporary_password, user=User(email=email, full_name=full_name))
    user = User.objects.create_user(
        email=email,
        password=temporary_password,
        full_name=full_name,
        role=role,
        must_change_password=True,
        created_by=actor,
    )
    audit.record("user.created", actor=actor, target=user, request=request, role=role)
    return user


@transaction.atomic
def update_user(*, actor, user, full_name, role, is_active, request=None):
    user = User.objects.select_for_update().get(pk=user.pk)
    if user.pk == actor.pk and (role != user.role or not is_active):
        raise ValidationError("You can't change your own role or deactivate your own account.")
    losing_superadmin = (
        user.role == Role.SUPERADMIN and user.is_active and (role != Role.SUPERADMIN or not is_active)
    )
    if losing_superadmin and _would_leave_no_superadmin(user):
        raise ValidationError("Herald needs at least one active Superadmin.")

    changes = {}
    for field, new in (("full_name", full_name), ("role", role), ("is_active", is_active)):
        old = getattr(user, field)
        if old != new:
            changes[field] = [old, new]
            setattr(user, field, new)
    if changes:
        user.save()
        audit.record("user.updated", actor=actor, target=user, request=request, changes=changes)
    return user


@transaction.atomic
def set_temporary_password(*, actor, user, temporary_password, request=None):
    validate_password(temporary_password, user=user)
    user.set_password(temporary_password)
    user.must_change_password = True
    user.save(update_fields=["password", "must_change_password"])
    audit.record("user.temporary_password_set", actor=actor, target=user, request=request)
    return user


def send_password_reset_link(*, actor, user, request=None):
    from .forms import HeraldPasswordResetForm

    if not user.is_active:
        raise ValidationError("This user is inactive. Activate them first.")
    form = HeraldPasswordResetForm({"email": user.email})
    form.is_valid()
    form.save(domain_override=urlsplit(settings.HERALD_SITE_URL).netloc)
    audit.record("user.reset_link_requested", actor=actor, target=user, request=request)
