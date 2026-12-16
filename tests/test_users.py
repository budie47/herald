import pytest
from django.urls import reverse

from apps.accounts.models import User
from apps.accounts.roles import Role
from apps.core.models import AuditEvent

from .conftest import PASSWORD, make_user, queued, signed_in

pytestmark = pytest.mark.django_db


@pytest.mark.parametrize("role", [Role.ADMINISTRATOR, Role.OPERATION, Role.USER])
def test_only_superadmin_manages_users(role):
    client = signed_in(make_user(role))
    assert client.get(reverse("settings:users")).status_code == 403
    assert client.get(reverse("settings:user_create")).status_code == 403


def test_superadmin_adds_user_with_temporary_password(superadmin):
    client = signed_in(superadmin)
    response = client.post(
        reverse("settings:user_create"),
        {
            "email": "New.Person@Example.com",
            "full_name": "New Person",
            "role": Role.OPERATION,
            "temporary_password": "Temp-password-123",
        },
    )
    assert response.status_code == 302
    user = User.objects.get(email="new.person@example.com")
    assert user.role == Role.OPERATION
    assert user.must_change_password
    assert user.created_by == superadmin
    assert user.check_password("Temp-password-123")
    event = AuditEvent.objects.get(action="user.created")
    assert event.actor == superadmin and event.target_label == "new.person@example.com"
    assert "Temp-password" not in str(event.details)


def test_duplicate_email_is_refused_whatever_the_capitals(superadmin):
    make_user(email="ana@example.com")
    response = signed_in(superadmin).post(
        reverse("settings:user_create"),
        {"email": "ANA@example.com", "role": Role.USER, "temporary_password": "Temp-password-123"},
    )
    assert response.status_code == 200
    assert "already exists" in response.content.decode()


def test_weak_temporary_password_is_refused(superadmin):
    response = signed_in(superadmin).post(
        reverse("settings:user_create"),
        {"email": "x@example.com", "role": Role.USER, "temporary_password": "short"},
    )
    assert response.status_code == 200
    assert not User.objects.filter(email="x@example.com").exists()


def test_superadmin_changes_role_and_deactivates(superadmin):
    user = make_user(Role.USER)
    response = signed_in(superadmin).post(
        reverse("settings:user_edit", args=[user.pk]), {"full_name": "Renamed", "role": Role.ADMINISTRATOR}
    )
    assert response.status_code == 302
    user.refresh_from_db()
    assert (user.full_name, user.role, user.is_active) == ("Renamed", Role.ADMINISTRATOR, False)
    changes = AuditEvent.objects.get(action="user.updated").details["changes"]
    assert changes["role"] == [Role.USER, Role.ADMINISTRATOR]
    assert changes["is_active"] == [True, False]


def test_cannot_change_own_role(superadmin):
    response = signed_in(superadmin).post(
        reverse("settings:user_edit", args=[superadmin.pk]), {"role": Role.USER, "is_active": "on"}
    )
    assert response.status_code == 200
    assert "your own role" in response.content.decode()
    superadmin.refresh_from_db()
    assert superadmin.role == Role.SUPERADMIN


def test_demoting_the_only_active_superadmin_is_refused(superadmin):
    helper = make_user(Role.SUPERADMIN)
    signed_in(superadmin).post(
        reverse("settings:user_edit", args=[helper.pk]), {"role": Role.USER, "is_active": "on"}
    )
    helper.refresh_from_db()
    assert helper.role == Role.USER
    # Now nobody else is a superadmin; the service refuses even if someone bypasses the self-check.
    from django.core.exceptions import ValidationError

    from apps.accounts import services

    with pytest.raises(ValidationError, match="at least one active Superadmin"):
        services.update_user(actor=helper, user=superadmin, full_name="", role=Role.USER, is_active=True)


def test_set_temporary_password(superadmin):
    user = make_user()
    response = signed_in(superadmin).post(
        reverse("settings:user_set_password", args=[user.pk]), {"temporary_password": "Another-temp-456"}
    )
    assert response.status_code == 302
    user.refresh_from_db()
    assert user.must_change_password
    assert user.check_password("Another-temp-456")
    assert not user.check_password(PASSWORD)


def test_send_reset_link_from_user_page(superadmin, jobs):
    user = make_user(email="ana@example.com")
    signed_in(superadmin).post(reverse("settings:user_send_reset_link", args=[user.pk]))
    [job] = queued(jobs, "send_password_reset_email")
    assert job["args"] == {"user_id": user.pk}
    assert AuditEvent.objects.filter(action="user.reset_link_requested", actor=superadmin).exists()


def test_user_search_filters_and_returns_partial_for_htmx(superadmin):
    make_user(email="findme@example.com", full_name="Find Me")
    make_user(email="other@example.com")
    client = signed_in(superadmin)
    response = client.get(reverse("settings:users"), {"q": "find"}, headers={"HX-Request": "true"})
    body = response.content.decode()
    assert "findme@example.com" in body and "other@example.com" not in body
    assert "<html" not in body


def test_roles_page_lists_capabilities(superadmin):
    body = signed_in(superadmin).get(reverse("settings:roles")).content.decode()
    assert "Manage service accounts and their API tokens" in body
