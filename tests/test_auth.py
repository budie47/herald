import re

import pytest
from django.core import mail
from django.urls import reverse

from apps.accounts.models import User
from apps.accounts.tasks import send_password_reset_email
from apps.core.models import AuditEvent

from .conftest import PASSWORD, make_user, queued, signed_in

pytestmark = pytest.mark.django_db
LOGIN = "/accounts/login/"


def login(client, email, password=PASSWORD):
    return client.post(LOGIN, {"username": email, "password": password})


def test_pages_need_sign_in(client):
    response = client.get("/")
    assert response.status_code == 302
    assert response.url.startswith(LOGIN)


def test_health_check_is_public(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}


def test_sign_in_with_email_any_capitals(client):
    make_user(email="ana@example.com")
    response = login(client, "Ana@Example.COM")
    assert response.status_code == 302
    assert response.url == "/"
    assert AuditEvent.objects.filter(action="auth.login", actor_label="ana@example.com").exists()


def test_wrong_password_gives_generic_message(client):
    make_user(email="ana@example.com")
    response = login(client, "ana@example.com", "wrong-password")
    assert response.status_code == 200
    assert "Email or password is incorrect." in response.content.decode()
    assert AuditEvent.objects.filter(action="auth.login_failed", actor_label="ana@example.com").exists()


def test_inactive_user_cannot_sign_in(client):
    make_user(email="gone@example.com", is_active=False)
    response = login(client, "gone@example.com")
    assert "Email or password is incorrect." in response.content.decode()


def test_five_failures_lock_the_account_for_that_address(client):
    make_user(email="ana@example.com")
    for _ in range(4):
        login(client, "ana@example.com", "wrong")
    response = login(client, "ANA@example.com", "wrong")
    assert response.status_code == 429
    assert "Too many failed sign-in attempts" in response.content.decode()
    # Even the right password is refused while locked.
    assert login(client, "ana@example.com").status_code == 429
    assert AuditEvent.objects.filter(action="auth.locked_out").exists()


def test_sign_out_needs_post(client):
    user = make_user()
    client.force_login(user)
    assert client.get("/accounts/logout/").status_code == 405
    assert client.post("/accounts/logout/").status_code == 302


def test_temporary_password_must_be_changed_first(client):
    make_user(email="new@example.com", must_change_password=True)
    login(client, "new@example.com")
    response = client.get("/")
    assert response.status_code == 302
    assert response.url == reverse("accounts:password_change")

    response = client.post(
        reverse("accounts:password_change"),
        {
            "old_password": PASSWORD,
            "new_password1": "A-brand-new-pass-77",
            "new_password2": "A-brand-new-pass-77",
        },
    )
    assert response.status_code == 302
    user = User.objects.get(email="new@example.com")
    assert not user.must_change_password
    assert user.password_changed_at is not None
    assert client.get("/").status_code == 200


def test_new_password_must_differ_from_the_temporary_one(client):
    user = make_user(must_change_password=True)
    client.force_login(user)
    response = client.post(
        reverse("accounts:password_change"),
        {"old_password": PASSWORD, "new_password1": PASSWORD, "new_password2": PASSWORD},
    )
    assert response.status_code == 200
    assert "different from your current one" in response.content.decode()


def test_reset_link_is_queued_for_existing_account(client, jobs, smtp):
    make_user(email="ana@example.com")
    response = client.post(reverse("accounts:password_reset"), {"email": "ANA@example.com"})
    assert response.url == reverse("accounts:password_reset_done")
    [job] = queued(jobs, "send_password_reset_email")
    # The job holds only the user id: no link or token in the job table or the worker log.
    assert job["args"] == {"user_id": User.objects.get(email="ana@example.com").pk}

    # The worker sends it.
    send_password_reset_email(**job["args"])
    assert mail.outbox[0].to == ["ana@example.com"]
    assert mail.outbox[0].subject == "Reset your Herald password"
    assert re.search(r"https://herald\.test/accounts/password/reset/[^/]+/[^/]+/", mail.outbox[0].body)
    assert "https://herald.test/accounts/password/reset/" in mail.outbox[0].alternatives[0][0]


@pytest.mark.parametrize("email", ["nobody@example.com", "gone@example.com"])
def test_reset_never_reveals_whether_an_account_exists(client, jobs, email):
    make_user(email="gone@example.com", is_active=False)
    response = client.post(reverse("accounts:password_reset"), {"email": email})
    assert response.status_code == 302
    assert response.url == reverse("accounts:password_reset_done")
    assert queued(jobs, "send_password_reset_email") == []


def test_reset_link_sets_password_and_clears_temporary_flag(client, jobs, smtp):
    make_user(email="ana@example.com", must_change_password=True)
    client.post(reverse("accounts:password_reset"), {"email": "ana@example.com"})
    [job] = queued(jobs, "send_password_reset_email")
    send_password_reset_email(**job["args"])
    path = re.search(r"https://herald\.test(\S+)", mail.outbox[0].body).group(1)
    response = client.get(path, follow=True)  # Django swaps the token for a session value
    form_url = response.redirect_chain[-1][0]
    response = client.post(
        form_url, {"new_password1": "Fresh-password-2026", "new_password2": "Fresh-password-2026"}
    )
    assert response.url == reverse("accounts:password_reset_complete")
    user = User.objects.get(email="ana@example.com")
    assert user.check_password("Fresh-password-2026")
    assert not user.must_change_password


def test_reset_job_for_a_since_deactivated_user_sends_nothing(smtp):
    user = make_user(is_active=False)
    send_password_reset_email(user_id=user.pk)
    assert mail.outbox == []


def test_signed_in_user_sees_dashboard(plain_user):
    response = signed_in(plain_user).get("/")
    assert response.status_code == 200
    assert "Open findings by severity" in response.content.decode()
    assert "Settings" not in response.content.decode()


def test_pages_send_a_strict_content_security_policy(client):
    response = client.get(LOGIN)
    policy = response.headers["Content-Security-Policy"]
    assert "script-src 'self'" in policy
    assert "unsafe-inline" not in policy
    assert response.headers["X-Frame-Options"] == "DENY"
