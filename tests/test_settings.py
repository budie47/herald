import pytest
from django.core import mail
from django.test import override_settings
from django.urls import reverse

from apps.accounts.roles import Role
from apps.core import crypto
from apps.core.models import AuditEvent, SiteSettings

from .conftest import make_user, signed_in

pytestmark = pytest.mark.django_db

EMAIL_FORM = {
    "smtp_host": "smtp.example.com",
    "smtp_port": 587,
    "smtp_security": "starttls",
    "smtp_username": "herald",
    "smtp_sender": "herald@example.com",
    "smtp_timeout": 20,
    "emails_per_minute": 20,
    "max_attachment_mb": 10,
}


@pytest.mark.parametrize("role", [Role.OPERATION, Role.USER])
def test_only_admins_change_settings(role):
    client = signed_in(make_user(role))
    assert client.get(reverse("settings:email")).status_code == 403
    assert client.get(reverse("settings:audit")).status_code == 403


def test_smtp_password_is_stored_encrypted_and_kept_when_blank(administrator):
    client = signed_in(administrator)
    client.post(reverse("settings:email"), {**EMAIL_FORM, "smtp_password": "s3cret-smtp"})
    site = SiteSettings.load()
    assert "s3cret-smtp" not in site.smtp_password_encrypted
    assert site.get_smtp_password() == "s3cret-smtp"
    assert "s3cret-smtp" not in client.get(reverse("settings:email")).content.decode()

    client.post(reverse("settings:email"), {**EMAIL_FORM, "smtp_port": 2525})
    site.refresh_from_db()
    assert site.smtp_port == 2525
    assert site.get_smtp_password() == "s3cret-smtp"

    client.post(reverse("settings:email"), {**EMAIL_FORM, "clear_password": "on"})
    site.refresh_from_db()
    assert not site.has_smtp_password
    fields = AuditEvent.objects.filter(action="settings.email_updated").first().details["fields"]
    assert "smtp_password" in fields


def test_secret_from_another_key_is_reported_not_crashed():
    token = crypto.encrypt("value")
    with override_settings(SECRET_KEY="a-completely-different-secret-key-000000000"):
        with pytest.raises(crypto.SecretUnreadable):
            crypto.decrypt(token)


def test_send_test_email(administrator, smtp):
    response = signed_in(administrator).post(reverse("settings:email_test"), {"recipient": "me@example.com"})
    assert response.status_code == 302
    assert mail.outbox[0].to == ["me@example.com"]
    assert mail.outbox[0].from_email == "herald@example.com"
    assert AuditEvent.objects.get(action="settings.test_email_sent").details == {
        "recipient": "me@example.com",
        "ok": True,
    }


def test_test_email_without_smtp_explains_why(administrator):
    client = signed_in(administrator)
    response = client.post(reverse("settings:email_test"), {"recipient": "me@example.com"}, follow=True)
    assert "Set the SMTP server and sender" in response.content.decode()
    assert mail.outbox == []


def test_audit_log_lists_and_filters(administrator, superadmin):
    make_user(email="ana@example.com")
    client = signed_in(administrator)
    client.post(reverse("settings:email"), EMAIL_FORM)
    body = client.get(reverse("settings:audit"), {"action": "settings."}).content.decode()
    assert "settings.email_updated" in body
    body = client.get(reverse("settings:audit"), {"action": "user."}).content.decode()
    assert "settings.email_updated" not in body


def test_settings_menu_goes_to_first_allowed_page(superadmin, administrator):
    assert signed_in(administrator).get(reverse("settings:home")).url == reverse("settings:policy")
    assert signed_in(make_user(Role.OPERATION)).get(reverse("settings:home")).url == reverse("core:home")
