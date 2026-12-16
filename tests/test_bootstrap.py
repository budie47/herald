import pytest
from django.core.management import call_command
from django.test import override_settings

from apps.accounts.models import User
from apps.accounts.roles import Role
from apps.core.models import SiteSettings

pytestmark = pytest.mark.django_db


def test_creates_first_superadmin_once(monkeypatch, capsys):
    monkeypatch.setenv("SUPERADMIN_EMAIL", "Root@Example.com")
    monkeypatch.setenv("SUPERADMIN_PASSWORD", "Initial-password-1")
    call_command("bootstrap")
    user = User.objects.get()
    assert (user.email, user.role, user.must_change_password) == ("root@example.com", Role.SUPERADMIN, True)
    assert "Initial-password-1" not in capsys.readouterr().out

    monkeypatch.setenv("SUPERADMIN_PASSWORD", "Changed-in-env-2")
    call_command("bootstrap")
    user.refresh_from_db()
    assert user.check_password("Initial-password-1")


def test_without_password_it_warns(monkeypatch, capsys):
    monkeypatch.setenv("SUPERADMIN_EMAIL", "root@example.com")
    monkeypatch.delenv("SUPERADMIN_PASSWORD", raising=False)
    call_command("bootstrap")
    assert not User.objects.exists()
    assert "SUPERADMIN_PASSWORD" in capsys.readouterr().err


@override_settings(
    HERALD_SMTP_DEFAULTS={"host": "mailpit", "port": 1025, "security": "none", "sender": "h@x.test"}
)
def test_prefills_email_settings_on_first_start():
    call_command("bootstrap")
    site = SiteSettings.load()
    assert (site.smtp_host, site.smtp_port, site.smtp_sender) == ("mailpit", 1025, "h@x.test")
