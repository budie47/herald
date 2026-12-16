"""Run at every start: create the first Superadmin and the settings row, if they don't exist yet."""

import os

from django.conf import settings
from django.core.management.base import BaseCommand

from apps.accounts.models import User
from apps.accounts.roles import Role
from apps.core import audit
from apps.core.models import SiteSettings


class Command(BaseCommand):
    help = "Create the first Superadmin from SUPERADMIN_EMAIL / SUPERADMIN_PASSWORD, and default settings."

    def handle(self, *args, **options):
        self._settings()
        self._superadmin()

    def _settings(self):
        site, created = SiteSettings.objects.get_or_create(pk=1)
        defaults = settings.HERALD_SMTP_DEFAULTS
        if created and defaults["host"]:
            site.smtp_host = defaults["host"]
            site.smtp_port = defaults["port"]
            site.smtp_security = defaults["security"]
            site.smtp_sender = defaults["sender"]
            site.save()
            self.stdout.write(f"Settings > Email pre-filled with {site.smtp_host}:{site.smtp_port}.")

    def _superadmin(self):
        if User.objects.filter(role=Role.SUPERADMIN).exists():
            return
        email = os.environ.get("SUPERADMIN_EMAIL", "").strip()
        password = os.environ.get("SUPERADMIN_PASSWORD", "")
        if not email or not password:
            self.stderr.write(
                "No Superadmin yet: set SUPERADMIN_EMAIL and SUPERADMIN_PASSWORD in .env and restart."
            )
            return
        user = User.objects.create_superuser(email=email, password=password, must_change_password=True)
        audit.record("user.created", target=user, actor_label="bootstrap", role=Role.SUPERADMIN)
        self.stdout.write(
            f"Superadmin {user.email} created. They must choose a new password at first sign-in."
        )
