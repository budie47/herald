import re

from django.conf import settings
from django.db import models


class SmtpSecurity(models.TextChoices):
    NONE = "none", "None"
    STARTTLS = "starttls", "STARTTLS"
    SSL = "ssl", "SSL/TLS"


class CopyAs(models.TextChoices):
    BCC = "bcc", "Bcc (hidden from the team)"
    CC = "cc", "Cc (visible to the team)"


def split_emails(text):
    """'a@x.com, B@x.com\nc@x.com' -> ['a@x.com', 'b@x.com', 'c@x.com'], without repeats."""
    return list(dict.fromkeys(e.strip().lower() for e in re.split(r"[,;\s]+", text or "") if e.strip()))


class SiteSettings(models.Model):
    """Install-wide settings changed in the UI. There is exactly one row (pk=1)."""

    smtp_host = models.CharField("SMTP server", max_length=255, blank=True)
    smtp_port = models.PositiveIntegerField("port", default=25)
    smtp_security = models.CharField(
        "security", max_length=10, choices=SmtpSecurity.choices, default=SmtpSecurity.NONE
    )
    smtp_username = models.CharField("username", max_length=255, blank=True)
    smtp_password_encrypted = models.TextField(blank=True)
    smtp_sender = models.EmailField("sender address", blank=True)
    smtp_timeout = models.PositiveIntegerField("timeout (seconds)", default=20)
    emails_per_minute = models.PositiveIntegerField(
        default=20, help_text="Notifications go out no faster than this, so the mail server isn't flooded."
    )
    max_attachment_mb = models.PositiveIntegerField(
        "largest attachment (MB)",
        default=10,
        help_text="A bigger findings CSV is zipped; if still too big, the email links to Herald instead.",
    )
    copy_emails = models.TextField(
        "copy every notification to",
        blank=True,
        help_text="These addresses get a copy of every email to an application or resolver team: notifications, "
        "reminders and escalations. Separate them with commas or new lines.",
    )
    copy_as = models.CharField(
        "copy as",
        max_length=3,
        choices=CopyAs.choices,
        default=CopyAs.BCC,
        help_text="Bcc: teams don't see the list. Cc: teams see it, and replies to all reach it.",
    )
    follow_up_overdue_days = models.PositiveIntegerField(
        "follow-up overdue after (days)",
        default=7,
        help_text="A team (or owner) that hasn't answered for this many days is shown as Overdue.",
    )
    # Findings policy. Salus gives each cloud finding its own SLO date; Qualys gives none, so server findings are due
    # this many days after Qualys first detected them. Info findings have no SLO.
    slo_critical_days = models.PositiveIntegerField("Critical", default=15)
    slo_high_days = models.PositiveIntegerField("High", default=30)
    slo_medium_days = models.PositiveIntegerField("Medium", default=90)
    slo_low_days = models.PositiveIntegerField("Low", default=180)
    not_seen_days = models.PositiveIntegerField(
        "not seen after (days)",
        default=90,
        help_text="An open finding the scanner hasn't reported for this many days is counted as Not seen: its asset "
        "may be gone or no longer scanned.",
    )
    show_handed_over = models.BooleanField(
        "application teams see findings handed to resolver teams",
        default=True,
        help_text="On: Users still see them on their pages, marked with the team that fixes them. Off: Users see only "
        "what their own team must fix. Administrators and Operation always see everything.",
    )
    # Cloud accounts. A Salus import gives an account with no App ID the one App ID all its alerts carry.
    auto_assign_accounts = models.BooleanField(
        "Salus imports assign cloud accounts",
        default=True,
        help_text="On: when a Salus import is applied, a cloud account that has never had an App ID gets the one "
        "App ID that all its open alerts carry. Accounts with alerts for more than one App ID stay manual.",
    )
    auto_assign_min_alerts = models.PositiveIntegerField(
        "only with at least (alerts)",
        default=3,
        help_text="How many open alerts with that App ID an account needs before it is assigned. Fewer stay manual.",
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "site settings"

    def __str__(self):
        return "Site settings"

    @classmethod
    def load(cls):
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj

    @property
    def has_smtp_password(self):
        return bool(self.smtp_password_encrypted)

    def set_smtp_password(self, raw):
        from .crypto import encrypt

        self.smtp_password_encrypted = encrypt(raw) if raw else ""

    def get_smtp_password(self):
        from .crypto import decrypt

        return decrypt(self.smtp_password_encrypted) if self.smtp_password_encrypted else ""

    def slo_days(self):
        """{severity value: days} for severities that have an SLO (Critical 5 to Low 2)."""
        return {
            5: self.slo_critical_days,
            4: self.slo_high_days,
            3: self.slo_medium_days,
            2: self.slo_low_days,
        }

    def copy_email_list(self):
        return split_emails(self.copy_emails)

    @property
    def email_configured(self):
        return bool(self.smtp_host and self.smtp_sender)


class AuditEvent(models.Model):
    """Append-only record of who did what. Never edited, and deleted only by Settings > Purge all data, which then
    records who purged and when."""

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    # Kept as text so the record still reads correctly if the user is later renamed or removed.
    actor_label = models.CharField(max_length=254, blank=True)
    action = models.CharField(max_length=64, db_index=True)
    target_type = models.CharField(max_length=64, blank=True)
    target_id = models.CharField(max_length=64, blank=True)
    target_label = models.CharField(max_length=255, blank=True)
    details = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [models.Index(fields=["target_type", "target_id"])]

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M} {self.actor_label} {self.action}"
