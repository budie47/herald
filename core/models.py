from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

from .crypto import decrypt, encrypt


class SingletonModel(models.Model):
    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    @classmethod
    def load(cls):
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj


class AppSettings(SingletonModel):
    not_seen_days = models.PositiveIntegerField(
        default=90, help_text="Open vulnerabilities whose asset has not been rescanned for this many days are flagged Not seen."
    )
    followup_overdue_days = models.PositiveIntegerField(
        "Follow-up overdue after (days)", default=5, validators=[MinValueValidator(1)],
        help_text="Calendar days without a response before a support or owner follow-up is flagged Overdue.",
    )
    retention_days = models.PositiveIntegerField(
        "Keep full remediated details (days)", default=90, validators=[MinValueValidator(1)],
        help_text="After this, a remediated alert keeps a compact record and its scan details are removed.",
    )
    retention_enabled = models.BooleanField(
        "Archive automatically every night", default=False,
        help_text="Leave off to run the archive manually from this page.",
    )
    show_handed_over = models.BooleanField(
        "App teams see vulnerabilities handed to resolver teams", default=True,
        help_text="On: application users also see, read-only, the vulnerabilities another team handles, and their email "
                  "counts them. Off: they see only the ones their own team must fix. Administrators and Operation "
                  "always see everything.",
    )
    summaries_refreshed_at = models.DateTimeField(null=True, blank=True, editable=False)
    slo_critical_days = models.PositiveIntegerField(default=15, verbose_name="SLO days: Critical")
    slo_high_days = models.PositiveIntegerField(default=30, verbose_name="SLO days: High")
    slo_medium_days = models.PositiveIntegerField(default=90, verbose_name="SLO days: Medium")
    slo_low_days = models.PositiveIntegerField(default=180, verbose_name="SLO days: Low")

    def slo_days(self, severity):
        """Used only when the scan data has no SLO Date."""
        return {
            "Critical": self.slo_critical_days,
            "High": self.slo_high_days,
            "Medium": self.slo_medium_days,
            "Low": self.slo_low_days,
        }.get(severity)


class EmailSettings(SingletonModel):
    STARTTLS = "starttls"
    SSL = "ssl"
    NONE = "none"
    SECURITY_CHOICES = [(STARTTLS, "STARTTLS"), (SSL, "SSL/TLS"), (NONE, "None")]

    host = models.CharField("SMTP server", max_length=255, blank=True)
    port = models.PositiveIntegerField(default=587)
    security = models.CharField(max_length=10, choices=SECURITY_CHOICES, default=STARTTLS)
    username = models.CharField(max_length=255, blank=True)
    password_encrypted = models.TextField(blank=True)
    sender = models.CharField(max_length=255, blank=True, help_text='e.g. "Herald <herald@example.com>"')
    max_attachment_mb = models.PositiveIntegerField(
        "Largest email attachment (MB)", default=10, validators=[MinValueValidator(1)],
        help_text="Larger CSVs are zipped. If still too large, the email links to a signed-in download instead.",
    )
    emails_per_minute = models.PositiveIntegerField(
        "Emails per minute", default=20, db_default=20, validators=[MinValueValidator(1), MaxValueValidator(600)],
        help_text="The most emails a bulk send sends in a minute. Microsoft 365 allows about 30, so 20 is safe for it. "
        "A relay you control can usually take more.",
    )
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def is_configured(self):
        return bool(self.host and self.sender)

    @property
    def has_password(self):
        return bool(self.password_encrypted)

    def set_password(self, raw):
        self.password_encrypted = encrypt(raw)

    def get_password(self):
        return decrypt(self.password_encrypted)
