"""Vulnerability findings. Cloud findings come from Salus (Phase 2); server findings from Qualys (Phase 3).

A vulnerability's text (title, description, link) is stored once in `Vulnerability` and shared by every finding of
it, which keeps the finding tables small at millions of rows.
"""

from datetime import date

from django.db import models

from apps.applications.models import Application, CloudAccount


class Severity(models.IntegerChoices):
    CRITICAL = 5, "Critical"
    HIGH = 4, "High"
    MEDIUM = 3, "Medium"
    LOW = 2, "Low"
    INFO = 1, "Info"


SEVERITY_NAMES = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "negligible": Severity.INFO,
}


class FindingStatus(models.TextChoices):
    OPEN = "open", "Open"
    REMEDIATED = "remediated", "Remediated"


class Vulnerability(models.Model):
    """A CVE (Salus) or a QID (Qualys)."""

    key = models.CharField(max_length=64, unique=True, help_text="CVE ID, or QID-<number> for Qualys.")
    title = models.CharField(max_length=500, blank=True)
    description = models.TextField(blank=True)
    link = models.URLField(max_length=500, blank=True)
    solution = models.TextField(blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["key"]
        verbose_name_plural = "vulnerabilities"

    def __str__(self):
        return self.key


class AppSource(models.TextChoices):
    """Where a cloud finding's App ID came from."""

    FINDING = "finding", "The finding (Salus App ID)"
    ACCOUNT = "account", "Its cloud account"
    NONE = "", "Unassigned"


class CloudFinding(models.Model):
    """One Salus alert: a vulnerable package on a deployed image, host or serverless function."""

    alert_id = models.CharField("alert ID", max_length=100, unique=True)
    account = models.ForeignKey(CloudAccount, on_delete=models.PROTECT, related_name="findings")
    vulnerability = models.ForeignKey(Vulnerability, on_delete=models.PROTECT, related_name="cloud_findings")
    severity = models.PositiveSmallIntegerField(choices=Severity.choices)
    status = models.CharField(max_length=12, choices=FindingStatus.choices, default=FindingStatus.OPEN)

    # Who it belongs to: the App ID on the finding, else the account's, else nobody (the Unassigned queue).
    application = models.ForeignKey(
        Application, null=True, blank=True, on_delete=models.SET_NULL, related_name="cloud_findings"
    )
    app_source = models.CharField(
        max_length=10, choices=AppSource.choices, blank=True, default=AppSource.NONE
    )
    salus_app_id = models.CharField("Salus App ID", max_length=64, blank=True)

    asset_type = models.CharField(max_length=50)
    asset_id = models.CharField("asset ID", max_length=500)
    environment = models.CharField(max_length=50, blank=True)
    cluster = models.CharField(max_length=255, blank=True)
    instance = models.CharField(max_length=255, blank=True)
    repository = models.CharField(max_length=255, blank=True)
    registry = models.CharField(max_length=255, blank=True)
    image = models.CharField(max_length=255, blank=True)
    package = models.CharField(max_length=255, blank=True)
    current_version = models.CharField(max_length=255, blank=True)
    fixed_version = models.CharField("recommended version", max_length=255, blank=True)
    package_path = models.CharField(max_length=500, blank=True)
    os = models.CharField("OS", max_length=100, blank=True)
    os_version = models.CharField("OS version", max_length=100, blank=True)
    os_end_of_life = models.DateField("OS end of life", null=True, blank=True)
    # Layer ID and instruction for images, and anything else Salus adds that has no column of its own here.
    details = models.JSONField(default=dict, blank=True)

    first_seen = models.DateField(help_text="Salus 'Alert Opened'.")
    last_seen = models.DateField(help_text="The latest Salus 'Last Scan' that listed it.")
    slo_date = models.DateField("SLO date", null=True, blank=True)
    remediated_on = models.DateField(
        null=True, blank=True, help_text="The first scan that no longer listed it."
    )
    reopened_on = models.DateField(null=True, blank=True)
    first_import = models.ForeignKey(
        "ingest.ImportRun", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    last_import = models.ForeignKey(
        "ingest.ImportRun", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    remediated_import = models.ForeignKey(
        "ingest.ImportRun", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-severity", "slo_date", "id"]
        indexes = [
            models.Index(fields=["status", "severity"], name="cloudfinding_status_sev"),
            models.Index(fields=["application", "status", "severity"], name="cloudfinding_app_status"),
            models.Index(fields=["account", "asset_id", "status"], name="cloudfinding_asset_status"),
            models.Index(fields=["status", "slo_date"], name="cloudfinding_status_slo"),
        ]

    def __str__(self):
        return f"{self.vulnerability_id and self.vulnerability.key} on {self.asset_id}"

    @property
    def is_open(self):
        return self.status == FindingStatus.OPEN

    @property
    def days_open(self):
        end = (
            self.remediated_on
            if self.status == FindingStatus.REMEDIATED and self.remediated_on
            else date.today()
        )
        return (end - self.first_seen).days

    @property
    def slo_overdue(self):
        return self.is_open and self.slo_date is not None and self.slo_date < date.today()
