"""Vulnerability findings. Cloud findings come from Salus (Phase 2); server findings from Qualys (Phase 3).

A vulnerability's text (title, description, link) is stored once in `Vulnerability` and shared by every finding of
it, which keeps the finding tables small at millions of rows.
"""

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.applications.models import Application, CloudAccount
from apps.inventory.models import Server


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
    # Qualys knowledge base fields (empty for Salus CVEs).
    category = models.CharField(max_length=100, blank=True)
    published_on = models.DateField(null=True, blank=True)
    patch_released_on = models.DateField(null=True, blank=True)
    patchable = models.BooleanField(null=True, blank=True)
    threat_flags = models.CharField(
        "real-time threat indicators", max_length=500, blank=True, help_text="Qualys RTI, comma separated."
    )
    kev = models.BooleanField("CISA known exploited", default=False)
    attributes = models.JSONField(default=dict, blank=True, help_text="MITRE ATT&CK tactic and technique.")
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
    # Who fixes it, when not the application's own team (Phase 8). Imports never change these.
    resolver_team = models.ForeignKey(
        "teams.ResolverTeam",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        db_index=False,
    )
    routing_rule = models.ForeignKey(
        "teams.RoutingRule",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        db_index=False,
        help_text="The rule that handed it over; empty when a person did.",
    )
    team_locked = models.BooleanField(
        default=False, help_text="A person chose who fixes it: rules leave it alone."
    )
    # An approved false positive or risk acceptance (Phase 9): while set, the finding doesn't count.
    disposition = models.ForeignKey(
        "dispositions.Disposition",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        db_index=False,
    )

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
            # API v1 incremental sync: ?updated_since= pages in (updated_at, id) order.
            models.Index(fields=["updated_at", "id"], name="cloudfinding_updated"),
            models.Index(
                fields=["resolver_team", "status"],
                condition=models.Q(resolver_team__isnull=False),
                name="cloudfinding_team",
            ),
            models.Index(
                fields=["routing_rule"],
                condition=models.Q(routing_rule__isnull=False),
                name="cloudfinding_rule",
            ),
            models.Index(
                fields=["disposition"],
                condition=models.Q(disposition__isnull=False),
                name="cloudfinding_disposition",
            ),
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
            else timezone.localdate()
        )
        return (end - self.first_seen).days

    @property
    def slo_overdue(self):
        return self.is_open and self.slo_date is not None and self.slo_date < timezone.localdate()


class MatchMethod(models.TextChoices):
    NAME = "name", "matched by name"
    IP = "ip", "matched by IPv4"
    MANUAL = "manual", "matched by hand in Herald"
    NONE = "", "not matched"


class QualysHost(models.Model):
    """A Qualys asset. Its findings belong to the CMDB server it is matched to, and so to that server's App ID."""

    qualys_id = models.CharField("Qualys asset ID", max_length=50, unique=True)
    name = models.CharField(max_length=255)
    ipv4 = models.CharField("IPv4", max_length=64, blank=True)
    ipv6 = models.CharField("IPv6", max_length=128, blank=True)
    os = models.CharField("operating system", max_length=255, blank=True)
    tags = models.TextField(blank=True)
    critical_score = models.PositiveSmallIntegerField("asset critical score", null=True, blank=True)
    server = models.ForeignKey(
        Server, null=True, blank=True, on_delete=models.SET_NULL, related_name="qualys_hosts"
    )
    match_method = models.CharField(
        max_length=10, choices=MatchMethod.choices, blank=True, default=MatchMethod.NONE
    )
    match_note = models.CharField(
        max_length=255, blank=True, help_text="Why it isn't matched, when it isn't."
    )
    matched_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    last_seen = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]
        indexes = [models.Index(fields=["server"]), models.Index(fields=["ipv4"])]

    def __str__(self):
        return self.name


class DetectionType(models.TextChoices):
    CONFIRMED = "confirmed", "Confirmed"
    POTENTIAL = "potential", "Potential"
    INFORMATION = "information", "Information gathered"


class ServerFinding(models.Model):
    """One QID on one Qualys host. When Qualys reports it on several ports, they are listed on this one finding."""

    host = models.ForeignKey(QualysHost, on_delete=models.CASCADE, related_name="findings")
    vulnerability = models.ForeignKey(Vulnerability, on_delete=models.PROTECT, related_name="server_findings")
    severity = models.PositiveSmallIntegerField(choices=Severity.choices)
    status = models.CharField(max_length=12, choices=FindingStatus.choices, default=FindingStatus.OPEN)
    qualys_status = models.CharField(max_length=20, blank=True, help_text="NEW, ACTIVE, FIXED or REOPENED.")
    detection_type = models.CharField(max_length=12, choices=DetectionType.choices)
    ports = models.CharField(max_length=500, blank=True, help_text="e.g. 443/TCP, 3389/TCP")
    # Who fixes it, when not the application's own team (Phase 8). Imports never change these.
    resolver_team = models.ForeignKey(
        "teams.ResolverTeam",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        db_index=False,
    )
    routing_rule = models.ForeignKey(
        "teams.RoutingRule",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        db_index=False,
        help_text="The rule that handed it over; empty when a person did.",
    )
    team_locked = models.BooleanField(
        default=False, help_text="A person chose who fixes it: rules leave it alone."
    )
    # An approved false positive or risk acceptance (Phase 9): while set, the finding doesn't count.
    disposition = models.ForeignKey(
        "dispositions.Disposition",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        db_index=False,
    )
    qds = models.PositiveSmallIntegerField("QDS", null=True, blank=True)
    trurisk = models.PositiveIntegerField("TruRisk score", null=True, blank=True)
    times_detected = models.PositiveIntegerField(null=True, blank=True)
    results = models.TextField(blank=True)
    ignored = models.BooleanField(default=False)
    disabled = models.BooleanField(default=False)

    first_seen = models.DateTimeField(help_text="Qualys 'First Detected'.")
    last_seen = models.DateTimeField(help_text="Qualys 'Last Detected'.")
    last_fixed = models.DateTimeField(null=True, blank=True)
    last_reopened = models.DateTimeField(null=True, blank=True)
    remediated_on = models.DateTimeField(null=True, blank=True)
    reopened_on = models.DateTimeField(null=True, blank=True)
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
        ordering = ["-severity", "-qds", "id"]
        constraints = [
            models.UniqueConstraint(fields=["host", "vulnerability"], name="serverfinding_unique_host_qid")
        ]
        indexes = [
            models.Index(fields=["status", "severity"], name="serverfinding_status_sev"),
            models.Index(fields=["host", "status"], name="serverfinding_host_status"),
            models.Index(fields=["updated_at", "id"], name="serverfinding_updated"),
            models.Index(
                fields=["resolver_team", "status"],
                condition=models.Q(resolver_team__isnull=False),
                name="serverfinding_team",
            ),
            models.Index(
                fields=["routing_rule"],
                condition=models.Q(routing_rule__isnull=False),
                name="serverfinding_rule",
            ),
            models.Index(
                fields=["disposition"],
                condition=models.Q(disposition__isnull=False),
                name="serverfinding_disposition",
            ),
        ]

    def __str__(self):
        return f"{self.vulnerability_id and self.vulnerability.key} on {self.host_id and self.host.name}"

    @property
    def is_open(self):
        return self.status == FindingStatus.OPEN

    @property
    def days_open(self):
        from django.utils import timezone

        end = self.remediated_on if not self.is_open and self.remediated_on else timezone.now()
        return (end - self.first_seen).days
