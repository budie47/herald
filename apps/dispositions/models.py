"""False positives and risk acceptances ("dispositions").

Someone who can see findings asks Herald to stop counting them: the scanner is wrong (false positive, with evidence),
or the business accepts the risk for now (risk accepted, with an exception RITM). Nothing changes until another
Administrator approves. An approved request sets the findings' `disposition`, which takes them out of counts, SLO
figures, dashboards and emails until its review date. Nothing is ever deleted: every change is an Event.
"""

from django.conf import settings
from django.db import models
from django.utils import timezone


class Kind(models.TextChoices):
    FALSE_POSITIVE = "false_positive", "False positive"
    RISK_ACCEPTED = "risk_accepted", "Risk accepted"


class Status(models.TextChoices):
    PENDING = "pending", "Waiting for approval"
    APPROVED = "approved", "Approved"
    REJECTED = "rejected", "Rejected"
    WITHDRAWN = "withdrawn", "Withdrawn"
    REVOKED = "revoked", "Revoked"
    EXPIRED = "expired", "Expired"
    CLEARED = "cleared", "Cleared"


CLOSED = [Status.REJECTED, Status.WITHDRAWN, Status.REVOKED, Status.EXPIRED, Status.CLEARED]


class Scope(models.TextChoices):
    FINDINGS = "findings", "Only these findings"
    APP = "app", "This QID / CVE on one application"
    EVERYWHERE = "everywhere", "This QID / CVE everywhere"


class Reason(models.TextChoices):
    NOT_INSTALLED = "not_installed", "Software isn't installed (stale detection)"
    BACKPORTED = "backported", "Fix is backported by the vendor"
    WRONG_VERSION = "wrong_version", "Version detected wrongly"
    UNREACHABLE = "unreachable", "Service or port isn't reachable"
    OTHER = "other", "Other"


class Disposition(models.Model):
    kind = models.CharField(max_length=20, choices=Kind.choices)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.PENDING)
    source = models.CharField(
        max_length=10, choices=[("cloud", "Cloud findings"), ("server", "Server findings")]
    )
    scope = models.CharField(max_length=12, choices=Scope.choices, default=Scope.FINDINGS)
    # The QID or CVE a wider scope matches (and the one the findings share, when they do).
    vulnerability = models.ForeignKey(
        "findings.Vulnerability", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    key = models.CharField(max_length=64, blank=True)
    title = models.TextField(blank=True)
    # The application of an "app" scope.
    application = models.ForeignKey(
        "applications.Application", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    app_ids = models.JSONField(
        default=list, blank=True, help_text="Every App ID the findings had when asked."
    )
    team = models.ForeignKey(
        "teams.ResolverTeam",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        help_text="The resolver team that had all the findings, so its members see the request.",
    )
    reason = models.CharField(max_length=20, choices=Reason.choices, blank=True)
    explanation = models.TextField()
    ritm = models.CharField("exception RITM", max_length=100, blank=True)
    evidence_link = models.URLField(max_length=1000, blank=True)
    review_by = models.DateField()
    finding_count = models.PositiveIntegerField(default=0, help_text="Findings it covered when asked.")
    active_count = models.PositiveIntegerField(default=0, help_text="Findings it stops counting now.")
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    requested_at = models.DateTimeField(default=timezone.now)
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    decided_at = models.DateTimeField(null=True, blank=True)
    closed_at = models.DateTimeField(null=True, blank=True)
    reminded_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    # The findings asked about (all those covered when asked, for a wider scope).
    cloud_findings = models.ManyToManyField("findings.CloudFinding", blank=True, related_name="dispositions")
    server_findings = models.ManyToManyField(
        "findings.ServerFinding", blank=True, related_name="dispositions"
    )

    class Meta:
        ordering = ["-requested_at", "-id"]
        indexes = [
            models.Index(fields=["status", "review_by"], name="disposition_status_review"),
            models.Index(fields=["updated_at", "id"], name="disposition_updated"),
        ]

    def __str__(self):
        return f"{self.get_kind_display()} #{self.pk}"

    @property
    def is_pending(self):
        return self.status == Status.PENDING

    @property
    def is_approved(self):
        return self.status == Status.APPROVED

    @property
    def members(self):
        return self.server_findings if self.source == "server" else self.cloud_findings

    @property
    def key_label(self):
        return self.key.replace("QID-", "QID ") if self.key else ""

    @property
    def scope_label(self):
        noun = "server" if self.source == "server" else "cloud asset"
        if self.scope == Scope.APP:
            return f"{self.key_label} on every {noun} of {self.app_ids[0] if self.app_ids else 'its application'}"
        if self.scope == Scope.EVERYWHERE:
            return f"{self.key_label} on every {noun}"
        return f"{self.finding_count} finding{'s' if self.finding_count != 1 else ''}"


class Evidence(models.Model):
    """A file that backs up a request: a screenshot, command output or a vendor advisory. Kept in the database so
    it is backed up with the decision it supports."""

    disposition = models.ForeignKey(Disposition, on_delete=models.CASCADE, related_name="evidence")
    name = models.CharField(max_length=255)
    content_type = models.CharField(max_length=100, blank=True)
    size = models.PositiveIntegerField(default=0)
    data = models.BinaryField()
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]
        verbose_name_plural = "evidence"

    def __str__(self):
        return self.name


class Action(models.TextChoices):
    REQUESTED = "requested", "Requested"
    APPROVED = "approved", "Approved"
    REJECTED = "rejected", "Rejected"
    WITHDRAWN = "withdrawn", "Withdrawn"
    RENEWED = "renewed", "Renewed"
    REVOKED = "revoked", "Revoked"
    EXPIRED = "expired", "Expired"
    CLEARED = "cleared", "Cleared"
    CAME_BACK = "came_back", "Found again"
    REMINDED = "reminded", "Reminder sent"


class Event(models.Model):
    disposition = models.ForeignKey(Disposition, on_delete=models.CASCADE, related_name="events")
    action = models.CharField(max_length=12, choices=Action.choices)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    at = models.DateTimeField(default=timezone.now)
    comment = models.TextField(blank=True)
    review_by = models.DateField(null=True, blank=True)

    class Meta:
        ordering = ["at", "id"]

    def __str__(self):
        return f"#{self.disposition_id} {self.action}"
