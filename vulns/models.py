import re
from datetime import datetime, timezone as dt_timezone
from urllib.parse import urlsplit

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.utils import timezone

from .columns import CONTACT_FIELDS, CONTACT_LABELS, OTHER_SEVERITY_RANK


def split_emails(value):
    return [e for e in re.split(r"[,;\s]+", value or "") if e]


def safe_web_url(value):
    """A scanner-supplied link, only if it is a plain http(s) URL, so it can't run as a script from an href."""
    text = (value or "").strip()
    if re.search(r"[\x00-\x20\x7f\\]", text):
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    return text if parts.scheme.lower() in ("http", "https") and parts.netloc else ""


def unique_emails(emails, exclude=()):
    """Duplicates removed (case-insensitive), order kept."""
    seen, result = {e.lower() for e in exclude}, []
    for email in emails:
        email = (email or "").strip()
        if email and email.lower() not in seen:
            seen.add(email.lower())
            result.append(email)
    return result


class Application(models.Model):
    app_id = models.CharField("App ID", max_length=100, unique=True)
    name = models.CharField(max_length=200, blank=True)
    support_team = models.CharField("Support team name", max_length=200, blank=True)
    support_emails = models.TextField(
        blank=True, help_text="First contact for notifications. Separate with commas, semicolons or new lines."
    )
    owner_name = models.CharField("Application owner name", max_length=200, blank=True)
    owner_email = models.EmailField("Application owner email", blank=True, help_text="Receives escalations.")
    extra_emails = models.TextField(
        "Extra notification emails", blank=True,
        help_text="Copied on every email. Separate with commas, semicolons or new lines.",
    )
    business_service = models.CharField(max_length=200, blank=True)
    department = models.CharField(max_length=200, blank=True)
    notes = models.TextField(blank=True)
    source = models.CharField(max_length=10, default="manual")  # "scan" when added automatically from an import
    scan_conflict = models.BooleanField(default=False, help_text="The scan data has more than one name for this App ID.")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["app_id"]

    def __str__(self):
        return self.app_id

    def extra_email_list(self):
        return split_emails(self.extra_emails)

    def support_email_list(self):
        return unique_emails(split_emails(self.support_emails))

    def contact_emails(self):
        """Everyone tied to this application: support, owner and extra emails."""
        return unique_emails([*self.support_email_list(), self.owner_email, *self.extra_email_list()])

    @property
    def has_contacts(self):
        return bool(self.support_email_list() or self.owner_email)

    @property
    def has_email(self):
        """Notifications start with the support team, so a support email is required to send."""
        return bool(self.support_email_list())


class ResolverTeam(models.Model):
    """A team that fixes some vulnerabilities across many applications, such as security agents, network or a cloud
    platform. A vulnerability handed to a team is emailed to that team instead of the application's support team.

    The attribute names match Application's where follow-ups need them, so the same follow-up code serves both.
    """

    name = models.CharField("Team name", max_length=200, unique=True)
    support_emails = models.TextField(
        "Team email", blank=True, help_text="Receives the team's notifications. Separate with commas, semicolons or new lines."
    )
    owner_name = models.CharField("Escalation contact name", max_length=200, blank=True)
    owner_email = models.EmailField("Escalation contact email", blank=True, help_text="Receives escalations.")
    extra_emails = models.TextField(
        "Additional emails", blank=True, help_text="Copied on every email. Separate with commas, semicolons or new lines.",
    )
    description = models.TextField(blank=True, help_text="What this team handles, for example the agents it looks after.")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name

    @property
    def support_team(self):
        return self.name

    def extra_email_list(self):
        return split_emails(self.extra_emails)

    def support_email_list(self):
        return unique_emails(split_emails(self.support_emails))

    def contact_emails(self):
        return unique_emails([*self.support_email_list(), self.owner_email, *self.extra_email_list()])

    @property
    def has_contacts(self):
        return bool(self.support_email_list() or self.owner_email)

    @property
    def has_email(self):
        return bool(self.support_email_list())


class TeamAssignment(models.Model):
    """Audit trail: who handed which vulnerability to a resolver team, or back to the application team, and why."""

    module = models.CharField(max_length=10)  # containers or servers
    finding_id = models.BigIntegerField()  # a Vulnerability or ServerFinding id
    app_id = models.CharField(max_length=100, blank=True)
    label = models.CharField(max_length=300, blank=True)  # e.g. "QID 380644 on srv-a", kept if the finding goes
    old_team = models.ForeignKey(ResolverTeam, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    new_team = models.ForeignKey(ResolverTeam, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    old_team_name = models.CharField(max_length=200, blank=True)
    new_team_name = models.CharField(max_length=200, blank=True)
    reason = models.TextField()
    changed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    changed_at = models.DateTimeField(auto_now_add=True)
    rule_name = models.CharField(max_length=200, blank=True, db_default="")  # set when a routing rule made the change, not a person

    class Meta:
        ordering = ["-changed_at", "-id"]
        indexes = [models.Index(fields=["module", "finding_id", "-changed_at"], name="team_assignment_finding")]


class RoutingRule(models.Model):
    """Hands matching open vulnerabilities to a resolver team without anyone ticking them.

    Rules are checked by position and the first enabled rule that matches wins. A vulnerability handed over (or
    back) by a person is never moved by a rule. Every condition must match; within one, any value may match.
    """

    IS_ONE_OF, CONTAINS = "in", "contains"
    OP_CHOICES = [(IS_ONE_OF, "is one of"), (CONTAINS, "contains any of")]
    FIELDS = {  # (key, label) per module, in the order the editor lists them
        "servers": [
            ("qid", "QID"), ("title", "Title"), ("port", "Port"), ("solution", "Solution"), ("server", "Server"),
            ("environment", "Environment"), ("os", "OS"), ("app_id", "App ID"),
        ],
        "containers": [
            ("provider", "Provider"), ("account", "Cloud account"), ("environment", "Environment"),
            ("asset_type", "Asset type"), ("namespace", "Namespace"), ("cluster", "Cluster"), ("registry", "Registry"),
            ("image", "Image"), ("package", "Package"), ("cve", "CVE"), ("app_id", "App ID"),
        ],
    }
    MODULE_CHOICES = [("servers", "Server vulnerabilities"), ("containers", "Container vulnerabilities")]

    name = models.CharField(max_length=200)
    module = models.CharField(max_length=10, choices=MODULE_CHOICES)
    conditions = models.JSONField(default=list)  # [{"field": "qid", "op": "in", "values": ["380644"]}]
    team = models.ForeignKey(ResolverTeam, on_delete=models.CASCADE, related_name="routing_rules")
    position = models.PositiveIntegerField(default=0)
    enabled = models.BooleanField(default=True)
    note = models.CharField(max_length=500, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["position", "id"]

    def __str__(self):
        return self.name

    @property
    def is_servers(self):
        return self.module == "servers"

    def field_label(self, key):
        return dict(self.FIELDS.get(self.module, [])).get(key, key)

    def described(self):
        """[(field label, operator label, values)] for the list and the history."""
        ops = dict(self.OP_CHOICES)
        return [(self.field_label(c["field"]), ops.get(c["op"], c["op"]), c["values"]) for c in self.conditions]


class Disposition(models.Model):
    """A request to stop counting some vulnerabilities: the scanner is wrong (false positive), or the risk is
    accepted. Only an approved one before its review date takes effect: its findings point to it through their
    `disposition`, and they leave counts, SLO figures and emails. Nothing is deleted; each change is an event.

    The scope is the findings ticked when it was requested, or one QID / CVE on all of one application, or
    everywhere. A scoped one also covers matching findings that appear later.
    """

    FALSE_POSITIVE, RISK_ACCEPTED = "false_positive", "risk_accepted"
    KIND_CHOICES = [(FALSE_POSITIVE, "False positive"), (RISK_ACCEPTED, "Risk accepted")]
    PENDING, APPROVED, REJECTED, WITHDRAWN, REVOKED, EXPIRED, CLEARED = (
        "pending", "approved", "rejected", "withdrawn", "revoked", "expired", "cleared"
    )
    STATUS_CHOICES = [
        (PENDING, "Waiting for approval"), (APPROVED, "Approved"), (REJECTED, "Rejected"), (WITHDRAWN, "Withdrawn"),
        (REVOKED, "Revoked"), (EXPIRED, "Expired"), (CLEARED, "Cleared"),
    ]
    CLOSED = (REJECTED, WITHDRAWN, REVOKED, EXPIRED, CLEARED)
    FINDINGS, APP, EVERYWHERE = "findings", "app", "everywhere"
    SCOPE_CHOICES = [(FINDINGS, "Only these findings"), (APP, "One application"), (EVERYWHERE, "Everywhere")]
    REASON_CHOICES = [
        ("not_installed", "Software isn't installed (stale detection)"),
        ("backported", "Fix is backported by the vendor"),
        ("wrong_version", "Version detected wrongly"),
        ("unreachable", "Service or port isn't reachable"),
        ("other", "Other"),
    ]

    kind = models.CharField(max_length=20, choices=KIND_CHOICES)
    status = models.CharField(max_length=12, choices=STATUS_CHOICES, default=PENDING, db_index=True)
    module = models.CharField(max_length=10)  # containers or servers
    scope = models.CharField(max_length=10, choices=SCOPE_CHOICES, default=FINDINGS)
    app_id = models.CharField(max_length=100, blank=True)  # the application of an app scope, else of the findings
    app_ids = models.JSONField(default=list, blank=True)  # every application the findings belonged to when asked
    team = models.ForeignKey(  # the resolver team that handled all the findings, so its members see the request
        ResolverTeam, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    key = models.CharField(max_length=200, blank=True)  # the QID or CVE a scope matches, or the findings share
    title = models.TextField(blank=True)
    reason = models.CharField(max_length=20, choices=REASON_CHOICES, blank=True)
    explanation = models.TextField()
    ritm = models.CharField("Exception RITM", max_length=100, blank=True)
    evidence_link = models.URLField(max_length=1000, blank=True)
    review_by = models.DateField()
    finding_count = models.PositiveIntegerField(default=0)  # findings it covered when requested
    active_count = models.PositiveIntegerField(default=0)  # findings it stops counting now
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    requested_at = models.DateTimeField(default=timezone.now)
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    decided_at = models.DateTimeField(null=True, blank=True)
    closed_at = models.DateTimeField(null=True, blank=True)
    reminded_at = models.DateTimeField(null=True, blank=True)
    vulns = models.ManyToManyField("Vulnerability", blank=True, related_name="dispositions")
    server_findings = models.ManyToManyField("servers.ServerFinding", blank=True, related_name="dispositions")

    class Meta:
        ordering = ["-requested_at", "-id"]
        indexes = [models.Index(fields=["status", "review_by"], name="disposition_status_review")]

    def __str__(self):
        return f"{self.get_kind_display()} #{self.pk}"

    @property
    def is_pending(self):
        return self.status == self.PENDING

    @property
    def is_approved(self):
        return self.status == self.APPROVED

    @property
    def is_false_positive(self):
        return self.kind == self.FALSE_POSITIVE

    @property
    def key_label(self):
        return ("QID " if self.module == SERVERS else "") + self.key if self.key else ""

    @property
    def members(self):
        return self.server_findings if self.module == SERVERS else self.vulns

    @property
    def scope_label(self):
        noun = "server" if self.module == SERVERS else "container"
        if self.scope == self.APP:
            return f"{self.key_label} on every {noun} of {self.app_id}"
        if self.scope == self.EVERYWHERE:
            return f"{self.key_label} on every {noun}"
        return f"{self.finding_count} finding{'s' if self.finding_count != 1 else ''}"


class DispositionEvidence(models.Model):
    """A file that backs up a request, such as a screenshot, command output or vendor advisory. Kept in the database
    so it is backed up with the decision it supports."""

    disposition = models.ForeignKey(Disposition, on_delete=models.CASCADE, related_name="evidence")
    name = models.CharField(max_length=255)
    content_type = models.CharField(max_length=100, blank=True)
    size = models.PositiveIntegerField(default=0)
    data = models.BinaryField()
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]


class DispositionEvent(models.Model):
    """History of a request: asked, approved, rejected, renewed, revoked, expired, cleared, withdrawn."""

    REQUESTED, APPROVED, REJECTED, WITHDRAWN, RENEWED, REVOKED, EXPIRED, CLEARED, CAME_BACK, REMINDED = (
        "requested", "approved", "rejected", "withdrawn", "renewed", "revoked", "expired", "cleared", "came_back",
        "reminded",
    )
    ACTION_CHOICES = [
        (REQUESTED, "Requested"), (APPROVED, "Approved"), (REJECTED, "Rejected"), (WITHDRAWN, "Withdrawn"),
        (RENEWED, "Renewed"), (REVOKED, "Revoked"), (EXPIRED, "Expired"), (CLEARED, "Cleared"),
        (CAME_BACK, "Found again"), (REMINDED, "Reminder sent"),
    ]

    disposition = models.ForeignKey(Disposition, on_delete=models.CASCADE, related_name="events")
    action = models.CharField(max_length=12, choices=ACTION_CHOICES)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    at = models.DateTimeField(default=timezone.now)
    comment = models.TextField(blank=True)
    review_by = models.DateField(null=True, blank=True)

    class Meta:
        ordering = ["at", "id"]


class CloudAccount(models.Model):
    """An AWS account or Azure subscription. Alerts with no App ID inherit the application assigned here."""

    account_id = models.CharField("Account ID", max_length=100, unique=True)
    account_name = models.CharField(max_length=255)
    provider = models.CharField(max_length=30, blank=True, db_index=True)
    application = models.ForeignKey(
        Application, null=True, blank=True, on_delete=models.SET_NULL, related_name="cloud_accounts"
    )
    assigned_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    assigned_at = models.DateTimeField(null=True, blank=True)
    open_count = models.BigIntegerField(default=0)
    untagged_open = models.BigIntegerField(default=0)
    untagged_critical_high = models.BigIntegerField(default=0)
    untagged_past_slo = models.BigIntegerField(default=0)
    seen_app_ids = models.JSONField(default=list, blank=True)  # [{"app_id": ..., "tagged": n}], most alerts first
    seen_app_count = models.PositiveIntegerField(default=0)
    suggested_app_id = models.CharField(max_length=100, blank=True)  # set only when one App ID is clear
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["account_name", "account_id"]
        indexes = [models.Index(fields=["application", "untagged_open"], name="account_needs_assignment")]

    @property
    def app_ids(self):
        return [item["app_id"] for item in self.seen_app_ids]

    def __str__(self):
        return f"{self.account_name} ({self.account_id})"


class AccountAssignment(models.Model):
    """Audit trail: who changed which App ID an account's untagged alerts belong to."""

    cloud_account = models.ForeignKey(CloudAccount, on_delete=models.CASCADE, related_name="assignments")
    old_app_id = models.CharField(max_length=100, blank=True)
    new_app_id = models.CharField(max_length=100, blank=True)
    untagged_open = models.PositiveIntegerField(default=0)
    changed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    changed_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-changed_at", "-id"]


class ImportRun(models.Model):
    DRAFT, FINALIZED, DISCARDED = "draft", "finalized", "discarded"
    STATUS_CHOICES = [(DRAFT, "Draft"), (FINALIZED, "Finalized"), (DISCARDED, "Discarded")]

    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default=DRAFT)
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    finalized_at = models.DateTimeField(null=True, blank=True)
    finalized_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    files_count = models.PositiveIntegerField(default=0)
    assets_count = models.PositiveIntegerField(default=0)
    new_count = models.PositiveIntegerField(default=0)
    updated_count = models.PositiveIntegerField(default=0)
    reopened_count = models.PositiveIntegerField(default=0)
    remediated_count = models.PositiveIntegerField(default=0)
    skipped_count = models.PositiveIntegerField(default=0)
    duplicates_count = models.PositiveIntegerField(default=0)
    unique_rows = models.PositiveIntegerField(default=0)
    expected_total = models.PositiveIntegerField(null=True, blank=True, help_text="Total alerts shown in Power BI.")
    override_reason = models.TextField(blank=True)
    remediation_skipped = models.BooleanField(default=False)
    phase = models.CharField(max_length=12, blank=True)  # "", planning, finalizing
    plan = models.JSONField(default=dict, blank=True)
    plan_ready = models.BooleanField(default=False)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["status"], condition=Q(status="draft"), name="single_draft_import"),
        ]

    def __str__(self):
        return f"Import #{self.pk}"

    @property
    def is_draft(self):
        return self.status == self.DRAFT

    @property
    def is_busy(self):
        return bool(self.phase) or self.files.filter(status__in=[ImportFile.QUEUED, ImportFile.PROCESSING]).exists()

    @property
    def count_matches(self):
        return self.expected_total is not None and self.expected_total == self.unique_rows


class ImportFile(models.Model):
    QUEUED, PROCESSING, DONE, FAILED = "queued", "processing", "done", "failed"
    STATUS_CHOICES = [(QUEUED, "Queued"), (PROCESSING, "Reading"), (DONE, "Done"), (FAILED, "Failed")]
    DATE_ORDER_CHOICES = [
        ("", "Detect from the file"), ("dmy", "Day first (31/12/2026)"), ("mdy", "Month first (12/31/2026)"),
    ]

    run = models.ForeignKey(ImportRun, on_delete=models.CASCADE, related_name="files")
    filename = models.CharField(max_length=255)
    uploaded_at = models.DateTimeField(auto_now_add=True)
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default=DONE)
    stored_path = models.CharField(max_length=500, blank=True)
    size_bytes = models.BigIntegerField(default=0)
    error = models.TextField(blank=True)
    header_row = models.PositiveIntegerField(default=1)
    rows_read = models.PositiveIntegerField(default=0)
    accepted = models.PositiveIntegerField(default=0)
    rejected = models.PositiveIntegerField(default=0)
    duplicates = models.PositiveIntegerField(default=0)
    unknown_columns = models.JSONField(default=list, blank=True)
    missing_columns = models.JSONField(default=list, blank=True)
    date_order = models.CharField(max_length=3, choices=DATE_ORDER_CHOICES, blank=True, default="")

    class Meta:
        ordering = ["id"]


class RejectedRow(models.Model):
    """A row that could not be read. It is listed for the user and blocks remediation on what it may belong to."""

    run = models.ForeignKey(ImportRun, on_delete=models.CASCADE, related_name="rejected_rows")
    file = models.ForeignKey(ImportFile, on_delete=models.CASCADE, related_name="rejected_rows")
    row = models.PositiveIntegerField()
    reason = models.TextField()
    alert_id = models.CharField(max_length=200, blank=True)
    account_id = models.CharField(max_length=100, blank=True)
    asset_id = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ["file_id", "row"]
        indexes = [
            models.Index(fields=["run", "account_id", "asset_id"], name="rejected_scope"),
            models.Index(fields=["run", "asset_id"], name="rejected_asset"),
            models.Index(fields=["run", "alert_id"], name="rejected_alert"),
        ]


class CveRecord(models.Model):
    """One row per CVE, shared by every alert with that CVE."""

    cve = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)
    link = models.CharField(max_length=500, blank=True)


class PackageRecord(models.Model):
    key = models.UUIDField(unique=True)
    package = models.TextField(blank=True)
    current_version = models.TextField(blank=True)
    recommended_version = models.TextField(blank=True)
    package_path = models.TextField(blank=True)
    layer_id = models.TextField(blank=True)
    layer_instruction = models.TextField(blank=True)


class AlertContext(models.Model):
    """The image, runtime and business details shared by the alerts of one workload."""

    key = models.UUIDField(unique=True)
    asset_type = models.TextField(blank=True)
    instance = models.TextField(blank=True)
    cluster = models.TextField(blank=True)
    namespace = models.TextField(blank=True)
    repository = models.TextField(blank=True)
    registry = models.TextField(blank=True)
    image = models.TextField(blank=True)
    image_tag = models.TextField(blank=True)
    image_created = models.TextField(blank=True)
    os = models.TextField(blank=True)
    os_version = models.TextField(blank=True)
    os_end_of_life = models.TextField(blank=True)
    participating_firm = models.TextField(blank=True)
    country = models.TextField(blank=True)
    cms = models.TextField(blank=True)
    function = models.TextField(blank=True)
    app_service = models.TextField(blank=True)
    business_service = models.TextField(blank=True)
    department = models.TextField(blank=True)
    service_line = models.TextField(blank=True)
    data_classification = models.TextField(blank=True)
    data_qualification = models.TextField(blank=True)


class Asset(models.Model):
    """Tracks the newest scan per account + Asset ID, so an unchanged alert is not rewritten every week."""

    cloud_account = models.ForeignKey(CloudAccount, on_delete=models.CASCADE, related_name="assets")
    asset_id = models.CharField(max_length=500)
    last_scan = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["cloud_account", "asset_id"], name="unique_account_asset")]


class StagedAlert(models.Model):
    """A row waiting in a draft. The newest Last Scan wins for an Alert ID, and a later file wins a tie."""

    run = models.ForeignKey(ImportRun, on_delete=models.DO_NOTHING, db_constraint=False, related_name="staged_alerts")
    file = models.ForeignKey(ImportFile, on_delete=models.DO_NOTHING, db_constraint=False, related_name="+")
    row_number = models.PositiveIntegerField()
    alert_id = models.CharField(max_length=200)
    csb_id = models.CharField(max_length=100, blank=True)
    account_id = models.CharField(max_length=100)
    account_name = models.CharField(max_length=255)
    provider = models.CharField(max_length=30, blank=True)
    asset_id = models.CharField(max_length=500, blank=True)
    app_id = models.CharField(max_length=100, blank=True)
    environment = models.CharField(max_length=100, blank=True)
    severity = models.CharField(max_length=30, blank=True)
    severity_rank = models.SmallIntegerField(default=OTHER_SEVERITY_RANK)
    exception = models.BooleanField(default=False)
    ritm = models.CharField(max_length=100, blank=True)
    alert_opened = models.DateTimeField(null=True)
    slo_date = models.DateTimeField(null=True)
    last_scan = models.DateTimeField(null=True)
    cve_ref_id = models.BigIntegerField(null=True)
    package_ref_id = models.BigIntegerField(null=True)
    context_id = models.BigIntegerField(null=True)
    fingerprint = models.UUIDField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["run", "alert_id"], name="unique_staged_alert_id")]


class PlannedRemediation(models.Model):
    """The preview list of alerts a draft would mark remediated."""

    run = models.ForeignKey(ImportRun, on_delete=models.DO_NOTHING, db_constraint=False, related_name="+")
    vulnerability = models.ForeignKey(
        "Vulnerability", on_delete=models.DO_NOTHING, db_constraint=False, related_name="+"
    )
    old_scan = models.DateTimeField(null=True)
    new_scan = models.DateTimeField()

    class Meta:
        indexes = [models.Index(fields=["run", "id"], name="planned_run")]


class VulnerabilityQuerySet(models.QuerySet):
    def browse(self):
        return self.select_related(
            "cloud_account", "asset_ref", "cve_ref", "package_ref", "context", "resolver_team", "disposition",
            "routing_rule",
        )


FAR_FUTURE = datetime(9999, 1, 1, tzinfo=dt_timezone.utc)


class Vulnerability(models.Model):
    OPEN, REMEDIATED = "open", "remediated"
    STATUS_CHOICES = [(OPEN, "Open"), (REMEDIATED, "Remediated")]

    alert_id = models.CharField(max_length=200, unique=True)
    csb_id = models.CharField(max_length=100, blank=True)
    cloud_account = models.ForeignKey(
        CloudAccount, on_delete=models.PROTECT, db_index=False, related_name="vulnerabilities"
    )
    asset_ref = models.ForeignKey(Asset, null=True, blank=True, on_delete=models.PROTECT, db_index=False, related_name="+")
    cve_ref = models.ForeignKey(
        CveRecord, null=True, blank=True, on_delete=models.DO_NOTHING, db_constraint=False, db_index=False, related_name="+"
    )
    package_ref = models.ForeignKey(
        PackageRecord, null=True, blank=True, on_delete=models.DO_NOTHING, db_constraint=False, db_index=False,
        related_name="+",
    )
    context = models.ForeignKey(
        AlertContext, null=True, blank=True, on_delete=models.DO_NOTHING, db_constraint=False, db_index=False,
        related_name="+",
    )
    app_id = models.CharField("App ID from scan", max_length=100, blank=True, help_text="Blank when the scanner has none.")
    owner_app_id = models.CharField(max_length=100, null=True, blank=True)  # own App ID, else the account's assignment
    resolver_team = models.ForeignKey(  # set when another team fixes it; imports never change it
        ResolverTeam, null=True, blank=True, on_delete=models.SET_NULL, db_index=False, related_name="+"
    )
    disposition = models.ForeignKey(  # an approved false positive / risk acceptance: not counted; imports keep it
        Disposition, null=True, blank=True, on_delete=models.SET_NULL, db_index=False, related_name="+"
    )
    routing_rule = models.ForeignKey(  # the rule that handed it to resolver_team; NULL when a person did
        RoutingRule, null=True, blank=True, on_delete=models.SET_NULL, db_index=False, related_name="+"
    )
    team_locked = models.BooleanField(default=False, db_default=False)  # a person chose who handles it: rules skip it
    environment = models.CharField(max_length=100, blank=True)
    severity = models.CharField(max_length=30, blank=True)
    severity_rank = models.SmallIntegerField(default=OTHER_SEVERITY_RANK)
    exception = models.BooleanField(default=False)
    ritm = models.CharField("RITM number", max_length=100, blank=True)
    slo_date = models.DateTimeField(null=True, blank=True)
    slo_sort = models.DateTimeField(default=FAR_FUTURE)  # slo_date without NULLs, for stable paging
    last_scan = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=12, choices=STATUS_CHOICES, default=OPEN)
    first_seen = models.DateTimeField()
    remediated_at = models.DateTimeField(null=True, blank=True)
    remediated_import = models.ForeignKey(
        ImportRun, null=True, blank=True, on_delete=models.SET_NULL, db_index=False, related_name="remediated_vulns"
    )
    reopened_at = models.DateTimeField(null=True, blank=True)
    archived_at = models.DateTimeField(null=True, blank=True)
    fingerprint = models.UUIDField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(default=timezone.now)

    objects = VulnerabilityQuerySet.as_manager()

    class Meta:
        indexes = [
            models.Index(fields=["owner_app_id", "status", "severity_rank", "slo_sort", "id"], name="vuln_owner_browse"),
            models.Index(fields=["cloud_account", "status", "severity_rank", "slo_sort", "id"], name="vuln_account_browse"),
            models.Index(fields=["asset_ref"], condition=Q(status="open"), name="vuln_open_asset"),
            models.Index(fields=["cve_ref", "status"], name="vuln_cve_status"),
            models.Index(
                fields=["remediated_import"], condition=Q(remediated_import__isnull=False), name="vuln_remediated_import"
            ),
            # Only alerts handed to a team are in these, so they stay small.
            models.Index(
                fields=["resolver_team", "status", "severity_rank", "slo_sort", "id"],
                condition=Q(resolver_team__isnull=False), name="vuln_team_browse",
            ),
            models.Index(fields=["owner_app_id", "status"], condition=Q(resolver_team__isnull=False), name="vuln_owner_routed"),
            models.Index(fields=["disposition"], condition=Q(disposition__isnull=False), name="vuln_disposition"),
            models.Index(fields=["routing_rule", "status"], condition=Q(routing_rule__isnull=False), name="vuln_routing_rule"),
        ]

    def __str__(self):
        return self.alert_id

    @property
    def label(self):
        """How the alert is named in the reassignment history."""
        return " · ".join(v for v in (self.cve, self.package, self.asset_id, self.alert_id) if v)

    def _detail(self, relation, field):
        return getattr(relation, field, "") if relation is not None else ""

    @property
    def account_number(self):
        return self.cloud_account.account_id

    @property
    def account_name(self):
        return self.cloud_account.account_name

    @property
    def provider(self):
        return self.cloud_account.provider

    @property
    def asset_id(self):
        return self._detail(self.asset_ref, "asset_id")

    @property
    def cve(self):
        return self._detail(self.cve_ref, "cve")

    @property
    def cve_description(self):
        return self._detail(self.cve_ref, "description")

    @property
    def cve_link(self):
        return self._detail(self.cve_ref, "link")

    @property
    def package(self):
        return self._detail(self.package_ref, "package")

    @property
    def current_version(self):
        return self._detail(self.package_ref, "current_version")

    @property
    def recommended_version(self):
        return self._detail(self.package_ref, "recommended_version")

    @property
    def image(self):
        return self._detail(self.context, "image")

    @property
    def instance(self):
        return self._detail(self.context, "instance")

    @property
    def cluster(self):
        return self._detail(self.context, "cluster")

    @property
    def namespace(self):
        return self._detail(self.context, "namespace")

    @property
    def seen_scan(self):
        """An unchanged alert keeps its old last_scan; its asset holds the newest scan that still included it."""
        asset_scan = self.asset_ref.last_scan if self.asset_ref_id else None
        if self.status == self.OPEN and asset_scan and (not self.last_scan or asset_scan > self.last_scan):
            return asset_scan
        return self.last_scan

    @property
    def is_open(self):
        return self.status == self.OPEN

    @property
    def cve_url(self):
        link = safe_web_url(self.cve_link)
        if link:
            return link
        if self.cve.upper().startswith("CVE-"):
            return f"https://nvd.nist.gov/vuln/detail/{self.cve}"
        return ""

    @property
    def days_open(self):
        end = self.remediated_at if self.status == self.REMEDIATED and self.remediated_at else timezone.now()
        return max((end - self.first_seen).days, 0)

    @property
    def slo_overdue(self):
        return self.is_open and self.slo_date is not None and self.slo_date < timezone.now()

    def display_status(self, not_seen_cutoff):
        if self.status == self.REMEDIATED:
            return "Remediated"
        if self.disposition_id:
            return self.disposition.get_kind_display()
        seen = self.seen_scan
        if seen and seen < not_seen_cutoff:
            return "Not seen"
        if self.reopened_at:
            return "Reopened"
        return "Open"


class AlertSummary(models.Model):
    """Precomputed counts, so pages never count millions of alerts. owner_app_id is blank when unassigned."""

    owner_app_id = models.CharField(max_length=100, blank=True)
    cloud_account = models.ForeignKey(
        CloudAccount, on_delete=models.DO_NOTHING, db_constraint=False, related_name="summaries"
    )
    provider = models.CharField(max_length=30, blank=True)
    environment = models.CharField(max_length=100, blank=True)
    severity = models.CharField(max_length=30, blank=True)
    exception = models.BooleanField(default=False)
    handed_over = models.BooleanField(default=False)  # a resolver team handles these, not the application team
    status = models.CharField(max_length=20)  # open, remediated, or an approved disposition kind (not counted)
    total = models.BigIntegerField(default=0)
    tagged = models.BigIntegerField(default=0)
    past_slo = models.BigIntegerField(default=0)
    untagged_past_slo = models.BigIntegerField(default=0)
    not_seen = models.BigIntegerField(default=0)
    reopened = models.BigIntegerField(default=0)
    recent_remediated = models.BigIntegerField(default=0)
    fix_seconds = models.BigIntegerField(default=0)
    fix_count = models.BigIntegerField(default=0)

    class Meta:
        indexes = [models.Index(fields=["owner_app_id", "status"], name="summary_owner")]


class Job(models.Model):
    """Background work run by the worker service: imports, summaries, large assignments and bulk emails."""

    QUEUED, RUNNING, DONE, FAILED = "queued", "running", "done", "failed"
    STATUS_CHOICES = [(QUEUED, "Queued"), (RUNNING, "Running"), (DONE, "Done"), (FAILED, "Failed")]

    kind = models.CharField(max_length=20)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default=QUEUED)
    payload = models.JSONField(default=dict, blank=True)
    message = models.TextField(blank=True)
    attempts = models.PositiveSmallIntegerField(default=0)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["id"]
        indexes = [models.Index(fields=["status", "id"], name="job_queue")]


CONTAINERS, SERVERS = "containers", "servers"
MODULE_CHOICES = [(CONTAINERS, "Containers"), (SERVERS, "Servers")]


class FollowUp(models.Model):
    """One notification cycle for an application or a resolver team: support first, then escalation to the owner (or
    the team's escalation contact) if needed.

    Container and server vulnerabilities each have their own follow-up. A team's follow-up has no application and a
    blank app_id.
    """

    WAITING, RESPONDED, ESCALATED, CLOSED = "waiting", "responded", "escalated", "closed"
    STATUS_CHOICES = [
        (WAITING, "Awaiting response"), (RESPONDED, "Responded"), (ESCALATED, "Escalated"), (CLOSED, "Closed"),
    ]

    application = models.ForeignKey(
        Application, null=True, blank=True, on_delete=models.SET_NULL, related_name="follow_ups"
    )
    team = models.ForeignKey(ResolverTeam, null=True, blank=True, on_delete=models.SET_NULL, related_name="follow_ups")
    app_id = models.CharField(max_length=100, db_index=True, blank=True)
    module = models.CharField(max_length=10, choices=MODULE_CHOICES, default=CONTAINERS, db_default=CONTAINERS)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default=WAITING, db_index=True)
    opened_at = models.DateTimeField(default=timezone.now)
    opened_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    waiting_since = models.DateTimeField(default=timezone.now, help_text="Reminders do not reset this.")
    first_vuln_count = models.PositiveIntegerField(default=0)
    reminder_count = models.PositiveIntegerField(default=0)
    escalated_at = models.DateTimeField(null=True, blank=True)
    escalated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    closed_at = models.DateTimeField(null=True, blank=True)
    closed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["-opened_at", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["application", "module"], condition=~Q(status="closed"), name="one_open_follow_up_per_module"
            ),
            models.UniqueConstraint(
                fields=["team", "module"], condition=~Q(status="closed"), name="one_open_team_follow_up_per_module"
            ),
        ]

    def __str__(self):
        return f"Follow-up #{self.pk} ({self.app_id or self.team})"

    @property
    def party(self):
        """The application or resolver team this follow-up is for."""
        return self.team if self.team_id else self.application

    @property
    def is_open(self):
        return self.status != self.CLOSED

    @property
    def is_waiting(self):
        return self.status in (self.WAITING, self.ESCALATED)

    def is_overdue(self, cutoff):
        return self.is_waiting and self.waiting_since < cutoff

    @property
    def is_servers(self):
        return self.module == SERVERS


class Notification(models.Model):
    SENT, FAILED = "sent", "failed"
    STATUS_CHOICES = [(SENT, "Sent"), (FAILED, "Failed")]
    DIRECT, SUPPORT, REMINDER, ESCALATION = "direct", "support", "reminder", "escalation"
    KIND_CHOICES = [
        (DIRECT, "Direct"), (SUPPORT, "To support"), (REMINDER, "Reminder"), (ESCALATION, "Escalation"),
    ]

    app_id = models.CharField(max_length=100, db_index=True, blank=True)  # blank for a resolver team's email
    application = models.ForeignKey(Application, null=True, blank=True, on_delete=models.SET_NULL)
    team = models.ForeignKey(ResolverTeam, null=True, blank=True, on_delete=models.SET_NULL, related_name="notifications")
    module = models.CharField(max_length=10, choices=MODULE_CHOICES, default=CONTAINERS, db_default=CONTAINERS)
    sent_at = models.DateTimeField(auto_now_add=True)
    sent_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    follow_up = models.ForeignKey(
        FollowUp, null=True, blank=True, on_delete=models.SET_NULL, related_name="notifications"
    )
    kind = models.CharField(max_length=10, choices=KIND_CHOICES, default=DIRECT)
    recipients = models.TextField(blank=True)
    cc = models.TextField(blank=True)
    subject = models.CharField(max_length=255, blank=True)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES)
    error = models.TextField(blank=True)
    vuln_count = models.PositiveIntegerField(default=0)
    past_slo_count = models.PositiveIntegerField(default=0)
    attachment = models.CharField(max_length=60, blank=True, default="", db_default="")  # e.g. "CSV 0.9 MB"

    class Meta:
        ordering = ["-sent_at"]


class SendBatch(models.Model):
    """A bulk send from the Applications page. The worker sends its items one by one, so progress is visible and a
    restart carries on where it stopped instead of emailing teams twice."""

    QUEUED, RUNNING, PAUSED, DONE = "queued", "running", "paused", "done"
    STATUS_CHOICES = [(QUEUED, "Waiting to start"), (RUNNING, "Sending"), (PAUSED, "Paused"), (DONE, "Done")]
    BULK, SINGLE, ESCALATION = "bulk", "single", "escalation"
    SOURCE_CHOICES = [(BULK, "Bulk send"), (SINGLE, "Single send"), (ESCALATION, "Escalation")]

    source = models.CharField(max_length=10, choices=SOURCE_CHOICES, default=BULK, db_default=BULK)
    follow_up = models.ForeignKey(  # the follow-up an escalation is for
        "FollowUp", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    module = models.CharField(max_length=10, choices=MODULE_CHOICES)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default=QUEUED)
    remark = models.TextField(blank=True)
    include = models.BooleanField(default=False)  # show the remark in the email
    total = models.PositiveIntegerField(default=0)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-id"]


class SendItem(models.Model):
    """One application (or resolver team) in a send batch: the checklist row on the batch page."""

    WAITING, SENDING, SENT, FAILED, SKIPPED, CHECK, CANCELLED = (
        "waiting", "sending", "sent", "failed", "skipped", "check", "cancelled"
    )
    STATUS_CHOICES = [
        (WAITING, "Waiting"), (SENDING, "Sending"), (SENT, "Sent"), (FAILED, "Failed"), (SKIPPED, "Skipped"),
        (CHECK, "Check"), (CANCELLED, "Cancelled"),
    ]
    FINISHED = (SENT, FAILED, SKIPPED, CHECK, CANCELLED)

    batch = models.ForeignKey(SendBatch, on_delete=models.CASCADE, related_name="items")
    position = models.PositiveIntegerField()
    app_id = models.CharField(max_length=100, blank=True)  # blank when the row is for a resolver team
    team = models.ForeignKey(ResolverTeam, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default=WAITING)
    kind = models.CharField(max_length=10, choices=Notification.KIND_CHOICES, blank=True)
    recipients = models.TextField(blank=True)
    vuln_count = models.PositiveIntegerField(default=0)
    attachment = models.CharField(max_length=60, blank=True)
    note = models.TextField(blank=True)  # why it failed, was skipped, or needs checking
    notification = models.ForeignKey(Notification, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["position"]
        constraints = [models.UniqueConstraint(fields=["batch", "app_id"], name="one_item_per_app_per_batch")]
        indexes = [models.Index(fields=["batch", "status", "position"], name="send_item_queue")]


class FollowUpEvent(models.Model):
    SENT, REMINDER, ESCALATED, RESPONSE, REMARK, CLOSED = "sent", "reminder", "escalated", "response", "remark", "closed"
    KIND_CHOICES = [
        (SENT, "Sent to support"), (REMINDER, "Reminder sent"), (ESCALATED, "Escalated to owner"),
        (RESPONSE, "Response recorded"), (REMARK, "Remark"), (CLOSED, "Closed"),
    ]

    follow_up = models.ForeignKey(FollowUp, on_delete=models.CASCADE, related_name="events")
    kind = models.CharField(max_length=10, choices=KIND_CHOICES)
    created_at = models.DateTimeField(auto_now_add=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    remark = models.TextField(blank=True)
    include_in_email = models.BooleanField(default=False)
    notification = models.ForeignKey(Notification, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    responder = models.CharField(max_length=200, blank=True)
    responded_on = models.DateField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]


class LegacyUpload(models.Model):
    """Uploads recorded before import runs existed (kept for history only)."""

    filename = models.CharField(max_length=255)
    uploaded_at = models.DateTimeField()
    uploaded_by = models.CharField(max_length=255, blank=True)
    rows = models.PositiveIntegerField(default=0)
    note = models.TextField(blank=True)

    class Meta:
        ordering = ["-uploaded_at"]


class ContactImport(models.Model):
    """One uploaded contacts file. Nothing reaches Application until the preview is applied."""

    PREVIEW, APPLIED = "preview", "applied"

    filename = models.CharField(max_length=255)
    status = models.CharField(max_length=10, default=PREVIEW)
    new_count = models.PositiveIntegerField(default=0)
    updated_count = models.PositiveIntegerField(default=0)
    unchanged_count = models.PositiveIntegerField(default=0)
    rejected_count = models.PositiveIntegerField(default=0)
    duplicate_count = models.PositiveIntegerField(default=0)
    not_in_scans_count = models.PositiveIntegerField(default=0)
    team_email_removed_count = models.PositiveIntegerField(default=0)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    applied_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    applied_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    @property
    def is_preview(self):
        return self.status == self.PREVIEW

    @property
    def change_count(self):
        return self.new_count + self.updated_count


class ContactImportRow(models.Model):
    NEW, UPDATED, UNCHANGED, REJECTED = "new", "updated", "unchanged", "rejected"

    contact_import = models.ForeignKey(ContactImport, on_delete=models.CASCADE, related_name="rows")
    row_number = models.PositiveIntegerField()
    app_id = models.CharField(max_length=100, blank=True)
    action = models.CharField(max_length=10)
    changes = models.JSONField(default=dict, blank=True)  # {field: [old, new]}
    cells = models.JSONField(default=dict, blank=True)  # the original cells, kept for rejected rows
    reason = models.TextField(blank=True)
    not_in_scans = models.BooleanField(default=False)

    class Meta:
        ordering = ["row_number", "id"]
        indexes = [models.Index(fields=["contact_import", "action", "row_number"], name="contact_row_browse")]

    def change_list(self):
        return [(CONTACT_LABELS[key], *self.changes[key]) for key in CONTACT_FIELDS if key in self.changes]
