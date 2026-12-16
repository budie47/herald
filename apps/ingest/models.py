from django.conf import settings
from django.db import models


class ImportKind(models.TextChoices):
    CMDB = "cmdb", "CMDB servers"
    SALUS = "salus", "Salus cloud findings"
    QUALYS = "qualys", "Qualys server findings"


class ImportStatus(models.TextChoices):
    QUEUED = "queued", "Waiting to be read"
    READING = "reading", "Reading"
    PREVIEW = "preview", "Ready for review"
    APPLYING = "applying", "Applying"
    APPLIED = "applied", "Applied"
    DISCARDED = "discarded", "Discarded"
    FAILED = "failed", "Failed"


OPEN_STATUSES = {ImportStatus.QUEUED, ImportStatus.READING, ImportStatus.PREVIEW, ImportStatus.APPLYING}
BUSY_STATUSES = {ImportStatus.QUEUED, ImportStatus.READING, ImportStatus.APPLYING}


class ImportRun(models.Model):
    """One uploaded file: read into a preview, then applied or discarded. Nothing goes live before Apply."""

    kind = models.CharField(max_length=20, choices=ImportKind.choices)
    status = models.CharField(max_length=20, choices=ImportStatus.choices, default=ImportStatus.QUEUED)
    file = models.FileField(upload_to="imports/%Y/%m/", blank=True)
    original_name = models.CharField(max_length=255)
    size = models.PositiveBigIntegerField(default=0)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    read_at = models.DateTimeField(null=True, blank=True)
    applied_at = models.DateTimeField(null=True, blank=True)
    finished_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    # The latest applied import of this kind when the preview was made. Apply is refused if another one was
    # applied since, because the preview would be out of date.
    based_on = models.ForeignKey("self", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    header_row = models.PositiveIntegerField(null=True, blank=True)
    row_count = models.PositiveIntegerField(default=0)
    summary = models.JSONField(default=dict, blank=True)
    error = models.TextField(blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [models.Index(fields=["kind", "status"])]

    def __str__(self):
        return f"{self.get_kind_display()} import {self.pk} ({self.original_name})"

    @property
    def is_open(self):
        return self.status in OPEN_STATUSES

    @property
    def is_busy(self):
        return self.status in BUSY_STATUSES


class RowAction(models.TextChoices):
    NEW = "new", "New"
    UPDATED = "updated", "Updated"
    REOPENED = "reopened", "Reopened"
    REMEDIATED = "remediated", "Remediated"
    UNCHANGED = "unchanged", "Unchanged"
    SKIPPED = "skipped", "Older than Herald's"
    REJECTED = "rejected", "Rejected"


class StagedRow(models.Model):
    """What one row of the file will do. Read by the preview, then by Apply."""

    run = models.ForeignKey(ImportRun, on_delete=models.CASCADE, related_name="rows")
    row_number = models.PositiveIntegerField()
    action = models.CharField(max_length=20, choices=RowAction.choices)
    key = models.CharField(max_length=255, blank=True)
    data = models.JSONField(default=dict)
    changes = models.JSONField(default=dict, blank=True)
    reason = models.TextField(blank=True)

    class Meta:
        ordering = ["row_number"]
        indexes = [
            models.Index(fields=["run", "action", "row_number"]),
            models.Index(fields=["run", "key"]),
        ]

    def __str__(self):
        return f"Row {self.row_number}: {self.action}"


class StagedRecord(models.Model):
    """Reference data an import collects once rather than on every row: vulnerabilities, applications, accounts."""

    run = models.ForeignKey(ImportRun, on_delete=models.CASCADE, related_name="records")
    kind = models.CharField(max_length=20)
    key = models.CharField(max_length=255)
    data = models.JSONField(default=dict)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["run", "kind", "key"], name="staged_record_unique")]

    def __str__(self):
        return f"{self.kind} {self.key}"
