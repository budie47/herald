"""Emails to application teams about their open findings, and the follow-up that tracks each conversation.

A follow-up opens when the first email for an application and source (cloud or server) is sent. While it is open,
further emails are reminders. Staff record the team's responses and can escalate to the application owner. Every email
is a `Notification` row in a `SendBatch`, sent by the worker at Settings > Email > emails per minute; a send from an
application's page is a batch of one, so all email goes through the same queue and limit.
"""

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.utils import timezone

from apps.applications.models import Application


class Source(models.TextChoices):
    CLOUD = "cloud", "Cloud findings"
    SERVER = "server", "Server findings"


class FollowUpStatus(models.TextChoices):
    WAITING = "waiting", "Waiting for the team"
    RESPONDED = "responded", "Team responded"
    ESCALATED = "escalated", "Escalated to the owner"
    CLOSED = "closed", "Closed"


OPEN_STATUSES = [FollowUpStatus.WAITING, FollowUpStatus.RESPONDED, FollowUpStatus.ESCALATED]


class FollowUp(models.Model):
    """One conversation with an application's team, or with a resolver team (Phase 8).

    A deleted team's follow-ups are closed first and kept, with the team's name, as history."""

    application = models.ForeignKey(
        Application, null=True, blank=True, on_delete=models.CASCADE, related_name="follow_ups"
    )
    team = models.ForeignKey(
        "teams.ResolverTeam", null=True, blank=True, on_delete=models.SET_NULL, related_name="follow_ups"
    )
    team_name = models.CharField(max_length=100, blank=True)
    source = models.CharField(max_length=10, choices=Source.choices)
    status = models.CharField(max_length=12, choices=FollowUpStatus.choices, default=FollowUpStatus.WAITING)
    opened_at = models.DateTimeField(default=timezone.now)
    opened_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    waiting_since = models.DateTimeField(
        default=timezone.now, help_text="When Herald last asked and got no answer."
    )
    reminders = models.PositiveIntegerField(default=0)
    first_open = models.PositiveIntegerField(default=0, help_text="Open findings in the first email.")
    last_open = models.PositiveIntegerField(default=0, help_text="Open findings in the latest email.")
    last_sent_at = models.DateTimeField(null=True)
    escalated_at = models.DateTimeField(null=True)
    escalated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    closed_at = models.DateTimeField(null=True)
    closed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["-opened_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["application", "source"],
                condition=~Q(status="closed"),
                name="followup_one_open_per_app_source",
            ),
            models.UniqueConstraint(
                fields=["team", "source"],
                condition=~Q(status="closed"),
                name="followup_one_open_per_team_source",
            ),
            models.CheckConstraint(
                condition=Q(application__isnull=True) | Q(team__isnull=True, team_name=""),
                name="followup_app_or_team",
            ),
        ]
        indexes = [models.Index(fields=["status", "waiting_since"])]

    def __str__(self):
        return f"{self.label} {self.get_source_display()} follow-up ({self.get_status_display()})"

    @property
    def is_team(self):
        return bool(self.team_name)

    @property
    def target(self):
        """The application or resolver team this conversation is with (None once the team is deleted)."""
        return self.team if self.is_team else self.application

    @property
    def label(self):
        return self.team_name or self.application.app_id

    @property
    def is_open(self):
        return self.status != FollowUpStatus.CLOSED

    @property
    def days_waiting(self):
        return (timezone.now() - self.waiting_since).days

    def is_overdue(self, days):
        return self.status in (FollowUpStatus.WAITING, FollowUpStatus.ESCALATED) and self.days_waiting >= days


class EventKind(models.TextChoices):
    SENT = "sent", "Notified"
    REMINDER = "reminder", "Reminder sent"
    ESCALATED = "escalated", "Escalated to the owner"
    RESPONSE = "response", "Team responded"
    REMARK = "remark", "Remark"
    CLOSED = "closed", "Closed"


class FollowUpEvent(models.Model):
    follow_up = models.ForeignKey(FollowUp, on_delete=models.CASCADE, related_name="events")
    kind = models.CharField(max_length=12, choices=EventKind.choices)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    text = models.TextField(blank=True)
    in_email = models.BooleanField(default=False, help_text="The text was included in the email.")
    responder = models.CharField(max_length=200, blank=True)
    responded_on = models.DateField(null=True, blank=True)
    notification = models.ForeignKey(
        "Notification", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at", "id"]

    def __str__(self):
        return f"{self.get_kind_display()} {self.created_at:%Y-%m-%d}"


class BatchStatus(models.TextChoices):
    QUEUED = "queued", "Queued"
    RUNNING = "running", "Sending"
    PAUSED = "paused", "Paused"
    DONE = "done", "Done"
    CANCELLED = "cancelled", "Cancelled"


class SendBatch(models.Model):
    source = models.CharField(max_length=10, choices=Source.choices)
    remark = models.TextField(blank=True, help_text="Added to every email in the batch.")
    description = models.CharField(max_length=255, blank=True, help_text="Which applications were chosen.")
    status = models.CharField(max_length=10, choices=BatchStatus.choices, default=BatchStatus.QUEUED)
    total = models.PositiveIntegerField(default=0)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"Batch {self.pk} ({self.total} {self.get_source_display().lower()})"

    @property
    def is_active(self):
        return self.status in (BatchStatus.QUEUED, BatchStatus.RUNNING)


class NotificationKind(models.TextChoices):
    NOTICE = "notice", "Notice"
    REMINDER = "reminder", "Reminder"
    ESCALATION = "escalation", "Escalation"


class NotificationStatus(models.TextChoices):
    WAITING = "waiting", "Waiting"
    SENDING = "sending", "Sending"
    SENT = "sent", "Sent"
    FAILED = "failed", "Failed"
    SKIPPED = "skipped", "Not sent"
    CHECK = "check", "Check"


FINISHED = [
    NotificationStatus.SENT,
    NotificationStatus.FAILED,
    NotificationStatus.SKIPPED,
    NotificationStatus.CHECK,
]


class Notification(models.Model):
    """One email to one application's team: queued in a batch, then the record of what was sent (or why not)."""

    batch = models.ForeignKey(SendBatch, on_delete=models.CASCADE, related_name="items")
    position = models.PositiveIntegerField()
    application = models.ForeignKey(
        Application, null=True, on_delete=models.SET_NULL, related_name="notifications"
    )
    app_id = models.CharField(
        "App ID", max_length=64, blank=True, help_text="Kept as text if the application is deleted."
    )
    # Or an email to a resolver team (Phase 8).
    team = models.ForeignKey(
        "teams.ResolverTeam", null=True, blank=True, on_delete=models.SET_NULL, related_name="notifications"
    )
    team_name = models.CharField(max_length=100, blank=True, help_text="Kept as text if the team is deleted.")
    source = models.CharField(max_length=10, choices=Source.choices)
    requested = models.CharField(
        max_length=12,
        choices=NotificationKind.choices,
        default=NotificationKind.NOTICE,
        help_text="Escalation, or a notice (sent as a reminder if a follow-up is already open).",
    )
    kind = models.CharField(max_length=12, choices=NotificationKind.choices, blank=True)
    status = models.CharField(
        max_length=10, choices=NotificationStatus.choices, default=NotificationStatus.WAITING
    )
    reason = models.TextField(blank=True, help_text="Why it was not sent, or the mail server's error.")
    remark = models.TextField(blank=True, help_text="Text from the sender, included in this email.")
    follow_up = models.ForeignKey(
        FollowUp, null=True, blank=True, on_delete=models.SET_NULL, related_name="emails"
    )
    to = models.JSONField(default=list, blank=True)
    cc = models.JSONField(default=list, blank=True)
    bcc = models.JSONField(
        default=list, blank=True, help_text="Settings > Email > copy every notification to."
    )
    subject = models.CharField(max_length=300, blank=True)
    open_count = models.PositiveIntegerField(default=0)
    overdue_count = models.PositiveIntegerField(default=0)
    attachment = models.CharField(
        max_length=60, blank=True, help_text="For example 'CSV 120 KB' or 'Link only'."
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    sent_at = models.DateTimeField(null=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        constraints = [
            models.UniqueConstraint(fields=["batch", "position"], name="notification_batch_position")
        ]
        indexes = [
            models.Index(fields=["batch", "status", "position"]),
            models.Index(fields=["app_id", "-created_at"]),
        ]

    def __str__(self):
        return f"{self.get_kind_display() or self.get_requested_display()} to {self.label} ({self.status})"

    @property
    def label(self):
        return self.team_name or self.app_id
