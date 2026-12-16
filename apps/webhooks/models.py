"""Outbound webhooks: Herald tells other systems (for example the End of Life application) that something changed.

Events are thin: they say what changed and carry the IDs; the receiver reads the details from the API.
"""

import uuid

from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.db import models


class Event(models.TextChoices):
    IMPORT_APPLIED = "import.applied", "An import was applied (CMDB, Salus or Qualys)"
    APPLICATION_CHANGED = (
        "application.changed",
        "An application was created, edited or deleted, or its contacts changed",
    )
    OWNERSHIP_CHANGED = (
        "ownership.changed",
        "Someone gave a server or cloud account an App ID, matched a Qualys host, or handed findings to a team",
    )
    DISPOSITION_CHANGED = (
        "disposition.changed",
        "A false positive or risk acceptance was approved, rejected, renewed, revoked or expired",
    )


# Sent by "Send test" whatever the webhook subscribes to.
PING = "ping"


class Webhook(models.Model):
    name = models.CharField(max_length=100, help_text="Who receives it, for example 'EoL application'.")
    url = models.CharField("URL", max_length=500)
    # Encrypted (apps.core.crypto): Herald needs the secret itself to sign each delivery.
    secret_encrypted = models.TextField()
    events = ArrayField(models.CharField(max_length=40, choices=Event.choices), default=list)
    is_active = models.BooleanField("active", default=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class DeliveryStatus(models.TextChoices):
    PENDING = "pending", "Waiting"
    SENDING = "sending", "Sending"
    DELIVERED = "delivered", "Delivered"
    FAILED = "failed", "Failed"


class Delivery(models.Model):
    """One event sent to one webhook, with its attempts. Retried with growing delays until delivered or failed."""

    webhook = models.ForeignKey(Webhook, on_delete=models.CASCADE, related_name="deliveries")
    event = models.CharField(max_length=40)
    event_id = models.UUIDField(
        default=uuid.uuid4, help_text="Same for every attempt; receivers dedupe on it."
    )
    payload = models.JSONField()
    status = models.CharField(max_length=10, choices=DeliveryStatus.choices, default=DeliveryStatus.PENDING)
    attempts = models.PositiveSmallIntegerField(default=0)
    next_attempt_at = models.DateTimeField(null=True, blank=True)
    last_attempt_at = models.DateTimeField(null=True, blank=True)
    response_status = models.PositiveSmallIntegerField(null=True, blank=True)
    error = models.CharField(max_length=500, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    delivered_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        verbose_name_plural = "deliveries"
        indexes = [
            models.Index(fields=["webhook", "-created_at"], name="delivery_webhook_recent"),
            models.Index(fields=["created_at"], name="delivery_created"),
        ]

    def __str__(self):
        return f"{self.event} to {self.webhook_id and self.webhook.name} ({self.status})"
