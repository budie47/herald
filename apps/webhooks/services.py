"""Webhooks: managing them in Settings, raising events, and delivering them from the worker.

Each delivery is a POST of JSON:

    {"id": "<event id>", "event": "ownership.changed", "created_at": "2026-12-16T09:00:00Z", "data": {...}}

with headers `X-Herald-Event`, `X-Herald-Delivery` (the event id, the same on every retry),
`X-Herald-Timestamp` (Unix seconds) and `X-Herald-Signature: sha256=<hex>`, the HMAC-SHA256 of
`<timestamp>.<body>` with the webhook's secret. A 2xx answer within 10 seconds counts as delivered; anything else
(redirects included) is retried after 1, 5 and 30 minutes, then 2 and 12 hours, then marked failed.
"""

import hashlib
import hmac
import json
import logging
import secrets
import time
import urllib.error
import urllib.request
import uuid
from datetime import timedelta
from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from apps.core import audit
from apps.core.crypto import decrypt, encrypt

from .models import PING, Delivery, DeliveryStatus, Webhook

log = logging.getLogger(__name__)

SECRET_PREFIX = "whsec"  # noqa: S105 (not a secret: marks Herald webhook secrets)
TIMEOUT_SECONDS = 10
RETRY_DELAYS = [
    timedelta(minutes=1),
    timedelta(minutes=5),
    timedelta(minutes=30),
    timedelta(hours=2),
    timedelta(hours=12),
]
MAX_ATTEMPTS = len(RETRY_DELAYS) + 1
KEEP_DELIVERIES = timedelta(days=30)
# A delivery left "sending" this long (the worker stopped mid-way) may be claimed again.
STUCK_AFTER = timedelta(minutes=5)
FIELDS = ["name", "url", "events", "is_active"]


def new_secret():
    return f"{SECRET_PREFIX}_{secrets.token_urlsafe(32)}"


def check_url(url):
    """https:// (or http:// when allowed) with a host name; single-label internal hosts are fine."""
    try:
        parts = urlsplit(url)
        port = parts.port  # raises ValueError for a port that isn't a number
    except ValueError as exc:
        raise ValidationError({"url": "Enter a valid URL."}) from exc
    allowed = {"https", "http"} if settings.HERALD_WEBHOOK_ALLOW_HTTP else {"https"}
    if parts.scheme not in allowed:
        raise ValidationError({"url": "The URL must start with https://."})
    if not parts.hostname or any(ch.isspace() for ch in url) or (port is not None and not 0 < port < 65536):
        raise ValidationError({"url": "Enter a valid URL."})
    if parts.username or parts.password:
        raise ValidationError(
            {"url": "Put no user name or password in the URL; receivers check the signature."}
        )


# Settings ---------------------------------------------------------------------------------------------------------


@transaction.atomic
def create_webhook(*, actor, name, url, events, is_active=True, request=None):
    """Returns (webhook, secret). Show the secret once; it is stored encrypted, never shown again."""
    check_url(url)
    secret = new_secret()
    webhook = Webhook(
        name=name,
        url=url,
        events=sorted(events),
        is_active=is_active,
        secret_encrypted=encrypt(secret),
        created_by=actor,
    )
    webhook.full_clean()
    webhook.save()
    audit.record(
        "webhook.created", actor=actor, target=webhook, request=request, url=url, events=webhook.events
    )
    return webhook, secret


@transaction.atomic
def update_webhook(*, actor, webhook, request=None, **fields):
    if "url" in fields:
        check_url(fields["url"])
    if "events" in fields:
        fields["events"] = sorted(fields["events"])
    changes = {}
    for name in FIELDS:
        if name in fields and getattr(webhook, name) != fields[name]:
            changes[name] = [getattr(webhook, name), fields[name]]
            setattr(webhook, name, fields[name])
    if changes:
        webhook.full_clean()
        webhook.save()
        audit.record("webhook.updated", actor=actor, target=webhook, request=request, changes=changes)
    return webhook


@transaction.atomic
def rotate_secret(*, actor, webhook, request=None):
    """A new secret takes effect at once, retries included. Returns it, to show once."""
    secret = new_secret()
    webhook.secret_encrypted = encrypt(secret)
    webhook.save(update_fields=["secret_encrypted", "updated_at"])
    audit.record("webhook.secret_rotated", actor=actor, target=webhook, request=request)
    return secret


@transaction.atomic
def delete_webhook(*, actor, webhook, request=None):
    audit.record("webhook.deleted", actor=actor, target=webhook, request=request, url=webhook.url)
    webhook.delete()


@transaction.atomic
def send_test(*, actor, webhook, request=None):
    delivery = _queue(webhook, PING, {"message": "Test from Herald", "webhook": webhook.name})
    audit.record("webhook.test_sent", actor=actor, target=webhook, request=request)
    return delivery


@transaction.atomic
def redeliver(*, actor, delivery, request=None):
    """Send a delivery again now, as the same event (same id), whatever its status."""
    delivery = Delivery.objects.select_for_update().get(pk=delivery.pk)
    delivery.status = DeliveryStatus.PENDING
    delivery.next_attempt_at = timezone.now()
    delivery.save(update_fields=["status", "next_attempt_at"])
    audit.record(
        "webhook.redelivered", actor=actor, target=delivery.webhook, request=request, delivery=delivery.pk
    )
    transaction.on_commit(lambda: _defer(delivery.pk))
    return delivery


# Raising events ---------------------------------------------------------------------------------------------------


def emit(event, data):
    """Queue `event` for every active webhook that subscribes to it. Sent once the current transaction commits,
    so an event is never sent for a change that was rolled back."""
    webhooks = Webhook.objects.filter(is_active=True, events__contains=[event])
    return [_queue(webhook, event, data) for webhook in webhooks]


def _queue(webhook, event, data):
    event_id = uuid.uuid4()
    payload = {
        "id": str(event_id),
        "event": event,
        "created_at": timezone.now().isoformat().replace("+00:00", "Z"),
        "data": data,
    }
    delivery = Delivery.objects.create(
        webhook=webhook, event=event, event_id=event_id, payload=payload, next_attempt_at=timezone.now()
    )
    transaction.on_commit(lambda: _defer(delivery.pk))
    return delivery


def _defer(delivery_id, at=None):
    from .tasks import deliver_webhook

    task = deliver_webhook.configure(schedule_at=at) if at else deliver_webhook
    task.defer(delivery_id=delivery_id)


# Delivering (worker) ----------------------------------------------------------------------------------------------


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect is a failure: following it could send the signed payload somewhere nobody configured."""

    def redirect_request(self, *args, **kwargs):
        return None


def sign(secret, timestamp, body):
    return hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()


def post(url, body, headers):
    """POST and return the HTTP status. Raises OSError (URLError) when nothing answers."""
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310 (scheme checked)
    opener = urllib.request.build_opener(_NoRedirects)
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code


def _claim(delivery_id):
    now = timezone.now()
    claimable = Q(status=DeliveryStatus.PENDING, next_attempt_at__lte=now) | Q(
        status=DeliveryStatus.SENDING, last_attempt_at__lt=now - STUCK_AFTER
    )
    claimed = Delivery.objects.filter(claimable, pk=delivery_id).update(
        status=DeliveryStatus.SENDING, last_attempt_at=now
    )
    return Delivery.objects.select_related("webhook").get(pk=delivery_id) if claimed else None


def deliver(delivery_id):
    """Worker: make one attempt. Returns the delivery, or None if it wasn't due (already sent, or not yet)."""
    delivery = _claim(delivery_id)
    if delivery is None:
        return None
    webhook = delivery.webhook
    body = json.dumps(delivery.payload, separators=(",", ":")).encode()
    timestamp = str(int(time.time()))
    status, error = None, ""
    try:
        secret = decrypt(webhook.secret_encrypted)
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Herald-Webhooks/1",
            "X-Herald-Event": delivery.event,
            "X-Herald-Delivery": str(delivery.event_id),
            "X-Herald-Timestamp": timestamp,
            "X-Herald-Signature": f"sha256={sign(secret, timestamp, body)}",
        }
        status = post(webhook.url, body, headers)
        if not 200 <= status < 300:
            error = f"The receiver answered HTTP {status}."
    except Exception as exc:  # Any failure is recorded on the delivery and retried.
        error = f"{type(exc).__name__}: {exc}"[:500]

    delivery.attempts += 1
    delivery.response_status = status
    delivery.error = error
    fields = ["attempts", "response_status", "error", "status", "next_attempt_at", "delivered_at"]
    if not error:
        delivery.status, delivery.delivered_at, delivery.next_attempt_at = (
            DeliveryStatus.DELIVERED,
            timezone.now(),
            None,
        )
    elif delivery.attempts < MAX_ATTEMPTS:
        delivery.status = DeliveryStatus.PENDING
        delivery.next_attempt_at = timezone.now() + RETRY_DELAYS[delivery.attempts - 1]
        _defer(delivery.pk, at=delivery.next_attempt_at)
    else:
        delivery.status, delivery.next_attempt_at = DeliveryStatus.FAILED, None
        audit.record(
            "webhook.delivery_failed",
            target=webhook,
            actor_label="Herald worker",
            delivery=delivery.pk,
            event=delivery.event,
            error=error,
        )
    delivery.save(update_fields=fields)
    if error:
        log.warning(
            "Webhook %s delivery %s attempt %s failed: %s", webhook.pk, delivery.pk, delivery.attempts, error
        )
    return delivery


def prune():
    """Delete deliveries older than 30 days. Returns how many."""
    return Delivery.objects.filter(created_at__lt=timezone.now() - KEEP_DELIVERIES).delete()[0]
