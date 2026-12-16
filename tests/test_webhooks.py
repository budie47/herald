"""Webhooks: Settings pages, events raised by changes, signed delivery, retries, redelivery and pruning."""

import hashlib
import hmac
import json
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import pytest
from django.urls import reverse
from django.utils import timezone

from apps.applications import services as app_services
from apps.core.crypto import decrypt
from apps.core.models import AuditEvent
from apps.findings import services as finding_services
from apps.findings.models import QualysHost
from apps.inventory import services as server_services
from apps.webhooks import services
from apps.webhooks.models import Delivery, DeliveryStatus, Event, Webhook

from .conftest import make_user, queued, signed_in
from .factories import cmdb_row, import_cmdb, make_account, make_app, make_server

pytestmark = pytest.mark.django_db

ALL_EVENTS = list(Event.values)


def make_webhook(actor=None, events=ALL_EVENTS, url="https://eol.example.com/hooks/herald", **fields):
    return services.create_webhook(actor=actor, name="EoL", url=url, events=events, **fields)


def sent(event):
    return list(Delivery.objects.filter(event=event).order_by("id"))


# Settings pages -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "role, allowed", [("superadmin", True), ("administrator", True), ("operation", False), ("user", False)]
)
def test_who_manages_webhooks(role, allowed):
    client = signed_in(make_user(role))
    webhook, _ = make_webhook()
    expected = 200 if allowed else 403
    assert client.get(reverse("settings:webhooks")).status_code == expected
    assert client.get(reverse("settings:webhook", args=[webhook.pk])).status_code == expected
    assert client.post(reverse("settings:webhook_test", args=[webhook.pk])).status_code == (
        302 if allowed else 403
    )


def test_create_shows_the_secret_once_and_stores_it_encrypted(administrator):
    client = signed_in(administrator)
    response = client.post(
        reverse("settings:webhooks"),
        {
            "name": "EoL",
            "url": "https://eol.example.com/hook",
            "events": ["ownership.changed"],
            "is_active": "on",
        },
    )
    body = response.content.decode()
    secret = body.split('id="new-secret">')[1].split("<")[0]
    webhook = Webhook.objects.get()
    assert secret.startswith("whsec_") and secret not in webhook.secret_encrypted
    assert decrypt(webhook.secret_encrypted) == secret
    assert webhook.events == ["ownership.changed"] and webhook.created_by == administrator
    assert secret not in client.get(reverse("settings:webhook", args=[webhook.pk])).content.decode()
    event = AuditEvent.objects.get(action="webhook.created")
    assert secret not in json.dumps(event.details)


@pytest.mark.parametrize(
    "url, message",
    [
        ("http://eol.example.com/hook", "must start with https://"),
        ("https://user:pw@eol.example.com/hook", "no user name or password"),
        ("ftp://eol.example.com/hook", "must start with https://"),
    ],
)
def test_bad_urls_are_refused(administrator, url, message):
    response = signed_in(administrator).post(
        reverse("settings:webhooks"), {"name": "EoL", "url": url, "events": ["import.applied"]}
    )
    assert response.status_code == 400 and message in response.content.decode()
    assert not Webhook.objects.exists()


def test_http_is_allowed_only_when_switched_on(settings, administrator):
    settings.HERALD_WEBHOOK_ALLOW_HTTP = True
    signed_in(administrator).post(
        reverse("settings:webhooks"),
        {"name": "Local", "url": "http://localhost:9000/hook", "events": ["ping"]},
    )
    assert not Webhook.objects.exists()  # "ping" isn't an event you subscribe to
    signed_in(administrator).post(
        reverse("settings:webhooks"),
        {"name": "Local", "url": "http://localhost:9000/hook", "events": ["import.applied"]},
    )
    assert Webhook.objects.get().url == "http://localhost:9000/hook"


def test_needs_an_event(administrator):
    response = signed_in(administrator).post(
        reverse("settings:webhooks"), {"name": "EoL", "url": "https://eol.example.com/hook"}
    )
    assert response.status_code == 400 and "Choose at least one event" in response.content.decode()


def test_edit_rotate_and_delete(administrator):
    webhook, old = make_webhook(administrator)
    client = signed_in(administrator)
    client.post(
        reverse("settings:webhook", args=[webhook.pk]),
        {"name": "EoL prod", "url": "https://eol.example.com/v2", "events": ["import.applied"]},
    )
    webhook.refresh_from_db()
    assert (webhook.name, webhook.url, webhook.events, webhook.is_active) == (
        "EoL prod",
        "https://eol.example.com/v2",
        ["import.applied"],
        False,
    )
    body = client.post(reverse("settings:webhook_rotate", args=[webhook.pk])).content.decode()
    new = body.split('id="new-secret">')[1].split("<")[0]
    webhook.refresh_from_db()
    assert new != old and decrypt(webhook.secret_encrypted) == new
    assert client.post(reverse("settings:webhook_delete", args=[webhook.pk])).url == reverse(
        "settings:webhooks"
    )
    assert not Webhook.objects.exists()
    actions = set(AuditEvent.objects.values_list("action", flat=True))
    assert {"webhook.created", "webhook.updated", "webhook.secret_rotated", "webhook.deleted"} <= actions


# Raising events -------------------------------------------------------------------------------------------------


def test_events_go_only_to_active_subscribed_webhooks(jobs, django_capture_on_commit_callbacks):
    services.create_webhook(actor=None, name="A", url="https://a.example.com", events=["ownership.changed"])
    services.create_webhook(actor=None, name="B", url="https://b.example.com", events=["import.applied"])
    services.create_webhook(
        actor=None, name="C", url="https://c.example.com", events=["ownership.changed"], is_active=False
    )
    with django_capture_on_commit_callbacks(execute=True):
        deliveries = services.emit("ownership.changed", {"object": "server"})
    assert [d.webhook.name for d in deliveries] == ["A"]
    assert len(queued(jobs, "deliver_webhook")) == 1


def test_nothing_is_queued_for_a_rolled_back_change(jobs, django_capture_on_commit_callbacks):
    make_webhook()
    with django_capture_on_commit_callbacks(execute=False) as callbacks:
        services.emit("import.applied", {})
    assert callbacks and not queued(jobs, "deliver_webhook")


def test_ownership_changes_raise_events(operation):
    make_webhook()
    app = make_app("APP-1")
    account = make_account("111122223333")
    app_services.assign_cloud_account(actor=operation, account=account, app_id="APP-1")
    server = make_server("srv-1")
    server_services.assign_server(actor=operation, server=server, app_id="APP-1")
    host = QualysHost.objects.create(qualys_id="Q1", name="qhost")
    finding_services.match_host(actor=operation, host=host, server_name="srv-1")
    data = [d.payload["data"] for d in sent("ownership.changed")]
    assert data == [
        {
            "object": "cloud_account",
            "provider": "aws",
            "account_id": "111122223333",
            "app_id": [None, "APP-1"],
            "findings_moved": 0,
        },
        {"object": "server", "name": "srv-1", "ci_id": "", "app_id": [None, "APP-1"]},
        {"object": "qualys_host", "qualys_asset_id": "Q1", "name": "qhost", "server": [None, "srv-1"]},
    ]
    assert app.app_id == "APP-1"


def test_application_changes_raise_events(administrator):
    make_webhook()
    app = app_services.create_application(actor=administrator, app_id="APP-9", name="Portal")
    app_services.update_application(actor=administrator, application=app, name="Portal 2")
    contact = app_services.add_contact(
        actor=administrator, application=app, role="support", email="t@example.com"
    )
    app_services.remove_contact(actor=administrator, contact=contact)
    app_services.delete_application(actor=administrator, application=app)
    changes = [
        (d.payload["data"]["app_id"], d.payload["data"]["change"]) for d in sent("application.changed")
    ]
    assert changes == [("APP-9", c) for c in ["created", "updated", "contacts", "contacts", "deleted"]]
    assert sent("application.changed")[1].payload["data"]["fields"] == ["name"]


def test_applied_import_raises_an_event(administrator):
    make_webhook()
    run = import_cmdb([cmdb_row("srv-1")], administrator)
    (delivery,) = sent("import.applied")
    data = delivery.payload["data"]
    assert data["import_id"] == run.pk and data["kind"] == "cmdb" and data["counts"]["new"] == 1
    payload = delivery.payload
    assert payload["event"] == "import.applied" and payload["id"] == str(delivery.event_id)
    assert payload["created_at"].endswith("Z")


# Delivering -----------------------------------------------------------------------------------------------------


def _capture(status=200):
    calls = []

    def fake_post(url, body, headers):
        calls.append((url, body, headers))
        if isinstance(status, Exception):
            raise status
        return status

    return calls, fake_post


def test_delivery_is_signed(administrator):
    webhook, secret = make_webhook(administrator)
    (delivery,) = services.emit("import.applied", {"import_id": 1})
    calls, fake = _capture(204)
    with mock.patch.object(services, "post", fake):
        services.deliver(delivery.pk)
    url, body, headers = calls[0]
    assert url == webhook.url and json.loads(body) == delivery.payload
    assert headers["X-Herald-Event"] == "import.applied"
    assert headers["X-Herald-Delivery"] == str(delivery.event_id)
    expected = hmac.new(secret.encode(), headers["X-Herald-Timestamp"].encode() + b"." + body, hashlib.sha256)
    assert headers["X-Herald-Signature"] == f"sha256={expected.hexdigest()}"
    delivery.refresh_from_db()
    assert (delivery.status, delivery.attempts, delivery.response_status) == (
        DeliveryStatus.DELIVERED,
        1,
        204,
    )
    assert delivery.delivered_at is not None and delivery.next_attempt_at is None


@pytest.mark.parametrize("outcome", [500, 302, OSError("Connection refused")])
def test_failures_are_retried_with_growing_delays_then_fail(jobs, outcome):
    webhook, _ = make_webhook()
    (delivery,) = services.emit("import.applied", {})
    calls, fake = _capture(outcome)
    with mock.patch.object(services, "post", fake):
        for attempt in range(1, services.MAX_ATTEMPTS + 1):
            Delivery.objects.filter(pk=delivery.pk).update(next_attempt_at=timezone.now())
            before = timezone.now()
            services.deliver(delivery.pk)
            delivery.refresh_from_db()
            assert delivery.attempts == attempt and delivery.error
            if attempt < services.MAX_ATTEMPTS:
                assert delivery.status == DeliveryStatus.PENDING
                wait = delivery.next_attempt_at - before
                assert (
                    services.RETRY_DELAYS[attempt - 1]
                    <= wait
                    < services.RETRY_DELAYS[attempt - 1] + timedelta(seconds=5)
                )
    assert delivery.status == DeliveryStatus.FAILED and delivery.next_attempt_at is None
    assert len(calls) == services.MAX_ATTEMPTS
    retries = queued(jobs, "deliver_webhook")
    assert len(retries) == services.MAX_ATTEMPTS - 1 and all(job["scheduled_at"] for job in retries)
    event = AuditEvent.objects.get(action="webhook.delivery_failed")
    assert event.target_id == str(webhook.pk)


def test_only_due_deliveries_are_sent():
    make_webhook()
    (delivery,) = services.emit("import.applied", {})
    calls, fake = _capture()
    with mock.patch.object(services, "post", fake):
        Delivery.objects.filter(pk=delivery.pk).update(next_attempt_at=timezone.now() + timedelta(minutes=1))
        assert services.deliver(delivery.pk) is None
        Delivery.objects.filter(pk=delivery.pk).update(next_attempt_at=timezone.now())
        services.deliver(delivery.pk)
        assert services.deliver(delivery.pk) is None  # already delivered
        # The worker stopped while sending: picked up again after a while.
        Delivery.objects.filter(pk=delivery.pk).update(
            status=DeliveryStatus.SENDING, last_attempt_at=timezone.now() - timedelta(minutes=10)
        )
        services.deliver(delivery.pk)
    assert len(calls) == 2


def test_test_event_and_redelivery(administrator, jobs, django_capture_on_commit_callbacks):
    webhook, _ = make_webhook(administrator, events=["import.applied"])
    client = signed_in(administrator)
    with django_capture_on_commit_callbacks(execute=True):
        client.post(reverse("settings:webhook_test", args=[webhook.pk]))
    (ping,) = sent("ping")
    assert ping.payload["data"]["webhook"] == "EoL"
    with mock.patch.object(services, "post", _capture(200)[1]):
        services.deliver(ping.pk)
    page = client.get(reverse("settings:webhook_delivery", args=[ping.pk])).content.decode()
    assert str(ping.event_id) in page and "Delivered" in page
    with django_capture_on_commit_callbacks(execute=True):
        client.post(reverse("settings:webhook_redeliver", args=[ping.pk]))
    ping.refresh_from_db()
    assert ping.status == DeliveryStatus.PENDING and len(queued(jobs, "deliver_webhook")) == 2
    calls, fake = _capture(200)
    with mock.patch.object(services, "post", fake):
        services.deliver(ping.pk)
    assert calls[0][2]["X-Herald-Delivery"] == str(ping.event_id)  # same event id: receivers can dedupe
    assert AuditEvent.objects.filter(action="webhook.redelivered").exists()


def test_detail_page_lists_deliveries(administrator):
    webhook, _ = make_webhook(administrator)
    services.emit("import.applied", {})
    page = signed_in(administrator).get(reverse("settings:webhook", args=[webhook.pk])).content.decode()
    assert "import.applied" in page and "Waiting" in page


def test_old_deliveries_are_pruned():
    make_webhook()
    old, new = services.emit("import.applied", {}) + services.emit("import.applied", {})
    Delivery.objects.filter(pk=old.pk).update(created_at=timezone.now() - timedelta(days=31))
    assert services.prune() == 1
    assert list(Delivery.objects.values_list("pk", flat=True)) == [new.pk]


# Real HTTP ------------------------------------------------------------------------------------------------------


class _Receiver(BaseHTTPRequestHandler):
    received = []
    status = 200

    def do_POST(self):  # noqa: N802 (http.server's name)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).received.append((dict(self.headers), body))
        self.send_response(type(self).status)
        if type(self).status == 302:
            self.send_header("Location", "https://elsewhere.example.com/")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def receiver():
    _Receiver.received, _Receiver.status = [], 200
    server = HTTPServer(("127.0.0.1", 0), _Receiver)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield _Receiver, f"http://127.0.0.1:{server.server_port}/hook"
    server.shutdown()


def test_real_post_is_signed_and_redirects_are_not_followed(settings, receiver):
    settings.HERALD_WEBHOOK_ALLOW_HTTP = True
    handler, url = receiver
    _, secret = make_webhook(url=url)
    (delivery,) = services.emit("ownership.changed", {"object": "server"})
    services.deliver(delivery.pk)
    headers, body = handler.received[0]
    signature = hmac.new(
        secret.encode(), headers["X-Herald-Timestamp"].encode() + b"." + body, hashlib.sha256
    )
    assert headers["X-Herald-Signature"] == f"sha256={signature.hexdigest()}"
    assert headers["Content-Type"] == "application/json"
    assert Delivery.objects.get(pk=delivery.pk).status == DeliveryStatus.DELIVERED

    handler.status = 302
    (redirected,) = services.emit("ownership.changed", {"object": "server"})
    services.deliver(redirected.pk)
    redirected.refresh_from_db()
    assert redirected.status == DeliveryStatus.PENDING and redirected.response_status == 302
    assert len(handler.received) == 2


# Regressions from QA of Phase 7 --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url", ["http://web:9999/hook", "https://eol-service/webhooks/herald", "https://10.0.0.5:8443/hook"]
)
def test_internal_single_label_hosts_are_accepted(settings, administrator, url):
    """BUG-1: Django's URL check refused hosts without a dot, such as Docker or Kubernetes service names."""
    settings.HERALD_WEBHOOK_ALLOW_HTTP = True
    response = signed_in(administrator).post(
        reverse("settings:webhooks"), {"name": "Internal", "url": url, "events": ["import.applied"]}
    )
    assert response.status_code == 200 and Webhook.objects.get().url == url


@pytest.mark.parametrize(
    "url",
    [
        "https://",
        "https:///path",
        "https://host:99999/x",
        "https://host:abc/x",
        "https://ho st/x",
        "not a url",
    ],
)
def test_urls_without_a_usable_host_are_refused(administrator, url):
    response = signed_in(administrator).post(
        reverse("settings:webhooks"), {"name": "Bad", "url": url, "events": ["import.applied"]}
    )
    assert response.status_code == 400 and not Webhook.objects.exists()
