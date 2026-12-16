import pytest
from django.urls import reverse

from apps.inventory.models import AppSource

from .conftest import make_user, signed_in
from .factories import make_app, make_contact, make_server

pytestmark = pytest.mark.django_db


def test_search_by_ip_and_filter_retired(operation):
    make_server("srv-a", ip_addresses=["192.0.2.10"])
    make_server("srv-b", ip_addresses=["192.0.2.11"], operational_status="Retired")
    client = signed_in(operation)
    body = client.get(reverse("inventory:list"), {"q": "192.0.2.11"}).content.decode()
    assert "srv-b" in body and "srv-a" not in body
    body = client.get(reverse("inventory:list"), {"status": "active"}).content.decode()
    assert "srv-a" in body and "srv-b" not in body


def test_users_see_servers_of_their_applications_only():
    mine = make_app("APP-MINE")
    make_contact(mine, "me@example.com")
    a = make_server("srv-mine", mine)
    b = make_server("srv-other")
    client = signed_in(make_user(email="me@example.com"))
    body = client.get(reverse("inventory:list")).content.decode()
    assert "srv-mine" in body and "srv-other" not in body
    assert client.get(reverse("inventory:detail", args=[b.pk])).status_code == 404
    assert client.get(reverse("inventory:detail", args=[a.pk])).status_code == 200


def test_server_without_cmdb_app_id_can_be_assigned(operation):
    make_app("APP-1")
    server = make_server("srv-1")
    signed_in(operation).post(reverse("inventory:assign", args=[server.pk]), {"app_id": "APP-1"})
    server.refresh_from_db()
    assert server.application.app_id == "APP-1"
    assert server.app_source == AppSource.MANUAL


def test_cmdb_app_id_cannot_be_overridden(operation):
    server = make_server("srv-1", make_app("APP-1"), app_source=AppSource.CMDB)
    make_app("APP-2")
    response = signed_in(operation).post(
        reverse("inventory:assign", args=[server.pk]), {"app_id": "APP-2"}, follow=True
    )
    assert "Change it in CMDB" in response.content.decode()
    server.refresh_from_db()
    assert server.application.app_id == "APP-1"
