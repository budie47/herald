import pytest
from django.urls import reverse

from apps.applications.models import Application, ContactRole
from apps.core.models import AuditEvent

from .conftest import make_user, signed_in
from .factories import make_account, make_app, make_contact, make_server

pytestmark = pytest.mark.django_db


def test_administrator_registers_application(administrator):
    response = signed_in(administrator).post(
        reverse("applications:create"), {"app_id": " APP-0001 ", "name": "Portal", "service": "Docs"}
    )
    assert response.url == reverse("applications:detail", args=["APP-0001"])
    app = Application.objects.get()
    assert (app.app_id, app.name, app.source) == ("APP-0001", "Portal", "manual")
    assert AuditEvent.objects.filter(action="application.created").exists()


@pytest.mark.parametrize(
    "app_id,message", [("app-0001", "already registered"), ("APP/1", "can&#x27;t contain")]
)
def test_registration_rejects_duplicates_and_bad_ids(administrator, app_id, message):
    make_app("APP-0001")
    response = signed_in(administrator).post(reverse("applications:create"), {"app_id": app_id})
    assert message in response.content.decode()
    assert Application.objects.count() == 1


def test_users_see_only_applications_where_they_are_a_contact():
    mine, other = make_app("APP-MINE"), make_app("APP-OTHER")
    user = make_user(email="me@example.com")
    make_contact(mine, "ME@example.com", ContactRole.TECHNICAL)
    client = signed_in(user)
    body = client.get(reverse("applications:list")).content.decode()
    assert "APP-MINE" in body and "APP-OTHER" not in body
    assert client.get(reverse("applications:detail", args=["app-mine"])).status_code == 200
    assert client.get(reverse("applications:detail", args=[other.app_id])).status_code == 404


def test_operation_sees_all_but_cannot_edit(operation):
    make_app("APP-1")
    client = signed_in(operation)
    assert "APP-1" in client.get(reverse("applications:list")).content.decode()
    assert client.get(reverse("applications:edit", args=["APP-1"])).status_code == 403
    assert client.post(reverse("applications:contact_add", args=["APP-1"]), {}).status_code == 403


def test_contacts_added_and_removed_mark_contacts_as_managed_in_herald(administrator):
    app = make_app("APP-1")
    client = signed_in(administrator)
    client.post(
        reverse("applications:contact_add", args=["APP-1"]),
        {"role": "support", "email": "Team@Example.com", "name": "Team"},
    )
    contact = app.contacts.get()
    assert contact.email == "team@example.com"
    app.refresh_from_db()
    assert app.contacts_managed_in_herald

    response = client.post(
        reverse("applications:contact_add", args=["APP-1"]),
        {"role": "support", "email": "team@example.com"},
        follow=True,
    )
    assert "already has that role" in response.content.decode()

    client.post(reverse("applications:contact_remove", args=["APP-1", contact.pk]))
    assert not app.contacts.exists()
    assert AuditEvent.objects.filter(action="contact.removed", details__email="team@example.com").exists()


def test_list_filters_and_contact_search(administrator):
    a, b = make_app("APP-A"), make_app("APP-B")
    make_app("APP-C")
    make_contact(a, "support@a.com", "support")
    make_contact(a, "owner@a.com", "owner")
    make_contact(b, "owner@b.com", "owner")
    client = signed_in(administrator)

    def ids(**params):
        body = client.get(reverse("applications:list"), params).content.decode()
        return [x for x in ("APP-A", "APP-B", "APP-C") if x in body]

    assert ids(contacts="none") == ["APP-C"]
    assert ids(contacts="no_support") == ["APP-B", "APP-C"]
    assert ids(q="owner@b") == ["APP-B"]


def test_edit_records_changes(administrator):
    make_app("APP-1", "Old")
    signed_in(administrator).post(reverse("applications:edit", args=["APP-1"]), {"name": "New", "notes": "x"})
    event = AuditEvent.objects.get(action="application.updated")
    assert event.details["changes"]["name"] == ["Old", "New"]


def test_delete_unassigns_servers_and_accounts(administrator):
    app = make_app("APP-1")
    server, account = make_server("srv-1", app), make_account(app=app)
    page = signed_in(administrator).get(reverse("applications:delete", args=["APP-1"])).content.decode()
    assert "1 server and 1 cloud account become unassigned" in page
    signed_in(administrator).post(reverse("applications:delete", args=["APP-1"]))
    server.refresh_from_db()
    account.refresh_from_db()
    assert server.application is None and account.application is None
    assert not Application.objects.exists()


def test_detail_page_shows_contacts_servers_and_accounts(administrator):
    app = make_app("APP-1", "Portal")
    make_contact(app, "team@example.com")
    make_server("srv-1", app, ip_addresses=["192.0.2.1"])
    make_account("999", app=app, name="prod")
    body = signed_in(administrator).get(reverse("applications:detail", args=["APP-1"])).content.decode()
    for text in ("team@example.com", "srv-1", "192.0.2.1", "999", "Support team"):
        assert text in body
