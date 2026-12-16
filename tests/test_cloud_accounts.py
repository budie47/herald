import pytest
from django.urls import reverse

from apps.applications.models import CloudAccount
from apps.core.models import AuditEvent

from .conftest import make_user, signed_in
from .factories import make_account, make_app, make_contact

pytestmark = pytest.mark.django_db


def test_operation_adds_and_assigns_an_account(operation):
    make_app("APP-1")
    client = signed_in(operation)
    response = client.post(
        reverse("cloud_accounts:create"), {"provider": "aws", "account_id": " 111122223333 ", "name": "prod"}
    )
    account = CloudAccount.objects.get()
    assert account.account_id == "111122223333"
    assert response.url == reverse("cloud_accounts:detail", args=[account.pk])

    client.post(reverse("cloud_accounts:assign", args=[account.pk]), {"app_id": "app-1"})
    account.refresh_from_db()
    assert account.application.app_id == "APP-1"
    assert account.assigned_by == operation
    assert AuditEvent.objects.get(action="cloud_account.assigned").details["app_id"] == [None, "APP-1"]

    client.post(reverse("cloud_accounts:assign", args=[account.pk]), {"app_id": ""})
    account.refresh_from_db()
    assert account.application is None


def test_unknown_app_id_is_refused(operation):
    account = make_account()
    response = signed_in(operation).post(
        reverse("cloud_accounts:assign", args=[account.pk]), {"app_id": "NOPE"}, follow=True
    )
    assert "NOPE isn&#x27;t a registered App ID" in response.content.decode()


def test_duplicate_account_is_refused(operation):
    make_account("123")
    response = signed_in(operation).post(
        reverse("cloud_accounts:create"), {"provider": "aws", "account_id": "123"}
    )
    assert "already in Herald" in response.content.decode()


def test_unassigned_accounts_are_flagged(operation):
    make_account("1")
    make_account("2", app=make_app("APP-1"))
    body = signed_in(operation).get(reverse("cloud_accounts:list")).content.decode()
    assert "1 account has no App ID" in body
    body = signed_in(operation).get(reverse("cloud_accounts:list"), {"owner": "unassigned"}).content.decode()
    assert ">1<" in body and ">2<" not in body


def test_users_see_their_accounts_only_and_cannot_assign():
    mine = make_app("APP-MINE")
    make_contact(mine, "me@example.com")
    a = make_account("1", app=mine)
    b = make_account("2")
    client = signed_in(make_user(email="me@example.com"))
    assert client.get(reverse("cloud_accounts:detail", args=[a.pk])).status_code == 200
    assert client.get(reverse("cloud_accounts:detail", args=[b.pk])).status_code == 404
    assert client.post(reverse("cloud_accounts:assign", args=[a.pk]), {"app_id": ""}).status_code == 403


def test_app_id_lookup_suggests_matches(operation):
    make_app("APP-PORTAL", "Document portal")
    make_app("APP-OTHER")
    body = signed_in(operation).get(reverse("applications:lookup"), {"app_id": "portal"}).content.decode()
    assert '<option value="APP-PORTAL">Document portal</option>' in body
    assert "APP-OTHER" not in body
    assert signed_in(make_user()).get(reverse("applications:lookup"), {"q": "x"}).status_code == 403
