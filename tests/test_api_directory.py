import pytest

from .conftest import make_user, signed_in
from .factories import make_account, make_app, make_contact, make_server, make_token

pytestmark = pytest.mark.django_db


@pytest.fixture
def token(superadmin):
    return make_token(superadmin)


def get(client, path, token, **params):
    return client.get(f"/api/v1{path}", params, headers={"Authorization": f"Bearer {token}"})


def test_applications_with_contacts(client, token):
    app = make_app("APP-1", "Portal")
    make_contact(app, "team@example.com")
    make_app("APP-2")
    data = get(client, "/applications", token).json()
    assert len(data["items"]) == 2
    assert data["items"][0]["contacts"] == [
        {"role": "support", "email": "team@example.com", "name": "", "source": "manual"}
    ]
    detail = get(client, "/applications/app-1", token).json()
    assert detail["app_id"] == "APP-1" and detail["server_count"] == 0
    assert get(client, "/applications/NOPE", token).status_code == 404


def test_servers_for_end_of_life_questions(client, token):
    app = make_app("APP-1")
    make_server("SRV-OLD", app, os="Windows Server 2012 R2", attributes={"os_version": "6.3"})
    make_server("srv-new", app, os="Windows Server 2022", operational_status="Retired")
    data = get(client, "/servers", token, os="2012").json()
    assert [s["name"] for s in data["items"]] == ["SRV-OLD"]
    assert data["items"][0]["app_id"] == "APP-1"
    assert get(client, "/servers", token, status="retired").json()["items"][0]["retired"] is True
    detail = get(client, "/servers/srv-old", token).json()
    assert detail["attributes"] == {"os_version": "6.3"}


def test_cloud_accounts_filter(client, token):
    make_account("1", app=make_app("APP-1"))
    make_account("2")
    items = get(client, "/cloud-accounts", token, assigned="false").json()["items"]
    assert [a["account_id"] for a in items] == ["2"]


def test_signed_in_user_gets_only_their_data():
    mine = make_app("APP-MINE")
    make_contact(mine, "me@example.com")
    make_app("APP-OTHER")
    make_server("srv-other")
    client = signed_in(make_user(email="me@example.com"))
    assert [a["app_id"] for a in client.get("/api/v1/applications").json()["items"]] == ["APP-MINE"]
    assert client.get("/api/v1/servers").json()["items"] == []
    assert client.get("/api/v1/applications/APP-OTHER").status_code == 404


def test_application_search_covers_the_department_like_the_web_list(client, token):
    make_app("APP-1", "Portal", department="Cyber Security")
    make_app("APP-2", "Other")
    data = get(client, "/applications", token, q="cyber").json()
    assert [a["app_id"] for a in data["items"]] == ["APP-1"]
