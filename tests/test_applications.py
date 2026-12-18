import pytest
from django.urls import reverse

from apps.applications.models import Application, Contact, ContactRole
from apps.core.models import AuditEvent

from .conftest import make_user, signed_in
from .factories import make_account, make_app, make_contact, make_server

pytestmark = pytest.mark.django_db


def test_administrator_adds_application(administrator):
    response = signed_in(administrator).post(
        reverse("applications:create"),
        {"app_id": " APP-0001 ", "name": "Portal", "service": "Docs", "department": "Finance"},
    )
    assert response.url == reverse("applications:detail", args=["APP-0001"])
    app = Application.objects.get()
    assert (app.app_id, app.name, app.department, app.source) == ("APP-0001", "Portal", "Finance", "manual")
    assert AuditEvent.objects.filter(action="application.created").exists()
    assert not app.contacts.exists() and not app.contacts_managed_in_herald


def test_add_application_page_has_the_three_sections(administrator):
    client = signed_in(administrator)
    assert "Add application" in client.get(reverse("applications:list")).content.decode()
    body = client.get(reverse("applications:create")).content.decode()
    assert "Register" not in body
    for text in (
        "Add application",
        ">Application</legend>",
        ">Notification contacts</legend>",
        ">Notes</legend>",
        "Department",
        "Support team name",
        "Support team email",
        "Application owner email",
        "Additional emails",
    ):
        assert text in body
    for gone in ("Technical contact", "Business contact", "CMS contact", "Financial contact", "Portfolio"):
        assert gone not in body


def test_adding_an_application_with_its_notification_contacts(administrator):
    response = signed_in(administrator).post(
        reverse("applications:create"),
        {
            "app_id": "APP-2",
            "name": "Payments",
            "support_name": "Pay Support",
            "support_emails": "Pay@Example.com",
            "owner_name": "Alex Tan",
            "owner_emails": "alex@example.com",
            "extra_emails": "sec@example.com; ops@example.com\nsec@example.com",
            "notes": "Internal",
        },
        follow=True,
    )
    assert "APP-2 was added." in response.content.decode()
    app = Application.objects.get(app_id="APP-2")
    assert {(c.role, c.email, c.name, c.source) for c in app.contacts.all()} == {
        ("support", "pay@example.com", "Pay Support", "manual"),
        ("owner", "alex@example.com", "Alex Tan", "manual"),
        ("other", "sec@example.com", "", "manual"),
        ("other", "ops@example.com", "", "manual"),
    }
    assert app.contacts_managed_in_herald and app.notes == "Internal"
    assert AuditEvent.objects.filter(action="contact.added").count() == 4

    from apps.notifications import content

    assert content.recipients(app) == (["pay@example.com"], ["ops@example.com", "sec@example.com"])
    assert content.recipients(app, to_owner=True) == (
        ["alex@example.com"],
        ["pay@example.com", "ops@example.com", "sec@example.com"],
    )


def test_bad_contact_emails_are_rejected(administrator):
    response = signed_in(administrator).post(
        reverse("applications:create"), {"app_id": "APP-3", "extra_emails": "ok@example.com, not-an-email"}
    )
    assert "not-an-email isn&#x27;t an email address." in response.content.decode()
    assert not Application.objects.exists()


@pytest.mark.parametrize(
    "app_id,message", [("app-0001", "APP-0001 is already in Herald"), ("APP/1", "can&#x27;t contain")]
)
def test_adding_rejects_duplicates_and_bad_ids(administrator, app_id, message):
    make_app("APP-0001")
    response = signed_in(administrator).post(reverse("applications:create"), {"app_id": app_id})
    assert message in response.content.decode()
    assert Application.objects.count() == 1


def test_users_see_only_applications_where_they_are_a_contact():
    mine, other = make_app("APP-MINE"), make_app("APP-OTHER")
    user = make_user(email="me@example.com")
    make_contact(mine, "ME@example.com", ContactRole.OTHER)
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
    assert client.post(reverse("applications:edit", args=["APP-1"]), {}).status_code == 403
    assert client.get(reverse("applications:create")).status_code == 403


def test_edit_form_shows_and_changes_the_notification_contacts(administrator):
    app = make_app("APP-1")
    Contact.objects.create(application=app, role="support", email="team@example.com", name="Team")
    make_contact(app, "owner@example.com", "owner")
    make_contact(app, "cc@example.com", "other")
    client = signed_in(administrator)
    form = client.get(reverse("applications:edit", args=["APP-1"])).context["form"]
    assert {k: form.initial[k] for k in form.CONTACT_FIELDS} == {
        "support_name": "Team",
        "support_emails": "team@example.com",
        "owner_name": "",
        "owner_emails": "owner@example.com",
        "extra_emails": "cc@example.com",
    }

    client.post(
        reverse("applications:edit", args=["APP-1"]),
        {
            "name": "Portal",
            "support_name": "New Team",
            "support_emails": "team@example.com, team2@example.com",
            "owner_name": "Olive",
            "owner_emails": "olive@example.com",
            "extra_emails": "",
        },
    )
    app.refresh_from_db()
    assert app.contacts_managed_in_herald
    assert {(c.role, c.email, c.name) for c in app.contacts.all()} == {
        ("support", "team@example.com", "New Team"),
        ("support", "team2@example.com", "New Team"),
        ("owner", "olive@example.com", "Olive"),
    }
    actions = sorted(
        AuditEvent.objects.filter(action__startswith="contact.").values_list("action", flat=True)
    )
    assert actions == ["contact.added"] * 2 + ["contact.removed"] * 2 + ["contact.updated"]


def test_editing_details_only_leaves_salus_contacts_and_imported_fields_alone(administrator):
    app = make_app("APP-1", "Old", portfolio="Operations", service_area="Tech", data_classification="Public")
    Contact.objects.create(application=app, role="support", email="tech@example.com", source="salus")
    Contact.objects.create(application=app, role="group", email="group@example.com", source="salus")
    client = signed_in(administrator)
    form = client.get(reverse("applications:edit", args=["APP-1"])).context["form"]
    data = {k: v for k, v in form.initial.items() if k in form.fields and v is not None}
    client.post(reverse("applications:edit", args=["APP-1"]), {**data, "name": "New", "department": "IT"})
    app.refresh_from_db()
    assert (app.name, app.department) == ("New", "IT")
    assert (app.portfolio, app.service_area, app.data_classification) == ("Operations", "Tech", "Public")
    assert not app.contacts_managed_in_herald
    assert {(c.role, c.email, c.source) for c in app.contacts.all()} == {
        ("support", "tech@example.com", "salus"),
        ("group", "group@example.com", "salus"),
    }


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
    assert not AuditEvent.objects.filter(action__startswith="contact.").exists()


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
    app = make_app("APP-1", "Portal", department="Finance")
    Contact.objects.create(application=app, role="support", email="team@example.com", name="Pay Support")
    make_contact(app, "owner@example.com", "owner")
    make_contact(app, "cc@example.com", "other")
    make_server("srv-1", app, ip_addresses=["192.0.2.1"])
    make_account("999", app=app, name="prod")
    body = signed_in(administrator).get(reverse("applications:detail", args=["APP-1"])).content.decode()
    for text in (
        "team@example.com",
        "srv-1",
        "192.0.2.1",
        "999",
        "Notification contacts",
        "Support team",
        "Pay Support",
        "Application owner",
        "owner@example.com",
        "Additional emails",
        "cc@example.com",
        "Finance",
        reverse("applications:edit", args=["APP-1"]) + "#contacts",
    ):
        assert text in body


# Fixes from QA: add application -----------------------------------------------------------------------------------

# Valid as an address (every label under 63 characters) but 268 characters long: more than an email column holds.
LONG_EMAIL = "a" * 60 + "@" + ".".join(["b" * 50] * 4) + ".com"


@pytest.mark.parametrize("field", ["support_emails", "owner_emails", "extra_emails"])
def test_an_email_too_long_to_store_is_an_error_not_a_crash(administrator, field):
    assert len(LONG_EMAIL) == 268
    client = signed_in(administrator)
    response = client.post(reverse("applications:create"), {"app_id": "APP-1", field: LONG_EMAIL})
    assert response.status_code == 200
    assert (
        "too long for an email address (268 characters, at most 254)"
        in response.context["form"].errors[field][0]
    )
    assert not Application.objects.exists()
    make_app("APP-1")
    response = client.post(reverse("applications:edit", args=["APP-1"]), {field: LONG_EMAIL})
    assert response.status_code == 200 and field in response.context["form"].errors
    assert not Contact.objects.exists()


@pytest.mark.parametrize(
    "name_field, email_field", [("support_name", "support_emails"), ("owner_name", "owner_emails")]
)
def test_a_contact_name_needs_an_email(administrator, name_field, email_field):
    client = signed_in(administrator)
    response = client.post(reverse("applications:create"), {"app_id": "APP-1", name_field: "Ghost Team"})
    assert response.status_code == 200
    assert "too, or leave" in response.context["form"].errors[email_field][0]
    assert not Application.objects.exists()
    # On edit too, where the name used to be dropped without a word.
    make_app("APP-1")
    response = client.post(reverse("applications:edit", args=["APP-1"]), {name_field: "Ghost Team"})
    assert response.status_code == 200 and email_field in response.context["form"].errors
    # With the email it is kept.
    client.post(
        reverse("applications:edit", args=["APP-1"]), {name_field: "Ghost Team", email_field: "g@example.com"}
    )
    assert Contact.objects.get().name == "Ghost Team"


def test_a_duplicate_app_id_is_shown_on_the_app_id_box(administrator):
    make_app("APP-SALUS")
    response = signed_in(administrator).post(reverse("applications:create"), {"app_id": "app-salus"})
    form = response.context["form"]
    assert form.errors["app_id"] == ["APP-SALUS is already in Herald (capitals don't matter)."]
    assert not form.non_field_errors()


def test_the_same_emails_in_another_order_are_no_change(administrator):
    from apps.applications.forms import changed_contact_fields

    app = make_app("APP-1")
    make_contact(app, "a@example.com")
    make_contact(app, "b@example.com")
    data = {
        "support_name": "",
        "support_emails": ["b@example.com", "a@example.com"],
        "owner_name": "",
        "owner_emails": [],
        "extra_emails": [],
    }
    assert changed_contact_fields(app, data) == []
    assert changed_contact_fields(app, data | {"support_emails": ["a@example.com"]}) == ["support_emails"]


def test_notes_typed_in_a_browser_are_the_same_as_notes_from_a_file(administrator):
    app = make_app("APP-1", notes="Line 1\nLine 2")
    client = signed_in(administrator)
    client.post(reverse("applications:edit", args=["APP-1"]), {"notes": "Line 1\r\nLine 2"})
    assert not AuditEvent.objects.filter(action="application.updated").exists()
    client.post(reverse("applications:edit", args=["APP-1"]), {"notes": "Line 1\r\nLine 3"})
    app.refresh_from_db()
    assert app.notes == "Line 1\nLine 3"  # stored with \n, whatever the browser sent


def test_contacts_keep_names_of_their_own_while_other_contacts_change(administrator):
    app = make_app("APP-1")
    Contact.objects.create(application=app, role=ContactRole.SUPPORT, email="a@example.com", name="Team A")
    Contact.objects.create(application=app, role=ContactRole.SUPPORT, email="b@example.com", name="Team B")
    Contact.objects.create(application=app, role=ContactRole.OTHER, email="x@example.com", name="Xavier")
    client = signed_in(administrator)
    page = client.get(reverse("applications:detail", args=["APP-1"])).content.decode()
    assert "Team B" in page and "Xavier" in page  # names that differ from the role's name are shown
    form = client.get(reverse("applications:edit", args=["APP-1"])).context["form"]
    data = {k: v for k, v in form.initial.items() if k in form.fields} | {"extra_emails": "y@example.com"}
    client.post(reverse("applications:edit", args=["APP-1"]), data)
    assert dict(app.contacts.filter(role=ContactRole.SUPPORT).values_list("email", "name")) == {
        "a@example.com": "Team A",
        "b@example.com": "Team B",
    }
    # Changing the name renames them all.
    client.post(reverse("applications:edit", args=["APP-1"]), data | {"support_name": "Team C"})
    assert set(app.contacts.filter(role=ContactRole.SUPPORT).values_list("name", flat=True)) == {"Team C"}


def test_search_box_says_it_finds_departments(administrator):
    make_app("APP-1", department="Cyber Security")
    client = signed_in(administrator)
    assert "department or contact email" in client.get(reverse("applications:list")).content.decode()
    assert [a.app_id for a in client.get(reverse("applications:list"), {"q": "cyber"}).context["page"]] == [
        "APP-1"
    ]
