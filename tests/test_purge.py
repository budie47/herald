"""Settings > Purge all data: who can see it, what it asks for, what it deletes and what it keeps."""

from datetime import date, timedelta
from pathlib import Path

import pytest
from django.apps import apps as django_apps
from django.db import connection
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from apps.accounts.models import User
from apps.api.models import ApiToken, RateWindow, ServiceAccount
from apps.core import purge
from apps.core.models import AuditEvent, SiteSettings
from apps.dashboard.models import FindingTotal, Refresh, WeeklyFlow
from apps.dispositions.models import Disposition, Evidence
from apps.dispositions.models import Event as DispositionEvent
from apps.ingest.models import ImportRun, StagedRecord, StagedRow
from apps.notifications.models import FollowUp, FollowUpEvent, Notification, SendBatch
from apps.teams.models import ResolverTeam, RoutingRule, TeamChange
from apps.webhooks.models import Delivery, Webhook

from .conftest import PASSWORD, queued, signed_in
from .factories import (
    cloud_finding,
    cmdb_row,
    import_cmdb,
    make_account,
    make_app,
    make_contact,
    make_server,
    make_token,
    qualys_host,
    server_finding,
)

pytestmark = pytest.mark.django_db

URL = reverse("settings:purge")


def confirmed(**overrides):
    """What the purge form sends when everything is filled in, from a page loaded just now."""
    return {
        "confirm": purge.CONFIRM_PHRASE,
        "password": PASSWORD,
        "backup": "on",
        "token": purge.page_token(),
        **overrides,
    }


def purged_models():
    return [model for group in purge.PURGED for model in group.models]


def fill_everything(user):
    """At least one row in every purged table, and an uploaded file on disk."""
    run = import_cmdb([cmdb_row("srv-cmdb", app_id="APP-CMDB")], user)
    StagedRow.objects.create(run=run, row_number=1, action="create", key="srv-x")
    StagedRecord.objects.create(run=run, kind="server", key="srv-x")
    app = make_app("APP-1", "Payments")
    make_contact(app, "owner@example.com", role="owner")
    account = make_account("1", app=app)
    cf = cloud_finding("A-1", account, app=app)
    sf = server_finding(qualys_host("Q-1", server=make_server("srv-1", app=app)))
    team = ResolverTeam.objects.create(name="Network", emails="net@example.com")
    RoutingRule.objects.create(name="Routers", source="server", conditions=[], team=team)
    TeamChange.objects.create(source="server", finding_id=sf.pk, new_team=team, reason="rule")
    d = Disposition.objects.create(
        kind="false_positive",
        source="cloud",
        explanation="Not exposed",
        review_by=date.today() + timedelta(30),
    )
    d.cloud_findings.add(cf)
    d.server_findings.add(sf)
    Evidence.objects.create(disposition=d, name="shot.png", data=b"png")
    DispositionEvent.objects.create(disposition=d, action="requested", user=user)
    batch = SendBatch.objects.create(source="cloud", created_by=user)
    follow_up = FollowUp.objects.create(application=app, source="cloud", opened_by=user)
    note = Notification.objects.create(
        batch=batch, position=1, application=app, source="cloud", follow_up=follow_up
    )
    FollowUpEvent.objects.create(follow_up=follow_up, kind="sent", notification=note)
    FindingTotal.objects.create(source="cloud", application=app, severity=4, open=1)
    WeeklyFlow.objects.create(source="cloud", application=app, week=date.today(), found=1)
    Refresh.load()
    webhook = Webhook.objects.create(name="EoL", url="https://eol.example.com/hook", secret_encrypted="x")
    Delivery.objects.create(webhook=webhook, event="ping", payload={})
    make_token(created_by=user)
    RateWindow.objects.create(
        service_account=ServiceAccount.objects.get(), window_start=timezone.now(), hits=3
    )
    AuditEvent.objects.create(action="test.something", actor=user)
    site = SiteSettings.load()
    site.smtp_host = "smtp.example.com"
    site.save()
    assert run.file and Path(run.file.path).is_file()
    return run


def queue_job(task_name, status="todo"):
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO procrastinate_jobs (queue_name, task_name, args, status) VALUES (%s, %s, %s, %s) "
            "RETURNING id",
            ["q", task_name, "{}", status],
        )
        return cursor.fetchone()[0]


def job_status(job_id):
    with connection.cursor() as cursor:
        cursor.execute("SELECT status FROM procrastinate_jobs WHERE id = %s", [job_id])
        return cursor.fetchone()[0]


# Every model is decided ----------------------------------------------------------------------------------------


def test_every_herald_model_is_either_purged_or_kept():
    decided = set(purged_models()) | {m for group in purge.KEPT for m in group.models}
    herald = [m for m in django_apps.get_models() if m.__module__.startswith("apps.")]
    assert [m._meta.label for m in herald if m not in decided] == []
    assert not set(purged_models()) & {m for group in purge.KEPT for m in group.models}


def test_many_to_many_tables_are_purged_too():
    tables = purge.purged_tables()
    assert Disposition.cloud_findings.through._meta.db_table in tables
    assert Disposition.server_findings.through._meta.db_table in tables


# Who can see and run it ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("role", ["administrator", "operation", "user"])
def test_only_superadmins_can_see_or_run_it(role, request):
    user = request.getfixturevalue({"user": "plain_user"}.get(role, role))
    make_app("APP-1")
    client = signed_in(user)
    assert client.get(URL).status_code == 403
    assert client.post(URL, confirmed()).status_code == 403
    assert purge.counts()["Applications and contacts"] == 1


def test_signed_out_visitors_are_sent_to_sign_in():
    response = Client().post(URL, confirmed())
    assert response.status_code == 302 and "login" in response["Location"]


def test_superadmin_sees_the_danger_zone_and_both_lists(superadmin):
    make_app("APP-1")
    page = signed_in(superadmin).get(URL).content.decode()
    assert "Danger zone" in page and purge.CONFIRM_PHRASE in page and 'type="password"' in page
    assert "Take a backup first" in page and "pg_dump" in page
    for group in purge.PURGED + purge.KEPT:
        assert group.label in page
    assert f'href="{URL}"' in page  # in the Settings menu
    assert 'name="csrfmiddlewaretoken"' in page


def test_the_menu_link_is_only_for_superadmins(administrator):
    page = signed_in(administrator).get(reverse("settings:policy")).content.decode()
    assert URL not in page


def test_it_is_post_only_and_csrf_protected(superadmin):
    make_app("APP-1")
    client = Client(enforce_csrf_checks=True)
    client.force_login(superadmin)
    assert client.post(URL, confirmed()).status_code == 403
    assert client.get(URL).status_code == 200  # a GET only shows the page
    assert purge.counts()["Applications and contacts"] == 1


# Confirmation ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides, error",
    [
        ({"confirm": ""}, "This field is required."),
        ({"confirm": "purge all data"}, "exactly, in capitals"),
        ({"confirm": "PURGE"}, "exactly, in capitals"),
        ({"password": ""}, "This field is required."),
        ({"password": "wrong-password-123"}, "That isn&#x27;t your password."),
        ({"backup": ""}, "This field is required."),
    ],
)
def test_nothing_is_deleted_without_every_confirmation(superadmin, overrides, error):
    make_app("APP-1")
    data = {k: v for k, v in confirmed(**overrides).items() if v != ""}
    response = signed_in(superadmin).post(URL, data)
    assert response.status_code == 200 and error in response.content.decode()
    assert purge.counts()["Applications and contacts"] == 1
    assert not AuditEvent.objects.filter(action="data.purged").exists()


def test_a_wrong_password_is_recorded(superadmin):
    signed_in(superadmin).post(URL, confirmed(password="wrong-password-123"))
    assert AuditEvent.objects.get(action="data.purge_refused").actor == superadmin


def test_single_sign_on_users_confirm_without_a_password(superadmin):
    superadmin.set_unusable_password()
    superadmin.save()
    make_app("APP-1")
    client = signed_in(superadmin)
    assert 'type="password"' not in client.get(URL).content.decode()
    response = client.post(
        URL, {"confirm": purge.CONFIRM_PHRASE, "backup": "on", "token": purge.page_token()}
    )
    assert response.status_code == 302
    assert purge.counts()["Applications and contacts"] == 0


# The purge ------------------------------------------------------------------------------------------------------


def test_purge_deletes_every_record_and_keeps_users_settings_and_integrations(superadmin, administrator):
    run = fill_everything(administrator)
    upload = Path(run.file.path)
    for model in purged_models():
        assert model.objects.exists(), f"the test should fill {model._meta.label}"
    for through in (Disposition.cloud_findings.through, Disposition.server_findings.through):
        assert through.objects.exists()
    kept_before = {model: model.objects.count() for group in purge.KEPT for model in group.models}

    client = signed_in(superadmin)
    response = client.post(URL, confirmed(), follow=True)

    assert response.redirect_chain == [(URL, 302)]
    page = response.content.decode()
    assert "All data purged" in page and "1 uploaded file deleted" in page
    for model in purged_models():
        if model is AuditEvent:
            continue
        assert not model.objects.exists(), f"{model._meta.label} still has rows"
    for through in (Disposition.cloud_findings.through, Disposition.server_findings.through):
        assert not through.objects.exists()
    assert not upload.exists() and not purge.upload_dir().exists()
    # Kept as they were.
    assert {model: model.objects.count() for model in kept_before} == kept_before
    assert User.objects.filter(pk__in=[superadmin.pk, administrator.pk]).count() == 2
    assert SiteSettings.load().smtp_host == "smtp.example.com"
    assert ApiToken.objects.exists() and Webhook.objects.exists()
    # Still signed in, and the app still works.
    assert client.get(reverse("core:home")).status_code == 200
    assert client.get(reverse("applications:list")).status_code == 200


def test_purge_leaves_one_audit_entry_saying_who_and_when(superadmin):
    fill_everything(superadmin)
    before = timezone.now()
    signed_in(superadmin).post(URL, confirmed(), REMOTE_ADDR="10.1.2.3")
    event = AuditEvent.objects.get()
    assert event.action == "data.purged" and event.actor == superadmin
    assert event.actor_label == superadmin.email and event.ip_address == "10.1.2.3"
    assert event.created_at >= before
    assert event.details["rows"]["Applications and contacts"] == 3  # APP-1, APP-CMDB and a contact
    assert event.details["total_rows"] == sum(event.details["rows"].values())
    assert event.details["upload_files"] == 1
    # It shows in the audit log.
    assert "data.purged" in signed_in(superadmin).get(reverse("settings:audit")).content.decode()


def test_ids_start_again_from_one(superadmin):
    for n in range(3):
        make_app(f"APP-{n}")
    purge.purge_all(actor=superadmin)
    assert make_app("APP-NEW").pk == 1
    assert AuditEvent.objects.get().pk == 1


def test_queued_jobs_for_purged_records_are_cancelled(superadmin):
    stale = queue_job("apps.notifications.tasks.send_batch")
    webhook = queue_job("apps.webhooks.tasks.deliver_webhook")
    reset = queue_job("apps.accounts.tasks.send_password_reset_email")
    done = queue_job("apps.ingest.tasks.apply_import", status="succeeded")
    result = purge.purge_all(actor=superadmin)
    assert result.jobs_cancelled == 2
    assert job_status(stale) == "cancelled" and job_status(webhook) == "cancelled"
    assert job_status(reset) == "todo" and job_status(done) == "succeeded"


def test_the_dashboard_is_recounted_after_a_purge(superadmin, jobs, django_capture_on_commit_callbacks):
    Refresh.load()
    with django_capture_on_commit_callbacks(execute=True):
        purge.purge_all(actor=superadmin)
    assert not Refresh.objects.exists()
    assert len(queued(jobs, "refresh_dashboard")) == 1


def test_the_page_warns_about_work_in_progress(superadmin):
    ImportRun.objects.create(kind="cmdb", status="applying", original_name="cmdb.xlsx")
    SendBatch.objects.create(source="cloud", status="running")
    page = signed_in(superadmin).get(URL).content.decode()
    assert "1 import is being read or applied" in page and "1 send batch is sending" in page


def test_purge_after_purge_is_harmless(superadmin):
    purge.purge_all(actor=superadmin)
    result = purge.purge_all(actor=superadmin)
    assert result.total_rows == 1  # only the first purge's audit entry
    assert AuditEvent.objects.get().details["rows"]["Audit log"] == 1


def test_superadmins_role_lists_the_capability(superadmin):
    page = signed_in(superadmin).get(reverse("settings:roles")).content.decode()
    assert "Purge all data, leaving Herald like a new install" in page


def test_nothing_is_deleted_if_herald_is_too_busy(superadmin, monkeypatch):
    from django.db import OperationalError

    make_app("APP-1")

    def busy(**kwargs):
        raise OperationalError("canceling statement due to lock timeout")

    monkeypatch.setattr(purge, "purge_all", busy)
    response = signed_in(superadmin).post(URL, confirmed(), follow=True)
    assert "Nothing was deleted" in response.content.decode()
    assert purge.counts()["Applications and contacts"] == 1


# Fixes from QA: purge -----------------------------------------------------------------------------------------------


def test_a_second_click_doesnt_purge_again_or_lose_the_first_purges_record(superadmin):
    for n in range(10):
        make_app(f"APP-{n}")
    client = signed_in(superadmin)
    form = confirmed()  # one page, sent twice (the second request waits for the first's lock, then sees it)
    first = client.post(URL, form)
    second = client.post(URL, form, follow=True)
    assert first.status_code == 302
    assert "already purged after this page was loaded" in second.content.decode()
    event = AuditEvent.objects.get()
    assert event.action == "data.purged"
    assert event.details["rows"]["Applications and contacts"] == 10
    # A page loaded after the purge can purge again.
    assert client.post(URL, confirmed()).status_code == 302
    assert AuditEvent.objects.get().details["rows"]["Applications and contacts"] == 0


def test_the_page_token_must_be_herald_s(superadmin):
    make_app("APP-1")
    response = signed_in(superadmin).post(URL, confirmed(token="forged"))
    assert response.status_code == 200 and "This page is out of date" in response.content.decode()
    assert purge.counts()["Applications and contacts"] == 1


def test_a_blank_password_isnt_recorded_as_a_wrong_one(superadmin):
    response = signed_in(superadmin).post(URL, {k: v for k, v in confirmed().items() if k != "password"})
    assert "This field is required." in response.content.decode()
    assert not AuditEvent.objects.filter(action="data.purge_refused").exists()


def test_only_get_and_post(superadmin):
    make_app("APP-1")
    client = signed_in(superadmin)
    assert client.put(URL).status_code == 405 and client.delete(URL).status_code == 405
    assert purge.counts()["Applications and contacts"] == 1


def test_the_backup_command_reads_the_database_name_inside_the_container(superadmin):
    page = signed_in(superadmin).get(URL).content.decode()
    assert """sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"'""" in page
    assert "${POSTGRES_" not in page
    assert "/var/backups/herald/" in page
    # The form is sent once, and carries the page's token.
    assert "data-submit-once" in page and 'name="token"' in page
