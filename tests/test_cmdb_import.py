from pathlib import Path

import pytest
from django.urls import reverse

from apps.applications.models import Application, Source
from apps.core.models import AuditEvent
from apps.ingest import services as ingest
from apps.ingest.models import ImportRun, ImportStatus, RowAction
from apps.inventory.models import AppSource, Server

from .conftest import queued, signed_in
from .factories import apply, cmdb_row, csv_upload, import_cmdb, make_app, read, xlsx_upload

pytestmark = pytest.mark.django_db


def test_preview_changes_nothing_until_applied(administrator):
    run = read(xlsx_upload([cmdb_row("SRV-1", "APP-0001"), cmdb_row("SRV-2", "APP-0002")]), administrator)
    assert run.status == ImportStatus.PREVIEW
    assert run.summary["new"] == 2
    assert run.summary["new_app_ids"] == ["APP-0001", "APP-0002"]
    assert not Server.objects.exists()
    assert not Application.objects.exists()

    run = apply(run, administrator)
    assert run.status == ImportStatus.APPLIED
    srv = Server.objects.get(name_key="srv-1")
    assert srv.application.app_id == "APP-0001"
    assert srv.app_source == AppSource.CMDB
    assert srv.ip_addresses == ["192.0.2.10"]
    assert srv.attributes["u_ci_global_id"] == "CI-SRV-1"
    assert Application.objects.get(app_id="APP-0002").source == Source.CMDB
    assert run.summary["created_app_ids"] == ["APP-0001", "APP-0002"]
    assert AuditEvent.objects.filter(action="import.applied", actor=administrator).exists()
    assert AuditEvent.objects.filter(action="import.uploaded", actor=administrator).exists()


def test_upload_queues_reading_in_the_background(administrator, jobs, django_capture_on_commit_callbacks):
    with django_capture_on_commit_callbacks(execute=True):
        response = signed_in(administrator).post(
            reverse("ingest:list"), {"kind": "cmdb", "file": xlsx_upload([cmdb_row("SRV-1")])}
        )
    run = ImportRun.objects.get()
    assert response.url == reverse("ingest:detail", args=[run.pk])
    assert run.status == ImportStatus.QUEUED
    [job] = queued(jobs, "read_import")
    assert job["args"] == {"run_id": run.pk}


def test_updates_show_what_changed_and_unchanged_rows_stay_quiet(administrator):
    import_cmdb([cmdb_row("SRV-1"), cmdb_row("SRV-2")], administrator)
    run = read(xlsx_upload([cmdb_row("srv-1", os_version="10.0 (20349)"), cmdb_row("SRV-2")]), administrator)
    assert (run.summary["updated"], run.summary["unchanged"], run.summary["new"]) == (1, 1, 0)
    updated = run.rows.get(action=RowAction.UPDATED)
    assert updated.changes["os_version"] == ["10.0 (20348)", "10.0 (20349)"]
    assert updated.changes["name"] == ["SRV-1", "srv-1"]
    assert updated.changes["attributes"]["os_version"] == ["10.0 (20348)", "10.0 (20349)"]
    run = apply(run, administrator)
    assert Server.objects.get(name_key="srv-1").os_version == "10.0 (20349)"
    assert not run.rows.filter(action=RowAction.UNCHANGED).exists()


@pytest.mark.parametrize("app_id", ["APP-1/APP-2", "APP-1, APP-2", "APP-1 APP-2"])
def test_more_than_one_app_id_rejects_the_row(administrator, app_id):
    run = read(xlsx_upload([cmdb_row("SRV-1", app_id), cmdb_row("SRV-2")]), administrator)
    rejected = run.rows.get(action=RowAction.REJECTED)
    assert rejected.key == "SRV-1"
    assert "one App ID" in rejected.reason
    assert run.summary["new"] == 1


def test_duplicates_identical_merge_and_different_reject(administrator):
    rows = [
        cmdb_row("SRV-1"),
        cmdb_row("SRV-1"),  # identical: counted once
        cmdb_row("SRV-2", os="Linux"),
        cmdb_row("SRV-2", os="Windows"),  # differ: both rejected
    ]
    run = read(xlsx_upload(rows), administrator)
    assert run.summary["new"] == 1
    assert run.summary["duplicates_merged"] == 1
    assert run.summary["rejected"] == 2
    assert all("rows 4, 5" in r.reason for r in run.rows.filter(action=RowAction.REJECTED))


def test_empty_name_is_rejected(administrator):
    run = read(xlsx_upload([cmdb_row("SRV-1"), cmdb_row("", "APP-9")]), administrator)
    assert run.rows.get(action=RowAction.REJECTED).reason == "The name is empty."


def test_servers_missing_from_the_file_are_left_alone(administrator):
    import_cmdb([cmdb_row("SRV-1"), cmdb_row("SRV-2")], administrator)
    import_cmdb([cmdb_row("SRV-1", os="Changed")], administrator)
    assert Server.objects.get(name_key="srv-2").os == "Windows Server 2022 Datacenter"


def test_cmdb_app_id_wins_and_manual_one_is_kept_when_cmdb_has_none(administrator):
    manual_app = make_app("APP-MANUAL")
    import_cmdb([cmdb_row("SRV-1", ""), cmdb_row("SRV-2", "APP-0001")], administrator)
    srv1 = Server.objects.get(name_key="srv-1")
    srv1.application, srv1.app_source = manual_app, AppSource.MANUAL
    srv1.save()

    run = read(xlsx_upload([cmdb_row("SRV-1", ""), cmdb_row("SRV-2", "")]), administrator)
    # SRV-1 keeps its manual App ID; SRV-2 loses the App ID CMDB gave it.
    assert run.summary["app_changed"] == 1
    assert run.rows.get(key="SRV-2").changes["owner"] == ["APP-0001", ""]
    apply(run, administrator)
    srv1.refresh_from_db()
    assert srv1.application == manual_app and srv1.app_source == AppSource.MANUAL
    srv2 = Server.objects.get(name_key="srv-2")
    assert srv2.application is None and srv2.app_source == AppSource.NONE

    import_cmdb([cmdb_row("SRV-1", "APP-0001")], administrator)
    srv1.refresh_from_db()
    assert srv1.application.app_id == "APP-0001" and srv1.app_source == AppSource.CMDB


def test_app_ids_match_registered_ones_whatever_the_capitals(administrator):
    existing = make_app("APP-0001", "Existing")
    run = read(xlsx_upload([cmdb_row("SRV-1", "app-0001")]), administrator)
    assert run.summary["new_app_ids"] == []
    apply(run, administrator)
    assert Server.objects.get().application == existing
    assert Application.objects.count() == 1


def test_several_ips_are_split_and_invalid_text_ignored(administrator):
    import_cmdb([cmdb_row("SRV-1", ip_address="192.0.2.40,192.0.2.41; 2001:db8::1 n/a")], administrator)
    assert Server.objects.get().ip_addresses == ["192.0.2.40", "192.0.2.41", "2001:db8::1"]


def test_only_one_open_import_per_kind(administrator):
    read(xlsx_upload([cmdb_row("SRV-1")]), administrator)
    with pytest.raises(ingest.ImportRefused, match="still open"):
        ingest.start_import(kind="cmdb", upload=xlsx_upload([cmdb_row("SRV-2")]), user=administrator)


def test_preview_made_before_another_apply_is_refused(administrator):
    first = read(xlsx_upload([cmdb_row("SRV-1")]), administrator)
    # Simulate a second preview made while the first was open, then the first being applied.
    second = ImportRun.objects.create(kind="cmdb", original_name="b.xlsx", status=ImportStatus.PREVIEW)
    apply(first, administrator)
    with pytest.raises(ingest.ImportRefused, match="applied after this preview"):
        ingest.request_apply(run=second, user=administrator)


def test_discard_removes_staged_rows_and_file(administrator, django_capture_on_commit_callbacks):
    run = read(xlsx_upload([cmdb_row("SRV-1")]), administrator)
    path = Path(run.file.path)
    assert path.exists()
    with django_capture_on_commit_callbacks(execute=True):
        response = signed_in(administrator).post(reverse("ingest:discard", args=[run.pk]))
    assert response.url == reverse("ingest:list")
    run.refresh_from_db()
    assert run.status == ImportStatus.DISCARDED
    assert not run.rows.exists()
    assert not path.exists()
    assert not Server.objects.exists()


def test_unreadable_file_fails_with_a_reason(administrator):
    run = read(csv_upload([{"host": "x"}], headers=["host"]), administrator)
    assert run.status == ImportStatus.FAILED
    assert "required columns" in run.error
    # A failed import doesn't block the next one once discarded.
    ingest.discard_run(run=run, user=administrator)
    read(xlsx_upload([cmdb_row("SRV-1")]), administrator)


def test_wrong_file_type_is_refused_at_upload(administrator):
    from django.core.files.uploadedfile import SimpleUploadedFile

    response = signed_in(administrator).post(
        reverse("ingest:list"), {"kind": "cmdb", "file": SimpleUploadedFile("notes.pdf", b"%PDF")}
    )
    assert "Upload a CSV, .xlsx or .xlsm file." in response.content.decode()
    assert not ImportRun.objects.exists()


def test_preview_page_tabs_and_rejected_download(administrator):
    # CSV, because Excel would store the name as a real formula.
    run = read(csv_upload([cmdb_row("SRV-1"), cmdb_row("=HYPERLINK(1)", "A/B")]), administrator)
    client = signed_in(administrator)
    body = client.get(reverse("ingest:detail", args=[run.pk])).content.decode()
    assert "SRV-1" in body and "APP-0001" in body
    body = client.get(reverse("ingest:detail", args=[run.pk]), {"tab": "rejected"}).content.decode()
    assert "one App ID" in body
    csv_text = b"".join(client.get(reverse("ingest:rejected_csv", args=[run.pk])).streaming_content).decode()
    assert "'=HYPERLINK(1)" in csv_text  # can't run as a formula in Excel


def test_status_poll_reloads_when_done(administrator):
    run = read(xlsx_upload([cmdb_row("SRV-1")]), administrator)
    response = signed_in(administrator).get(reverse("ingest:status", args=[run.pk]))
    assert response.status_code == 204
    assert response["HX-Refresh"] == "true"


def test_waiting_import_shows_a_banner_to_administrators(administrator, operation):
    run = read(xlsx_upload([cmdb_row("SRV-1")]), administrator)
    assert f"import {run.pk}" in signed_in(administrator).get("/").content.decode()
    assert "waiting to be reviewed" not in signed_in(operation).get("/").content.decode()


@pytest.mark.parametrize("fixture", ["operation", "plain_user"])
def test_only_administrators_import(request, fixture):
    user = request.getfixturevalue(fixture)
    assert signed_in(user).get(reverse("ingest:list")).status_code == 403
