"""Import lifecycle: upload -> read (worker) -> preview -> apply (worker) or discard."""

import logging
from pathlib import Path

from django.conf import settings
from django.db import connection, transaction
from django.utils import timezone

from apps.core import audit
from apps.dashboard.services import request_refresh
from apps.dispositions.services import request_sync as request_disposition_sync
from apps.teams.routing import request_apply as request_routing
from apps.webhooks import services as webhooks

from .adapters import get_adapter
from .models import OPEN_STATUSES, ImportRun, ImportStatus, RowAction
from .reader import ALLOWED_SUFFIXES, FileProblem, open_table

log = logging.getLogger(__name__)


class ImportRefused(Exception):
    """Shown to the user as is."""


def _lock_kind(kind):
    """Serialise starts and applies of one kind of import across web and worker processes."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", [f"herald-import-{kind}"])


def latest_applied(kind):
    return (
        ImportRun.objects.filter(kind=kind, status=ImportStatus.APPLIED)
        .order_by("-applied_at", "-id")
        .first()
    )


def open_run(kind):
    return ImportRun.objects.filter(kind=kind, status__in=OPEN_STATUSES).first()


def start_import(*, kind, upload, user, request=None):
    suffix = Path(upload.name).suffix.lower()
    if suffix not in ALLOWED_SUFFIXES:
        raise ImportRefused("Upload a CSV, .xlsx or .xlsm file.")
    limit = settings.HERALD_MAX_UPLOAD_MB * 1024 * 1024
    if upload.size > limit:
        raise ImportRefused(f"The file is larger than {settings.HERALD_MAX_UPLOAD_MB} MB.")
    with transaction.atomic():
        _lock_kind(kind)
        existing = open_run(kind)
        if existing:
            raise ImportRefused(
                f"Import {existing.pk} ({existing.original_name}) is still open. Apply or discard it first."
            )
        run = ImportRun.objects.create(
            kind=kind,
            file=upload,
            original_name=Path(upload.name).name[:255],
            size=upload.size,
            uploaded_by=user,
        )
        audit.record(
            "import.uploaded", actor=user, request=request, target=run, kind=kind, file=run.original_name
        )
        transaction.on_commit(lambda: _defer("read_import", run.pk))
    return run


def _defer(task_name, run_id):
    from . import tasks

    getattr(tasks, task_name).defer(run_id=run_id)


def _fail(run, message):
    run.status = ImportStatus.FAILED
    run.error = message
    run.save(update_fields=["status", "error"])
    audit.record("import.failed", target=run, actor_label="worker", error=message[:500])


def read_run(run_id):
    """Worker: read the file into a preview."""
    with transaction.atomic():
        run = ImportRun.objects.select_for_update().get(pk=run_id)
        if run.status != ImportStatus.QUEUED:
            log.info("Import %s is %s, not reading it", run_id, run.status)
            return
        run.status = ImportStatus.READING
        run.save(update_fields=["status"])

    adapter = get_adapter(run.kind)
    try:
        with transaction.atomic():
            run.rows.all().delete()
            run.records.all().delete()
            run.based_on = latest_applied(run.kind)
            with open_table(run.file.path, adapter.columns, run.original_name) as table:
                run.header_row = table.header_row
                run.summary = adapter.stage(run, table)
            run.row_count = run.rows.count()
            run.status = ImportStatus.PREVIEW
            run.read_at = timezone.now()
            run.error = ""
            run.save()
    except FileProblem as exc:
        _fail(run, str(exc))
    except Exception as exc:
        log.exception("Reading import %s failed", run_id)
        _fail(run, f"Herald couldn't read this file ({type(exc).__name__}). The worker log has the details.")


def _stale_reason(run):
    latest = latest_applied(run.kind)
    if (latest.pk if latest else None) != run.based_on_id:
        return "Another file of this kind was applied after this preview was made. Upload this file again."
    return None


def request_apply(*, run, user, request=None):
    with transaction.atomic():
        _lock_kind(run.kind)
        run = ImportRun.objects.select_for_update().get(pk=run.pk)
        if run.status != ImportStatus.PREVIEW:
            raise ImportRefused("Only an import that is ready for review can be applied.")
        reason = _stale_reason(run)
        if reason:
            raise ImportRefused(reason)
        run.status = ImportStatus.APPLYING
        run.finished_by = user
        run.error = ""
        run.save(update_fields=["status", "finished_by", "error"])
        audit.record("import.apply_requested", actor=user, request=request, target=run)
        transaction.on_commit(lambda: _defer("apply_import", run.pk))
    return run


def apply_run(run_id):
    """Worker: make the preview live, all or nothing."""
    adapter = None
    try:
        with transaction.atomic():
            run = ImportRun.objects.select_for_update().get(pk=run_id)
            if run.status != ImportStatus.APPLYING:
                log.info("Import %s is %s, not applying it", run_id, run.status)
                return
            _lock_kind(run.kind)
            reason = _stale_reason(run)
            if reason:
                raise ImportRefused(reason)
            adapter = get_adapter(run.kind)
            run.summary = adapter.apply(run)
            run.status = ImportStatus.APPLIED
            run.applied_at = timezone.now()
            run.save(update_fields=["summary", "status", "applied_at"])
            # Unchanged rows only matter for the preview.
            run.rows.filter(action=RowAction.UNCHANGED).delete()
            run.records.all().delete()
            audit.record("import.applied", actor=run.finished_by, target=run, **_counts(run.summary))
            request_refresh()
            request_routing()
            request_disposition_sync()
            webhooks.emit(
                "import.applied",
                {
                    "import_id": run.pk,
                    "kind": run.kind,
                    "applied_at": run.applied_at.isoformat(),
                    "counts": _counts(run.summary),
                },
            )
    except Exception as exc:
        if not isinstance(exc, ImportRefused):
            log.exception("Applying import %s failed", run_id)
        message = (
            str(exc)
            if isinstance(exc, ImportRefused)
            else f"Apply failed ({type(exc).__name__}). Nothing was changed. The worker log has the details."
        )
        ImportRun.objects.filter(pk=run_id).update(status=ImportStatus.PREVIEW, error=message)


def _counts(summary):
    return {k: v for k, v in summary.items() if isinstance(v, int)}


def discard_run(*, run, user, request=None):
    with transaction.atomic():
        run = ImportRun.objects.select_for_update().get(pk=run.pk)
        if run.status not in {ImportStatus.PREVIEW, ImportStatus.FAILED, ImportStatus.QUEUED}:
            raise ImportRefused("This import can't be discarded now.")
        run.status = ImportStatus.DISCARDED
        run.finished_by = user
        run.save(update_fields=["status", "finished_by"])
        run.rows.all().delete()
        run.records.all().delete()
        audit.record("import.discarded", actor=user, request=request, target=run)
        if run.file:
            transaction.on_commit(lambda: run.file.delete(save=False))
    return run
