"""Purge all data: wipe Herald's records so the install is like new, but still usable.

Deleted: everything Herald learned or did (applications, contacts, cloud accounts, servers, findings, resolver teams,
false positives, notifications, imports and their uploaded files, dashboard totals, webhook deliveries, the audit log).
Kept: what makes Herald work (users and their roles, settings, service accounts and tokens, webhooks).

Every Herald model must be in PURGED or KEPT: a test fails when a new model is in neither, so adding a model forces a
decision here.
"""

import logging
import shutil
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.core import signing
from django.db import connection, transaction
from django.utils import timezone

from apps.accounts.models import User
from apps.api.models import ApiToken, RateWindow, ServiceAccount
from apps.applications.models import Application, CloudAccount, Contact
from apps.dashboard.models import FindingTotal, Refresh, WeeklyFlow
from apps.dispositions.models import Disposition, Evidence
from apps.dispositions.models import Event as DispositionEvent
from apps.findings.models import CloudFinding, QualysHost, ServerFinding, Vulnerability
from apps.ingest.models import ImportRun, StagedRecord, StagedRow
from apps.inventory.models import Server
from apps.notifications.models import FollowUp, FollowUpEvent, Notification, SendBatch
from apps.teams.models import ResolverTeam, RoutingRule, TeamChange
from apps.webhooks.models import Delivery, Webhook

from . import audit
from .locks import advisory_lock
from .models import AuditEvent, SiteSettings

log = logging.getLogger(__name__)

CONFIRM_PHRASE = "PURGE ALL DATA"
# Uploaded import files live here (ImportRun.file upload_to). Nothing else is stored under MEDIA_ROOT.
UPLOAD_SUBDIR = "imports"
LOCK_TIMEOUT_SECONDS = 15
PAGE_SIGNING_NAMESPACE = "herald.purge.page"


class AlreadyPurged(Exception):
    """Herald was purged after the page that asked for this purge was loaded (a double click, say)."""


def page_token():
    """A signed note of when the purge page was loaded, sent back with the form: see purge_all(loaded_at=)."""
    return signing.dumps(timezone.now().isoformat(), salt=PAGE_SIGNING_NAMESPACE)


def page_loaded_at(token):
    """When the page that made `token` was loaded. Raises signing.BadSignature for anything Herald didn't sign."""
    return datetime.fromisoformat(signing.loads(token, salt=PAGE_SIGNING_NAMESPACE))


@dataclass(frozen=True)
class Group:
    label: str
    description: str
    models: tuple = field(default=())


PURGED = (
    Group(
        "Applications and contacts",
        "Every App ID with its owners, support teams and notification contacts.",
        (Application, Contact),
    ),
    Group("Cloud accounts", "Cloud accounts and their App ID assignments.", (CloudAccount,)),
    Group("Servers", "The CMDB server inventory and App ID assignments.", (Server,)),
    Group(
        "Findings",
        "Cloud findings, server findings, Qualys hosts and the vulnerabilities they point to.",
        (CloudFinding, ServerFinding, QualysHost, Vulnerability),
    ),
    Group(
        "Resolver teams",
        "Resolver teams, their routing rules and the history of hand-overs.",
        (ResolverTeam, RoutingRule, TeamChange),
    ),
    Group(
        "False positives and risk acceptances",
        "Requests, decisions, evidence files and their history.",
        (Disposition, Evidence, DispositionEvent),
    ),
    Group(
        "Notifications and follow-ups",
        "Send batches, every email sent, follow-ups and their history.",
        (SendBatch, Notification, FollowUp, FollowUpEvent),
    ),
    Group(
        "Imports",
        "Import history, staged rows and the uploaded CMDB, Salus and Qualys files.",
        (ImportRun, StagedRow, StagedRecord),
    ),
    Group(
        "Dashboard totals",
        "Prepared counts and weekly trends. They are recounted, empty, after the purge.",
        (FindingTotal, WeeklyFlow, Refresh),
    ),
    Group(
        "Webhook deliveries",
        "The log of what was sent to webhook receivers (the webhooks themselves are kept).",
        (Delivery,),
    ),
    Group("Audit log", "Every audit entry. One new entry records who purged and when.", (AuditEvent,)),
)

KEPT = (
    Group(
        "Users and roles",
        "Every user account, including yours, with its role and password. You stay signed in.",
        (User,),
    ),
    Group(
        "Settings",
        "Findings policy (SLO days, Not seen, follow-up overdue, Salus account assignment) and email (SMTP server, password, "
        "sender, copy list).",
        (SiteSettings,),
    ),
    Group(
        "Service accounts and API tokens",
        "Other systems keep their access to the API.",
        (ServiceAccount, ApiToken, RateWindow),
    ),
    Group("Webhooks", "Receivers, their events and signing secrets.", (Webhook,)),
    Group("Sign-in records", "Failed sign-in counts and lockouts, kept by the sign-in protection.", ()),
)

# Queued jobs that point at a purged row by its ID. They are cancelled: IDs restart at 1 after a purge, so a stale
# job could otherwise act on a new row. Jobs that work on whatever is there (dashboard, routing) are left alone.
STALE_TASKS = (
    "apps.ingest.tasks.read_import",
    "apps.ingest.tasks.apply_import",
    "apps.notifications.tasks.send_batch",
    "apps.dispositions.tasks.email_requester",
    "apps.webhooks.tasks.deliver_webhook",
)


def purged_tables():
    """The purged models' tables, plus the many-to-many tables Django made for them."""
    tables = []
    for group in PURGED:
        for model in group.models:
            tables.append(model._meta.db_table)
            for m2m in model._meta.local_many_to_many:
                through = m2m.remote_field.through
                if through._meta.auto_created:
                    tables.append(through._meta.db_table)
    return tables


def counts():
    """{group label: rows} for what a purge deletes."""
    return {group.label: sum(m.objects.count() for m in group.models) for group in PURGED}


def upload_dir():
    return Path(settings.MEDIA_ROOT) / UPLOAD_SUBDIR


def upload_file_count():
    root = upload_dir()
    return sum(1 for p in root.rglob("*") if p.is_file()) if root.is_dir() else 0


def busy_work():
    """Imports being read or applied and batches being sent: what a purge would cut short."""
    from apps.ingest.models import BUSY_STATUSES
    from apps.notifications.models import BatchStatus

    return {
        "imports": ImportRun.objects.filter(status__in=BUSY_STATUSES).count(),
        "batches": SendBatch.objects.filter(status__in=[BatchStatus.QUEUED, BatchStatus.RUNNING]).count(),
    }


@dataclass
class Result:
    rows: dict
    files: int
    files_error: str
    jobs_cancelled: int
    audit_event: AuditEvent

    @property
    def total_rows(self):
        return sum(self.rows.values())


def _cancel_stale_jobs(cursor):
    cursor.execute(
        "UPDATE procrastinate_jobs SET status = 'cancelled' WHERE status = 'todo' AND task_name = ANY(%s)",
        [list(STALE_TASKS)],
    )
    return cursor.rowcount


def purge_all(*, actor, request=None, loaded_at=None):
    """Delete every Herald record listed in PURGED in one transaction, then the uploaded import files.

    Uses TRUNCATE ... RESTART IDENTITY without CASCADE: PostgreSQL refuses (and nothing is deleted) if a kept table
    still pointed at a purged one, so a purge can never reach further than the list above.

    Purges run one at a time. With `loaded_at` (when the purge page was loaded), raises AlreadyPurged instead of
    purging again if Herald was purged since: a second click would otherwise delete the first purge's audit entry.
    """
    if connection.vendor != "postgresql":  # pragma: no cover - Herald runs on PostgreSQL only
        raise RuntimeError("Purging needs PostgreSQL.")
    files = upload_file_count()
    tables = ", ".join(connection.ops.quote_name(t) for t in purged_tables())
    with transaction.atomic():
        with connection.cursor() as cursor:
            # Django's foreign keys are checked at commit. Check what this transaction already wrote now, because
            # PostgreSQL won't truncate a table with checks still waiting.
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
            # Locking these tables waits for every query on them to finish, and blocks Herald while it waits. Give
            # up instead (nothing is deleted) if something holds them for long, such as a big import being applied.
            cursor.execute("SET LOCAL lock_timeout = %s", [f"{LOCK_TIMEOUT_SECONDS}s"])
            advisory_lock("purge")
            if (
                loaded_at
                and AuditEvent.objects.filter(action="data.purged", created_at__gt=loaded_at).exists()
            ):
                raise AlreadyPurged
            # Lock first and count after, so the counts are what is truncated even if something wrote meanwhile.
            cursor.execute(f"LOCK TABLE {tables} IN ACCESS EXCLUSIVE MODE")
            rows = counts()
            cursor.execute(f"TRUNCATE TABLE {tables} RESTART IDENTITY")
            jobs_cancelled = _cancel_stale_jobs(cursor)
        event = audit.record(
            "data.purged",
            actor=actor,
            request=request,
            rows=rows,
            total_rows=sum(rows.values()),
            upload_files=files,
            jobs_cancelled=jobs_cancelled,
        )
        from apps.dashboard.services import request_refresh

        request_refresh()
    files_error = ""
    root = upload_dir()
    if root.exists():
        try:
            shutil.rmtree(root)
        except OSError as exc:
            log.warning("Purge: could not remove uploaded files in %s: %s", root, exc)
            files_error = f"{type(exc).__name__}: {exc}"
    log.warning("All data purged by %s: %s rows, %s uploaded files", actor, sum(rows.values()), files)
    return Result(
        rows=rows, files=files, files_error=files_error, jobs_cancelled=jobs_cancelled, audit_event=event
    )
