"""False positives and risk acceptances: asking, deciding, and keeping findings in line with what was approved.

Someone who can see findings asks, with an explanation and evidence (false positive) or an exception RITM (risk
accepted). Another Administrator approves or rejects; nobody decides their own request. An approved one sets the
findings' `disposition`, which takes them out of counts, SLO figures, dashboards and emails. Every approval has a
review date, after which the findings count again unless it is renewed. A finding that was fixed and comes back
counts again: imports clear its disposition. A wider scope ("this QID on one application" or "everywhere") also
covers matching findings found later.
"""

import logging
from datetime import timedelta
from pathlib import Path

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Count, Q
from django.utils import timezone

from apps.accounts.roles import has_capability
from apps.core import audit
from apps.dashboard.services import request_refresh
from apps.webhooks import services as webhooks

from .models import CLOSED, Action, Disposition, Event, Evidence, Kind, Scope, Status

log = logging.getLogger(__name__)

REVIEW_DEFAULT_DAYS = 90
REVIEW_MAX_DAYS = 180
REMINDER_DAYS = 14
MAX_FINDINGS = 500
EVIDENCE_MAX_BYTES = 10 * 1024 * 1024
EVIDENCE_MAX_FILES = 5
EVIDENCE_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".txt", ".log", ".csv", ".json", ".xml", ".docx", ".xlsx", ".msg",
    ".eml", ".zip",
}  # fmt: skip
INLINE_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif"}
SOURCES = ("cloud", "server")


def finding_model(source):
    from apps.findings.models import CloudFinding, ServerFinding

    return CloudFinding if source == "cloud" else ServerFinding


def _app_path(source):
    return "application" if source == "cloud" else "host__server__application"


def app_of(source, finding):
    app = (
        finding.application
        if source == "cloud"
        else (finding.host.server and finding.host.server.application)
    )
    return app.app_id if app else ""


def _app_pk(source, finding):
    return (
        finding.application_id
        if source == "cloud"
        else (finding.host.server and finding.host.server.application_id)
    )


def default_review_by():
    return timezone.localdate() + timedelta(days=REVIEW_DEFAULT_DAYS)


def latest_review_by():
    return timezone.localdate() + timedelta(days=REVIEW_MAX_DAYS)


# Who sees and does what -------------------------------------------------------------------------------------------


def can_decide(user, disposition):
    """Approve, reject or renew: an Administrator who didn't ask for it."""
    return has_capability(user, "dispositions.decide") and disposition.requested_by_id != user.pk


def visible(user):
    """Staff see every request. Others see their own, their applications' and their resolver teams'."""
    from apps.applications.selectors import visible_applications
    from apps.teams.selectors import teams_of

    qs = Disposition.objects.select_related("requested_by", "decided_by", "team", "application")
    if has_capability(user, "applications.view_all"):
        return qs
    condition = Q(requested_by=user) | Q(team__in=teams_of(user))
    for app_id in visible_applications(user).values_list("app_id", flat=True):
        condition |= Q(app_ids__contains=[app_id])
    return qs.filter(condition)


def _visible_findings(user, source):
    from apps.findings.selectors import visible_cloud_findings, visible_server_findings

    return visible_cloud_findings(user) if source == "cloud" else visible_server_findings(user)


# The findings a request covers ------------------------------------------------------------------------------------


def selection(user, source, ids):
    """The ticked findings this user may see that are open and still counted."""
    ids = list(dict.fromkeys(int(i) for i in ids if str(i).isdigit()))
    if not ids:
        raise ValidationError("Tick at least one open finding.")
    if len(ids) > MAX_FINDINGS:
        raise ValidationError(f"Choose at most {MAX_FINDINGS} findings at a time.")
    related = (
        ("vulnerability", "application", "resolver_team")
        if source == "cloud"
        else ("vulnerability", "host__server__application", "resolver_team")
    )
    rows = list(
        _visible_findings(user, source)
        .select_related(*related)
        .filter(pk__in=ids, status="open", disposition__isnull=True)
        .order_by("-severity", "id")
    )
    if not rows:
        raise ValidationError("None of those findings is open and still counted, or you can't see them.")
    return rows


def matching(source, scope, vulnerability_id, application_id=None):
    """Every finding of a wider scope, whatever its status."""
    qs = finding_model(source).objects.filter(vulnerability_id=vulnerability_id)
    return qs.filter(**{f"{_app_path(source)}_id": application_id}) if scope == Scope.APP else qs


def scope_options(user, source, findings):
    """The scopes this selection can have, with how many open, counted findings each covers now."""
    vulns = {f.vulnerability_id for f in findings}
    apps = {_app_pk(source, f) for f in findings}
    noun = "server" if source == "server" else "cloud asset"
    count = len(findings)
    options = [
        {
            "value": Scope.FINDINGS,
            "allowed": True,
            "count": count,
            "label": "Only this finding" if count == 1 else f"Only these {count} findings",
            "note": "",
        }
    ]
    if len(vulns) != 1:
        return options
    vuln = findings[0].vulnerability
    label = vuln.key.replace("QID-", "QID ")
    if len(apps) == 1 and None not in apps:
        n = matching(source, Scope.APP, vuln.pk, next(iter(apps))).filter(
            status="open", disposition__isnull=True
        )
        n = n.count()
        options.append(
            {
                "value": Scope.APP,
                "allowed": True,
                "count": n,
                "label": f"{label} on every {noun} of {app_of(source, findings[0])}",
                "note": f"{n} open now, and any found later",
            }
        )
    everywhere = matching(source, Scope.EVERYWHERE, vuln.pk).filter(status="open", disposition__isnull=True)
    n = everywhere.count()
    app_count = everywhere.values(_app_path(source)).distinct().count()
    admin = has_capability(user, "dispositions.decide")
    options.append(
        {
            "value": Scope.EVERYWHERE,
            "allowed": admin,
            "count": n,
            "label": f"{label} on every {noun}",
            "note": f"{n} open now on {app_count} application{'s' if app_count != 1 else ''}, and any found later"
            + ("" if admin else " · Administrators only"),
        }
    )
    return options


# Asking -----------------------------------------------------------------------------------------------------------


def check_evidence(files):
    if len(files) > EVIDENCE_MAX_FILES:
        raise ValidationError(f"Attach at most {EVIDENCE_MAX_FILES} files.")
    for upload in files:
        if Path(upload.name).suffix.lower() not in EVIDENCE_EXTENSIONS:
            raise ValidationError(
                f"{upload.name}: attach a screenshot, PDF, text, Office, email or zip file."
            )
        if upload.size > EVIDENCE_MAX_BYTES:
            raise ValidationError(f"{upload.name} is larger than {EVIDENCE_MAX_BYTES // (1024 * 1024)} MB.")


@transaction.atomic
def create(
    *, actor, source, findings, kind, scope, explanation, review_by, reason="", ritm="", evidence_link="",
    files=(), request=None,
):  # fmt: skip
    """Record a request. Nothing changes until an Administrator approves it."""
    options = {o["value"]: o for o in scope_options(actor, source, findings)}
    if scope not in options or not options[scope]["allowed"]:
        raise ValidationError("Choose what the request applies to.")
    if not explanation.strip():
        raise ValidationError("Explain why.")
    if not timezone.localdate() < review_by <= latest_review_by():
        raise ValidationError(f"Pick a review date within the next {REVIEW_MAX_DAYS} days.")
    if kind == Kind.FALSE_POSITIVE and not (files or evidence_link.strip()):
        raise ValidationError("Attach evidence or give a link to it. A false positive needs proof.")
    if kind == Kind.RISK_ACCEPTED and not ritm.strip():
        raise ValidationError(
            "Give the exception RITM. Risk acceptance goes through the exception process first."
        )
    check_evidence(files)
    first = findings[0]
    shared = first.vulnerability if len({f.vulnerability_id for f in findings}) == 1 else None
    teams = {f.resolver_team_id for f in findings}
    application = None
    if scope == Scope.FINDINGS:
        members = [f.pk for f in findings]
        app_ids = sorted({app_of(source, f) for f in findings} - {""})
    else:
        application_id = _app_pk(source, first) if scope == Scope.APP else None
        covered = matching(source, scope, shared.pk, application_id).filter(
            status="open", disposition__isnull=True
        )
        members = list(covered.values_list("pk", flat=True))
        app_ids = sorted(
            set(covered.values_list(f"{_app_path(source)}__app_id", flat=True).distinct()) - {None, ""}
        )
        if scope == Scope.APP:
            from apps.applications.models import Application

            application = Application.objects.get(pk=application_id)
    disposition = Disposition.objects.create(
        kind=kind,
        source=source,
        scope=scope,
        vulnerability=shared,
        key=shared.key if shared else "",
        title=((shared.title or shared.description) if shared else "")[:2000],
        application=application,
        app_ids=app_ids,
        team_id=next(iter(teams)) if len(teams) == 1 else None,
        reason=reason if kind == Kind.FALSE_POSITIVE else "",
        explanation=explanation.strip(),
        ritm=ritm.strip(),
        evidence_link=evidence_link.strip(),
        review_by=review_by,
        finding_count=len(members),
        requested_by=actor,
    )
    through = disposition.members.through
    field = f"{'server' if source == 'server' else 'cloud'}finding_id"
    for start in range(0, len(members), 5000):
        through.objects.bulk_create(
            [through(disposition_id=disposition.pk, **{field: pk}) for pk in members[start : start + 5000]],
            ignore_conflicts=True,
        )
    for upload in files:
        Evidence.objects.create(
            disposition=disposition,
            name=Path(upload.name).name[:255],
            content_type=(upload.content_type or "")[:100],
            size=upload.size,
            data=upload.read(),
            uploaded_by=actor,
        )
    _event(disposition, Action.REQUESTED, actor, review_by=review_by)
    audit.record(
        "disposition.requested",
        actor=actor,
        target=disposition,
        request=request,
        kind=kind,
        scope=scope,
        findings=len(members),
    )
    return disposition


def _event(disposition, action, user=None, comment="", review_by=None):
    return Event.objects.create(
        disposition=disposition, action=action, user=user, comment=comment, review_by=review_by
    )


def _changed(disposition, action, actor, request=None, comment="", email=True):
    """After a decision: audit, recount the dashboard, tell other systems and the requester."""
    audit.record(f"disposition.{action}", actor=actor, target=disposition, request=request, comment=comment)
    request_refresh()
    webhooks.emit(
        "disposition.changed",
        {
            "id": disposition.pk,
            "kind": disposition.kind,
            "status": disposition.status,
            "action": action,
            "source": disposition.source,
            "scope": disposition.scope,
            "key": disposition.key,
            "app_ids": disposition.app_ids,
            "review_by": disposition.review_by.isoformat(),
            "active_count": disposition.active_count,
        },
    )
    if email:
        from .tasks import email_requester

        transaction.on_commit(
            lambda: email_requester.defer(
                disposition_id=disposition.pk,
                action=action,
                actor_id=actor.pk if actor else None,
                comment=comment,
            )
        )


# Deciding ---------------------------------------------------------------------------------------------------------


def _locked(disposition):
    return Disposition.objects.select_for_update().get(pk=disposition.pk)


@transaction.atomic
def approve(*, actor, disposition, comment="", request=None):
    if not can_decide(actor, disposition):
        raise ValidationError("Another Administrator must approve this. Nobody approves their own request.")
    disposition = _locked(disposition)
    if not disposition.is_pending:
        raise ValidationError("This request was already decided.")
    if disposition.review_by <= timezone.localdate():
        raise ValidationError("Its review date has passed. Ask again with a new review date.")
    disposition.status, disposition.decided_by, disposition.decided_at = (
        Status.APPROVED,
        actor,
        timezone.now(),
    )
    disposition.save(update_fields=["status", "decided_by", "decided_at", "updated_at"])
    _event(disposition, Action.APPROVED, actor, comment.strip(), disposition.review_by)
    apply(disposition)
    _changed(disposition, "approved", actor, request, comment.strip())
    return disposition


@transaction.atomic
def reject(*, actor, disposition, comment, request=None):
    comment = (comment or "").strip()
    if not comment:
        raise ValidationError("Say why it's rejected. The requester gets your comment.")
    if not can_decide(actor, disposition):
        raise ValidationError("Another Administrator must decide this. Nobody decides their own request.")
    disposition = _locked(disposition)
    if not disposition.is_pending:
        raise ValidationError("This request was already decided.")
    now = timezone.now()
    disposition.status, disposition.decided_by, disposition.decided_at, disposition.closed_at = (
        Status.REJECTED, actor, now, now,
    )  # fmt: skip
    disposition.save(update_fields=["status", "decided_by", "decided_at", "closed_at", "updated_at"])
    _event(disposition, Action.REJECTED, actor, comment)
    _changed(disposition, "rejected", actor, request, comment)
    return disposition


@transaction.atomic
def withdraw(*, actor, disposition, request=None):
    disposition = _locked(disposition)
    if disposition.requested_by_id != actor.pk:
        raise ValidationError("Only the person who asked can withdraw a request.")
    if not disposition.is_pending:
        raise ValidationError("Only a request waiting for approval can be withdrawn.")
    disposition.status, disposition.closed_at = Status.WITHDRAWN, timezone.now()
    disposition.save(update_fields=["status", "closed_at", "updated_at"])
    _event(disposition, Action.WITHDRAWN, actor)
    audit.record("disposition.withdrawn", actor=actor, target=disposition, request=request)
    return disposition


@transaction.atomic
def renew(*, actor, disposition, review_by, comment="", request=None):
    if not can_decide(actor, disposition):
        raise ValidationError("Another Administrator must renew this. Nobody renews their own request.")
    if review_by is None or not timezone.localdate() < review_by <= latest_review_by():
        raise ValidationError(f"Pick a review date within the next {REVIEW_MAX_DAYS} days.")
    disposition = _locked(disposition)
    if not disposition.is_approved:
        raise ValidationError("Only an approved one can be renewed. Ask again with a new request.")
    disposition.review_by, disposition.reminded_at = review_by, None
    disposition.save(update_fields=["review_by", "reminded_at", "updated_at"])
    _event(disposition, Action.RENEWED, actor, (comment or "").strip(), review_by)
    _changed(disposition, "renewed", actor, request, (comment or "").strip(), email=False)
    return disposition


@transaction.atomic
def revoke(*, actor, disposition, comment, request=None):
    comment = (comment or "").strip()
    if not comment:
        raise ValidationError("Say why it's revoked. The requester gets your comment.")
    if not has_capability(actor, "dispositions.decide"):
        raise ValidationError("Only Administrators can revoke.")
    disposition = _locked(disposition)
    if not disposition.is_approved:
        raise ValidationError("Only an approved one can be revoked.")
    release(disposition)
    disposition.status, disposition.closed_at = Status.REVOKED, timezone.now()
    disposition.save(update_fields=["status", "closed_at", "active_count", "updated_at"])
    _event(disposition, Action.REVOKED, actor, comment)
    _changed(disposition, "revoked", actor, request, comment)
    return disposition


# Applying ---------------------------------------------------------------------------------------------------------


def _targets(disposition):
    model = finding_model(disposition.source)
    if disposition.scope == Scope.FINDINGS:
        return model.objects.filter(dispositions=disposition)
    return matching(
        disposition.source, disposition.scope, disposition.vulnerability_id, disposition.application_id
    )


def apply(disposition):
    """Stop counting the open findings an approved request covers. A finding another request covers keeps that."""
    model = finding_model(disposition.source)
    model.objects.filter(
        pk__in=_targets(disposition).filter(status="open", disposition__isnull=True).values("pk")
    ).update(disposition=disposition, updated_at=timezone.now())
    disposition.active_count = model.objects.filter(disposition=disposition).count()
    disposition.save(update_fields=["active_count"])


def release(disposition):
    finding_model(disposition.source).objects.filter(disposition=disposition).update(
        disposition=None, updated_at=timezone.now()
    )
    disposition.active_count = 0


def sync(source):
    """Daily and after imports: end approvals past their review date, extend wider scopes to new matches, and note
    findings that came back after a fix (imports already made them count again)."""
    model = finding_model(source)
    today, now = timezone.localdate(), timezone.now()
    changed = 0
    for disposition in Disposition.objects.filter(source=source, status=Status.APPROVED, review_by__lt=today):
        release(disposition)
        disposition.status, disposition.closed_at = Status.EXPIRED, now
        disposition.save(update_fields=["status", "closed_at", "active_count", "updated_at"])
        comment = "Not renewed by its review date. The findings count again."
        _event(disposition, Action.EXPIRED, comment=comment)
        _changed(disposition, "expired", None, comment=comment)
        changed += 1
    for disposition in Disposition.objects.filter(source=source, status=Status.APPROVED):
        if disposition.scope != Scope.FINDINGS:
            current = _targets(disposition)
            # A server moved to another application leaves an app-wide one behind.
            changed += (
                model.objects.filter(disposition=disposition)
                .exclude(pk__in=current.values("pk"))
                .update(disposition=None, updated_at=now)
            )
            changed += model.objects.filter(
                pk__in=current.filter(status="open", disposition__isnull=True).values("pk")
            ).update(disposition=disposition, updated_at=now)
        holders = model.objects.filter(disposition=disposition).count()
        if holders == disposition.active_count:
            continue
        changed += 1
        if disposition.scope == Scope.FINDINGS and holders < disposition.active_count:
            back = disposition.active_count - holders
            if holders == 0:
                disposition.status, disposition.closed_at = Status.CLEARED, now
                comment = "Every finding was fixed and then found again in a newer scan, so they count again."
                _event(disposition, Action.CLEARED, comment=comment)
            else:
                comment = (
                    f"{back} finding{'s were' if back != 1 else ' was'} fixed and then found again, so "
                    f"{'they count' if back != 1 else 'it counts'} again."
                )
                _event(disposition, Action.CAME_BACK, comment=comment)
        disposition.active_count = holders
        disposition.save(update_fields=["status", "closed_at", "active_count", "updated_at"])
    return changed


def sync_all():
    changed = sum(sync(source) for source in SOURCES)
    if changed:
        request_refresh()
    return changed


def request_sync():
    """Run sync in the worker once the current transaction commits (after imports). Repeated requests collapse."""
    from .tasks import sync_dispositions

    def defer():
        try:
            sync_dispositions.defer()
        except Exception as exc:  # AlreadyEnqueued
            if type(exc).__name__ != "AlreadyEnqueued":
                raise

    transaction.on_commit(defer)


def due_reminders():
    """Approvals that reach their review date within 14 days and whose requester wasn't reminded yet."""
    soon = timezone.localdate() + timedelta(days=REMINDER_DAYS)
    return Disposition.objects.filter(status=Status.APPROVED, review_by__lte=soon, reminded_at__isnull=True)


# Reading ----------------------------------------------------------------------------------------------------------


def pending_q(source):
    """Findings that wait in a request for approval."""
    through = finding_model(source).dispositions.through
    field = f"{'server' if source == 'server' else 'cloud'}finding_id"
    return Q(pk__in=through.objects.filter(disposition__status=Status.PENDING).values(field))


def filter_findings(qs, source, value):
    """The findings lists' "Counted" filter."""
    if value == "counted":
        return qs.filter(disposition__isnull=True)
    if value in Kind.values:
        return qs.filter(disposition__kind=value)
    if value == "excluded":
        return qs.filter(disposition__isnull=False)
    if value == "pending":
        return qs.filter(pending_q(source), disposition__isnull=True)
    if value.isdigit():
        return qs.filter(disposition_id=int(value))
    return qs


def mark_pending(source, rows):
    """Set row.pending_request on table rows that wait in a request."""
    through = finding_model(source).dispositions.through
    field = f"{'server' if source == 'server' else 'cloud'}finding_id"
    ids = [row.pk for row in rows if row.status == "open" and not row.disposition_id]
    pending = {}
    for finding_id, disposition_id in (
        through.objects.filter(**{f"{field}__in": ids}, disposition__status=Status.PENDING)
        .order_by("disposition_id")
        .values_list(field, "disposition_id")
    ):
        pending.setdefault(finding_id, disposition_id)
    for row in rows:
        row.pending_request = pending.get(row.pk)
    return rows


def tab_counts(qs):
    soon = timezone.localdate() + timedelta(days=30)
    return qs.aggregate(
        pending=Count("pk", filter=Q(status=Status.PENDING)),
        approved=Count("pk", filter=Q(status=Status.APPROVED)),
        expiring=Count("pk", filter=Q(status=Status.APPROVED, review_by__lte=soon)),
        closed=Count("pk", filter=Q(status__in=CLOSED)),
    )


def covered(disposition):
    """The findings on a request's page: those it stops counting once approved, else those it was asked for."""
    model = finding_model(disposition.source)
    if disposition.is_approved:
        qs = model.objects.filter(disposition=disposition)
    else:
        qs = model.objects.filter(dispositions=disposition)
    if disposition.source == "server":
        return qs.select_related("vulnerability", "host__server__application").order_by("-severity", "id")
    return qs.select_related("vulnerability", "application", "account").order_by("-severity", "id")


def evidence_headers(evidence):
    suffix = Path(evidence.name).suffix.lower()
    inline = suffix in INLINE_TYPES
    safe = "".join(c if c.isalnum() or c in "._- " else "_" for c in evidence.name) or "evidence"
    return INLINE_TYPES.get(
        suffix, "application/octet-stream"
    ), f'{"inline" if inline else "attachment"}; filename="{safe}"'
