"""False positives and risk acceptances: vulnerabilities Herald stops counting once an Administrator approves.

Someone who can see the vulnerabilities asks, with an explanation and evidence. Another Administrator approves or
rejects; nobody approves their own request. An approved one sets the findings' `disposition`, which takes them out
of counts, SLO figures and emails. Every approval has a review date, after which the findings count again unless
someone renews it. A finding that was fixed and later comes back counts again too: imports clear its disposition.
"""
import logging
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.db import transaction
from django.db.models import Count, Q
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from accounts.permissions import visible_app_ids

from .models import (
    CONTAINERS, SERVERS, CveRecord, Disposition, DispositionEvent, DispositionEvidence, Vulnerability,
)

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
}
INLINE_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif"}


class DispositionError(ValueError):
    pass


def finding_model(module):
    from .teams import finding_model as model

    return model(module)


def app_of(module, finding):
    return (finding.server.app_id if module == SERVERS else finding.owner_app_id) or ""


def key_of(module, finding):
    return finding.qid if module == SERVERS else finding.cve


def title_of(module, finding):
    return finding.title if module == SERVERS else (finding.cve_description or finding.package)


def default_review_by():
    return timezone.localdate() + timedelta(days=REVIEW_DEFAULT_DAYS)


def latest_review_by():
    return timezone.localdate() + timedelta(days=REVIEW_MAX_DAYS)


# --- who sees and does what -----------------------------------------------------------------


def _team_ids(user):
    from .teams import scoped_teams

    return set(scoped_teams(user).values_list("pk", flat=True))


def can_request(user, module, findings):
    """Anyone who can see a vulnerability may ask: its application's people, or the resolver team handling it."""
    if user.can_view_all:
        return True
    apps = visible_app_ids(user) or set()
    teams = _team_ids(user)
    return all(app_of(module, f) in apps or (f.resolver_team_id and f.resolver_team_id in teams) for f in findings)


def scoped(user):
    """The requests this user may see: all of them for the roles that see every App ID, otherwise their own, their
    applications' and their teams'."""
    qs = Disposition.objects.select_related("requested_by", "decided_by", "team")
    if user.can_view_all:
        return qs
    condition = Q(requested_by=user) | Q(team__in=_team_ids(user))
    for app_id in visible_app_ids(user) or ():
        condition |= Q(app_id=app_id) | Q(app_ids__contains=[app_id])
    return qs.filter(condition)


def can_decide(user, disposition):
    """Approve, reject, renew or revoke: an Administrator who didn't ask for it."""
    return user.is_admin and disposition.requested_by_id != user.pk


# --- the findings a request covers -----------------------------------------------------------


def selection(module, ids):
    """The open vulnerabilities ticked, not yet approved as a false positive or risk accepted."""
    ids = list(dict.fromkeys(int(i) for i in ids if str(i).isdigit()))
    if not ids:
        raise DispositionError("Tick at least one open vulnerability.")
    if len(ids) > MAX_FINDINGS:
        raise DispositionError(f"Choose at most {MAX_FINDINGS} vulnerabilities at a time.")
    model = finding_model(module)
    related = ("server", "resolver_team") if module == SERVERS else ("cve_ref", "package_ref", "asset_ref", "context", "resolver_team")
    rows = list(model.objects.select_related(*related).filter(pk__in=ids, status="open", disposition__isnull=True))
    if not rows:
        raise DispositionError("None of those vulnerabilities is open and still counted.")
    return rows


def matching(module, scope, key, app_id=""):
    """Every finding a scoped request matches, whatever its status."""
    model = finding_model(module)
    if module == SERVERS:
        qs = model.objects.filter(qid=key)
        return qs.filter(server__app_id=app_id) if scope == Disposition.APP else qs
    qs = model.objects.filter(cve_ref__in=CveRecord.objects.filter(cve=key).values("id"))
    return qs.filter(owner_app_id=app_id) if scope == Disposition.APP else qs


def scope_options(user, module, findings):
    """The scopes this selection can have, with how many open findings each would cover now."""
    keys = {key_of(module, f) for f in findings}
    apps = {app_of(module, f) for f in findings}
    noun = "server" if module == SERVERS else "container"
    count = len(findings)
    options = [{
        "value": Disposition.FINDINGS, "allowed": True, "count": count,
        "label": f"Only {'this finding' if count == 1 else f'these {count} findings'}",
        "note": "",
    }]
    key = next(iter(keys)) if len(keys) == 1 else ""
    label = (f"QID {key}" if module == SERVERS else key) if key else ""
    if key and len(apps) == 1 and next(iter(apps)):
        app_id = next(iter(apps))
        n = matching(module, Disposition.APP, key, app_id).filter(status="open", disposition__isnull=True).count()
        options.append({
            "value": Disposition.APP, "allowed": True, "count": n,
            "label": f"{label} on every {noun} of {app_id}",
            "note": f"{n} open now, and any found later",
        })
    if key:
        everywhere = matching(module, Disposition.EVERYWHERE, key).filter(status="open", disposition__isnull=True)
        n = everywhere.count()
        app_field = "server__app_id" if module == SERVERS else "owner_app_id"
        app_count = everywhere.values(app_field).distinct().count()
        options.append({
            "value": Disposition.EVERYWHERE, "allowed": user.is_admin, "count": n,
            "label": f"{label} on every {noun}",
            "note": f"{n} open now on {app_count} application{'s' if app_count != 1 else ''}, and any found later"
                    + ("" if user.is_admin else " · Administrators only"),
        })
    return options


# --- asking ---------------------------------------------------------------------------------


def check_evidence(files):
    if len(files) > EVIDENCE_MAX_FILES:
        raise DispositionError(f"Attach at most {EVIDENCE_MAX_FILES} files.")
    for upload in files:
        if Path(upload.name).suffix.lower() not in EVIDENCE_EXTENSIONS:
            raise DispositionError(
                f"{upload.name}: attach a screenshot, PDF, text, Office, email or zip file."
            )
        if upload.size > EVIDENCE_MAX_BYTES:
            raise DispositionError(f"{upload.name} is larger than {EVIDENCE_MAX_BYTES // (1024 * 1024)} MB.")


def create(user, module, findings, *, kind, scope, explanation, review_by, reason="", ritm="", evidence_link="", files=()):
    """Records a request. It changes nothing until an Administrator approves it."""
    if not can_request(user, module, findings):
        raise DispositionError("You can only ask about vulnerabilities of your own applications or teams.")
    options = {o["value"]: o for o in scope_options(user, module, findings)}
    if scope not in options or not options[scope]["allowed"]:
        raise DispositionError("Choose what the request applies to.")
    if not (timezone.localdate() < review_by <= latest_review_by()):
        raise DispositionError(f"Pick a review date within the next {REVIEW_MAX_DAYS} days.")
    if kind == Disposition.FALSE_POSITIVE and not (files or evidence_link):
        raise DispositionError("Attach evidence or give a link to it. A false positive needs proof.")
    if kind == Disposition.RISK_ACCEPTED and not ritm.strip():
        raise DispositionError("Give the exception RITM. Risk acceptance goes through the exception process first.")
    check_evidence(files)
    first = findings[0]
    apps = sorted({app_of(module, f) for f in findings} - {""})
    teams = {f.resolver_team_id for f in findings}
    key = key_of(module, first) if len({key_of(module, f) for f in findings}) == 1 else ""
    with transaction.atomic():
        if scope == Disposition.FINDINGS:
            members = [f.pk for f in findings]
        else:
            app_id = apps[0] if scope == Disposition.APP else ""
            covered = matching(module, scope, key, app_id).filter(status="open", disposition__isnull=True)
            members = list(covered.values_list("pk", flat=True))
            app_field = "server__app_id" if module == SERVERS else "owner_app_id"
            apps = sorted(set(covered.values_list(app_field, flat=True).distinct()) - {"", None})
        disposition = Disposition.objects.create(
            kind=kind, module=module, scope=scope, app_id=apps[0] if len(apps) == 1 else "", app_ids=apps,
            team_id=next(iter(teams)) if len(teams) == 1 else None, key=key,
            title=(title_of(module, first) if key else "")[:2000], reason=reason if kind == Disposition.FALSE_POSITIVE else "",
            explanation=explanation.strip(), ritm=ritm.strip(), evidence_link=evidence_link.strip(),
            review_by=review_by, finding_count=len(members), requested_by=user,
        )
        _add_members(disposition, members)
        for upload in files:
            DispositionEvidence.objects.create(
                disposition=disposition, name=Path(upload.name).name[:255], content_type=upload.content_type or "",
                size=upload.size, data=upload.read(), uploaded_by=user,
            )
        _event(disposition, DispositionEvent.REQUESTED, user, review_by=review_by)
    return disposition


def _add_members(disposition, pks):
    through = disposition.members.through
    field = "serverfinding_id" if disposition.module == SERVERS else "vulnerability_id"
    for start in range(0, len(pks), 5000):
        through.objects.bulk_create(
            [through(disposition_id=disposition.pk, **{field: pk}) for pk in pks[start:start + 5000]],
            ignore_conflicts=True,
        )


def _event(disposition, action, user=None, comment="", review_by=None):
    return DispositionEvent.objects.create(
        disposition=disposition, action=action, user=user, comment=comment, review_by=review_by
    )


# --- deciding -------------------------------------------------------------------------------


def _locked(disposition):
    return Disposition.objects.select_for_update().get(pk=disposition.pk)


def approve(disposition, user, comment=""):
    if not can_decide(user, disposition):
        raise DispositionError("Another Administrator must approve this. Nobody approves their own request.")
    with transaction.atomic():
        disposition = _locked(disposition)
        if not disposition.is_pending:
            raise DispositionError("This request was already decided.")
        if disposition.review_by <= timezone.localdate():
            raise DispositionError("Its review date has passed. Ask for a new review date in a new request.")
        disposition.status = Disposition.APPROVED
        disposition.decided_by, disposition.decided_at = user, timezone.now()
        disposition.save(update_fields=["status", "decided_by", "decided_at"])
        _event(disposition, DispositionEvent.APPROVED, user, comment.strip(), disposition.review_by)
        apply(disposition)
    _refresh(disposition.module)
    notify_requester(disposition, DispositionEvent.APPROVED, user, comment)
    return disposition


def reject(disposition, user, comment):
    comment = (comment or "").strip()
    if not comment:
        raise DispositionError("Say why it's rejected. The requester gets your comment.")
    if not can_decide(user, disposition):
        raise DispositionError("Another Administrator must decide this. Nobody decides their own request.")
    with transaction.atomic():
        disposition = _locked(disposition)
        if not disposition.is_pending:
            raise DispositionError("This request was already decided.")
        disposition.status = Disposition.REJECTED
        disposition.decided_by, disposition.decided_at = user, timezone.now()
        disposition.closed_at = disposition.decided_at
        disposition.save(update_fields=["status", "decided_by", "decided_at", "closed_at"])
        _event(disposition, DispositionEvent.REJECTED, user, comment)
    notify_requester(disposition, DispositionEvent.REJECTED, user, comment)
    return disposition


def withdraw(disposition, user):
    with transaction.atomic():
        disposition = _locked(disposition)
        if disposition.requested_by_id != user.pk:
            raise DispositionError("Only the person who asked can withdraw a request.")
        if not disposition.is_pending:
            raise DispositionError("Only a request waiting for approval can be withdrawn.")
        disposition.status, disposition.closed_at = Disposition.WITHDRAWN, timezone.now()
        disposition.save(update_fields=["status", "closed_at"])
        _event(disposition, DispositionEvent.WITHDRAWN, user)
    return disposition


def renew(disposition, user, review_by, comment=""):
    if not can_decide(user, disposition):
        raise DispositionError("Another Administrator must renew this. Nobody renews their own request.")
    if not (timezone.localdate() < review_by <= latest_review_by()):
        raise DispositionError(f"Pick a review date within the next {REVIEW_MAX_DAYS} days.")
    with transaction.atomic():
        disposition = _locked(disposition)
        if not disposition.is_approved:
            raise DispositionError("Only an approved one can be renewed. Ask again with a new request.")
        disposition.review_by, disposition.reminded_at = review_by, None
        disposition.save(update_fields=["review_by", "reminded_at"])
        _event(disposition, DispositionEvent.RENEWED, user, (comment or "").strip(), review_by)
    return disposition


def revoke(disposition, user, comment):
    comment = (comment or "").strip()
    if not comment:
        raise DispositionError("Say why it's revoked. The requester gets your comment.")
    if not user.is_admin:
        raise DispositionError("Only Administrators can revoke.")
    with transaction.atomic():
        disposition = _locked(disposition)
        if not disposition.is_approved:
            raise DispositionError("Only an approved one can be revoked.")
        release(disposition)
        disposition.status, disposition.closed_at = Disposition.REVOKED, timezone.now()
        disposition.save(update_fields=["status", "closed_at", "active_count"])
        _event(disposition, DispositionEvent.REVOKED, user, comment)
    _refresh(disposition.module)
    notify_requester(disposition, DispositionEvent.REVOKED, user, comment)
    return disposition


# --- applying -------------------------------------------------------------------------------


def apply(disposition):
    """Stops counting the open findings an approved request covers. Findings another request covers keep it."""
    model = finding_model(disposition.module)
    if disposition.scope == Disposition.FINDINGS:
        targets = model.objects.filter(dispositions=disposition)
    else:
        targets = matching(disposition.module, disposition.scope, disposition.key, disposition.app_id)
    model.objects.filter(
        pk__in=targets.filter(status="open", disposition__isnull=True).values("pk")
    ).update(disposition=disposition)
    disposition.active_count = model.objects.filter(disposition=disposition).count()
    disposition.save(update_fields=["active_count"])


def release(disposition):
    finding_model(disposition.module).objects.filter(disposition=disposition).update(disposition=None)
    disposition.active_count = 0


def sync(module):
    """Runs before the summaries are rebuilt: ends what is past its review date, extends scoped ones to new matches,
    and notes the findings that came back after a fix, which imports already stopped excluding."""
    model = finding_model(module)
    today = timezone.localdate()
    now = timezone.now()
    for disposition in Disposition.objects.filter(module=module, status=Disposition.APPROVED, review_by__lt=today):
        release(disposition)
        disposition.status, disposition.closed_at = Disposition.EXPIRED, now
        disposition.save(update_fields=["status", "closed_at", "active_count"])
        _event(disposition, DispositionEvent.EXPIRED, comment="Not renewed by its review date. The findings count again.")
    for disposition in Disposition.objects.filter(module=module, status=Disposition.APPROVED):
        if disposition.scope != Disposition.FINDINGS:
            current = matching(module, disposition.scope, disposition.key, disposition.app_id)
            # A server moved to another application leaves an app-wide one behind.
            model.objects.filter(disposition=disposition).exclude(pk__in=current.values("pk")).update(disposition=None)
            model.objects.filter(
                pk__in=current.filter(status="open", disposition__isnull=True).values("pk")
            ).update(disposition=disposition)
        holders = model.objects.filter(disposition=disposition).count()
        if holders == disposition.active_count:
            continue
        if disposition.scope == Disposition.FINDINGS and holders < disposition.active_count:
            back = disposition.active_count - holders
            if holders == 0:
                disposition.status, disposition.closed_at = Disposition.CLEARED, now
                _event(disposition, DispositionEvent.CLEARED,
                       comment="Every finding was fixed and then found again in a newer scan, so they count again.")
            else:
                _event(disposition, DispositionEvent.CAME_BACK,
                       comment=f"{back} finding{'s were' if back != 1 else ' was'} fixed and then found again, so "
                               f"{'they count' if back != 1 else 'it counts'} again.")
        disposition.active_count = holders
        disposition.save(update_fields=["status", "closed_at", "active_count"])


def _refresh(module):
    from .teams import _refresh_summaries

    _refresh_summaries(module)


# --- reading --------------------------------------------------------------------------------


def mark_pending(module, rows):
    """Sets row.pending_request on table rows that wait in a request, so the table can say so."""
    model = finding_model(module)
    through = model.dispositions.through
    field = "serverfinding_id" if module == SERVERS else "vulnerability_id"
    ids = [row.pk for row in rows if row.status == "open" and not row.disposition_id]
    pending = {}
    for finding_id, disposition_id in (
        through.objects.filter(**{f"{field}__in": ids}, disposition__status=Disposition.PENDING)
        .order_by("disposition_id").values_list(field, "disposition_id")
    ):
        pending.setdefault(finding_id, disposition_id)
    for row in rows:
        row.pending_request = pending.get(row.pk)
    return rows


def pending_qs(module, qs):
    """The findings in qs that wait in a request for approval."""
    model = finding_model(module)
    through = model.dispositions.through
    field = "serverfinding_id" if module == SERVERS else "vulnerability_id"
    return qs.filter(pk__in=through.objects.filter(disposition__status=Disposition.PENDING).values(field))


def app_pending_count(module, app_id):
    field = "server__app_id" if module == SERVERS else "owner_app_id"
    qs = finding_model(module).objects.filter(**{field: app_id}, status="open", disposition__isnull=True)
    return pending_qs(module, qs).count()


def pending_count():
    return Disposition.objects.filter(status=Disposition.PENDING).count()


def tab_counts(qs):
    soon = timezone.localdate() + timedelta(days=30)
    return qs.aggregate(
        pending=Count("pk", filter=Q(status=Disposition.PENDING)),
        approved=Count("pk", filter=Q(status=Disposition.APPROVED)),
        expiring=Count("pk", filter=Q(status=Disposition.APPROVED, review_by__lte=soon)),
        closed=Count("pk", filter=Q(status__in=Disposition.CLOSED)),
    )


def covered(disposition):
    """The findings to list on a request's page: those it stops counting once approved, else those it was asked for."""
    model = finding_model(disposition.module)
    if disposition.is_approved:
        qs = model.objects.filter(disposition=disposition)
    else:
        qs = model.objects.filter(dispositions=disposition)
    if disposition.module == SERVERS:
        return qs.select_related("server").order_by("server__name_key", "qid")
    return qs.browse().order_by("severity_rank", "id")


def evidence_response_headers(evidence):
    suffix = Path(evidence.name).suffix.lower()
    inline = suffix in INLINE_TYPES
    content_type = INLINE_TYPES.get(suffix, "application/octet-stream")
    safe = "".join(c if c.isalnum() or c in "._- " else "_" for c in evidence.name) or "evidence"
    return content_type, f'{"inline" if inline else "attachment"}; filename="{safe}"'


# --- emails ---------------------------------------------------------------------------------


SUBJECTS = {
    DispositionEvent.APPROVED: "approved",
    DispositionEvent.REJECTED: "rejected",
    DispositionEvent.REVOKED: "revoked",
    DispositionEvent.REMINDED: "needs review",
}


def notify_requester(disposition, action, actor=None, comment=""):
    """Tells the person who asked what happened. A failed email never undoes the decision."""
    requester = disposition.requested_by
    if requester is None or not requester.email:
        return False
    page = f"{settings.SITE_URL}{reverse('disposition_detail', args=[disposition.pk])}"
    context = {
        "d": disposition, "action": action, "actor": actor, "comment": (comment or "").strip(), "url": page,
        "is_reminder": action == DispositionEvent.REMINDED,
    }
    subject = (
        f"[Herald] {disposition.get_kind_display()} #{disposition.pk} {SUBJECTS[action]}: "
        f"{disposition.key_label or disposition.scope_label}"
    )
    message = EmailMultiAlternatives(subject=subject[:255], to=[requester.email])
    message.body = render_to_string("emails/disposition_update.txt", context)
    message.attach_alternative(render_to_string("emails/disposition_update.html", context), "text/html")
    try:
        message.send()
        return True
    except Exception:
        log.exception("Could not email %s about disposition %s", requester.email, disposition.pk)
        return False


def send_reminders():
    """Emails requesters whose approval reaches its review date soon, once per review date."""
    soon = timezone.localdate() + timedelta(days=REMINDER_DAYS)
    sent = 0
    for disposition in Disposition.objects.filter(
        status=Disposition.APPROVED, review_by__lte=soon, reminded_at__isnull=True
    ).select_related("requested_by"):
        disposition.reminded_at = timezone.now()
        disposition.save(update_fields=["reminded_at"])
        if notify_requester(disposition, DispositionEvent.REMINDED):
            _event(disposition, DispositionEvent.REMINDED, comment=f"Reminder sent to {disposition.requested_by.email}.")
            sent += 1
    return sent


EMAIL_LIST_LIMIT = 10


def not_counted_context(module, findings):
    """An email's "Not included" section: open findings an approved false positive or risk acceptance covers, and how
    many of the counted ones wait for approval. findings: the recipient's findings (an app team's or a team's)."""
    related = ("server", "disposition") if module == SERVERS else ("asset_ref", "cve_ref", "context", "disposition")
    excluded = findings.filter(status="open", disposition__isnull=False)
    total = excluded.count()
    rows = []
    for f in excluded.select_related(*related).order_by("disposition__kind", "id")[:EMAIL_LIST_LIMIT]:
        where = f.server.name if module == SERVERS else (f.instance or f.asset_id)
        rows.append({
            "kind": f.disposition.get_kind_display(), "key": f"QID {f.qid}" if module == SERVERS else (f.cve or f.package),
            "where": where, "review_by": f.disposition.review_by,
        })
    pending = pending_qs(module, findings.filter(status="open", disposition__isnull=True)).count()
    return {"not_counted": rows, "not_counted_total": total, "not_counted_more": max(total - len(rows), 0),
            "pending_total": pending}


def table_context(module, rows, findings):
    """What a vulnerability table needs: which rows wait for approval, and how many of the page's findings do.
    findings: every finding the page covers (an application's or a team's)."""
    mark_pending(module, rows)
    pending = pending_qs(module, findings.filter(status="open", disposition__isnull=True)).count()
    return {"can_request_fp": True, "pending_total": pending}
