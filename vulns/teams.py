"""Resolver teams: vulnerabilities that another team fixes instead of the application's support team.

An application keeps every vulnerability on its assets, so its owner still sees them. Only the email changes: a
vulnerability handed to a team goes in that team's notification, and the application's email just counts it.
"""
from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.db import connection, transaction
from django.db.models import Count, Q
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from .columns import SEVERITY_ORDER
from .models import CONTAINERS, SERVERS, Notification, ResolverTeam, TeamAssignment, Vulnerability
from .notify import CSV_COLUMNS as CONTAINER_CSV_COLUMNS
from .notify import SUBJECT_PREFIX, NotificationNotAllowed, attach_csv, write_vulns_csv

MAX_REASSIGN = 500
EMAIL_TABLE_LIMIT = 10
GROUP_LIMIT = 20


def finding_model(module):
    if module == SERVERS:
        from servers.models import ServerFinding

        return ServerFinding
    return Vulnerability


def scoped_teams(user):
    """Every team for the roles that see every App ID; otherwise the teams whose emails include the user."""
    if user.can_view_all:
        return ResolverTeam.objects.all()
    email = user.email.lower()
    candidates = ResolverTeam.objects.filter(
        Q(owner_email__iexact=email) | Q(extra_emails__icontains=email) | Q(support_emails__icontains=email)
    )
    ids = [t.pk for t in candidates if email in {e.lower() for e in t.contact_emails()}]
    return ResolverTeam.objects.filter(pk__in=ids)


def tab_counts(user, team_total=None):
    """The counts on the Teams and Routing rules tabs. Only admins see the Routing rules tab."""
    from .models import RoutingRule

    return {
        "team_total": scoped_teams(user).count() if team_total is None else team_total,
        "rules_on": RoutingRule.objects.filter(enabled=True).count() if user.is_admin else 0,
    }


def can_view_team(user, team):
    return scoped_teams(user).filter(pk=team.pk).exists()


# --- handing vulnerabilities to a team ------------------------------------------------------


def assign(module, ids, team, reason, user):
    """Hands the given vulnerabilities to a team, or back to the application team when team is None.

    Every change is recorded with its reason. Returns how many changed. Imports and routing rules never undo it.
    """
    reason = (reason or "").strip()
    if not reason:
        raise ValueError("Give a reason for the change.")
    ids = list(dict.fromkeys(int(i) for i in ids))
    if not ids:
        raise ValueError("Tick at least one vulnerability.")
    if len(ids) > MAX_REASSIGN:
        raise ValueError(f"Reassign at most {MAX_REASSIGN} vulnerabilities at a time.")
    model = finding_model(module)
    related = ("server",) if module == SERVERS else ("cve_ref", "package_ref", "asset_ref")
    new_pk = team.pk if team else None
    with transaction.atomic():
        rows = list(
            model.objects.select_for_update(of=("self",)).select_related("resolver_team", *related).filter(pk__in=ids)
        )
        changing = [row for row in rows if row.resolver_team_id != new_pk]
        TeamAssignment.objects.bulk_create([
            TeamAssignment(
                module=module, finding_id=row.pk, app_id=(row.server.app_id if module == SERVERS else row.owner_app_id) or "",
                label=row.label[:300], old_team_id=row.resolver_team_id, new_team=team,
                old_team_name=row.resolver_team.name if row.resolver_team else "", new_team_name=team.name if team else "",
                reason=reason, changed_by=user,
            )
            for row in changing
        ])
        model.objects.filter(pk__in=[row.pk for row in changing]).update(resolver_team=team)
        model.objects.filter(pk__in=[row.pk for row in rows]).update(team_locked=True, routing_rule=None)
    if changing:
        _refresh_summaries(module, {row.cloud_account_id for row in changing} if module == CONTAINERS else None)
    return len(changing)


def follow_rules(module, ids, reason, user):
    """Lets the routing rules decide again for vulnerabilities a person placed. Returns how many changed team."""
    from .routing import apply

    reason = (reason or "").strip()
    if not reason:
        raise ValueError("Give a reason for the change.")
    ids = list(dict.fromkeys(int(i) for i in ids))
    if not ids:
        raise ValueError("Tick at least one vulnerability.")
    if len(ids) > MAX_REASSIGN:
        raise ValueError(f"Reassign at most {MAX_REASSIGN} vulnerabilities at a time.")
    model = finding_model(module)
    with transaction.atomic():
        model.objects.filter(pk__in=ids).update(team_locked=False)
        changed = apply(module, user, ids)
    if changed:
        accounts = None
        if module == CONTAINERS:
            accounts = set(model.objects.filter(pk__in=ids).values_list("cloud_account_id", flat=True))
        _refresh_summaries(module, accounts)
    return changed


def _refresh_summaries(module, account_pks=None):
    """The dashboard and lists count what each team handles separately, so they're rebuilt after a change."""
    if module == SERVERS:
        from servers import summaries as server_summaries

        server_summaries.refresh()
    else:
        from . import summaries

        summaries.refresh(account_pks)


def release_all(team, user):
    """Before a team is deleted: every vulnerability it had goes back to its application team, with a history row."""
    reason = f"Team {team.name} was deleted."
    with transaction.atomic(), connection.cursor() as cursor:
        cursor.execute(
            """INSERT INTO vulns_teamassignment (module, finding_id, app_id, label, old_team_id, new_team_id,
                   old_team_name, new_team_name, reason, changed_by_id, changed_at)
               SELECT %s, v.id, COALESCE(v.owner_app_id, ''), '', %s, NULL, %s, '', %s, %s, now()
               FROM vulns_vulnerability v WHERE v.resolver_team_id = %s""",
            [CONTAINERS, team.pk, team.name, reason, user.pk, team.pk],
        )
        cursor.execute(
            """INSERT INTO vulns_teamassignment (module, finding_id, app_id, label, old_team_id, new_team_id,
                   old_team_name, new_team_name, reason, changed_by_id, changed_at)
               SELECT %s, f.id, s.app_id, 'QID ' || f.qid || ' on ' || s.name, %s, NULL, %s, '', %s, %s, now()
               FROM servers_serverfinding f JOIN servers_server s ON s.id = f.server_id WHERE f.resolver_team_id = %s""",
            [SERVERS, team.pk, team.name, reason, user.pk, team.pk],
        )
        released = 0
        for module in (CONTAINERS, SERVERS):
            released += finding_model(module).objects.filter(resolver_team=team).update(
                resolver_team=None, routing_rule=None, team_locked=False  # other rules may take them now
            )
    if released:
        for module in (CONTAINERS, SERVERS):
            _refresh_summaries(module)
    return released


def last_changes(module, rows):
    """The latest reassignment of each row shown, so a table can say who handed it over and why."""
    ids = [row.pk for row in rows if row.resolver_team_id]
    latest = {}
    for change in TeamAssignment.objects.filter(module=module, finding_id__in=ids).select_related("changed_by"):
        latest.setdefault(change.finding_id, change)
    for row in rows:
        row.team_change = latest.get(row.pk)
    return rows


def history(module, finding_id):
    return TeamAssignment.objects.filter(module=module, finding_id=finding_id).select_related("changed_by")


# --- counts -------------------------------------------------------------------------------


def app_open(module, app_id):
    """Open vulnerabilities of an application, before any are handed to teams."""
    if module == SERVERS:
        return finding_model(SERVERS).objects.filter(server__app_id=app_id, status="open", disposition__isnull=True)
    return Vulnerability.objects.filter(owner_app_id=app_id, status="open", disposition__isnull=True)


def routed_counts(module, app_id):
    """[(team, open count)] for an application's open vulnerabilities that other teams handle, largest first."""
    rows = (
        app_open(module, app_id).filter(resolver_team__isnull=False)
        .values("resolver_team").annotate(n=Count("id")).order_by("-n")
    )
    teams = ResolverTeam.objects.in_bulk([r["resolver_team"] for r in rows])
    return [(teams[r["resolver_team"]], r["n"]) for r in rows if r["resolver_team"] in teams]


def hides_handed_over(user):
    """True when this user only sees the vulnerabilities their application team must fix (Settings > General).

    Roles that see every App ID manage the reassignments, so they always see everything.
    """
    from core.models import AppSettings

    return not user.can_view_all and not AppSettings.load().show_handed_over


def team_findings(team, module):
    return finding_model(module).objects.filter(resolver_team=team)


def _app_field(module):
    return "server__app_id" if module == SERVERS else "owner_app_id"


def team_summary(team, module, now=None):
    now = now or timezone.now()
    open_query = team_findings(team, module).filter(status="open", disposition__isnull=True)
    extra = {"kev": Count("id", filter=Q(cisa_kev=True)), "assets": Count("server", distinct=True)} if module == SERVERS else {
        "assets": Count("asset_ref", distinct=True)
    }
    counts = open_query.aggregate(
        open=Count("id"),
        past_slo=Count("id", filter=Q(slo_date__lt=now)),
        apps=Count(_app_field(module), distinct=True),
        **{s.lower(): Count("id", filter=Q(severity=s)) for s in SEVERITY_ORDER},
        **extra,
    )
    counts["remediated"] = team_findings(team, module).filter(status="remediated").count()
    counts.update(team_findings(team, module).filter(status="open", disposition__isnull=False).aggregate(
        false_positive=Count("id", filter=Q(disposition__kind="false_positive")),
        risk_accepted=Count("id", filter=Q(disposition__kind="risk_accepted")),
    ))
    counts["severity_counts"] = [(s, counts[s.lower()]) for s in SEVERITY_ORDER if counts[s.lower()]]
    return counts


def team_open_counts(teams):
    """{team id: {"containers": n, "servers": n, "past_slo": n, "manual": n}} for the teams list."""
    now = timezone.now()
    result = {t.pk: {CONTAINERS: 0, SERVERS: 0, "past_slo": 0, "manual": 0} for t in teams}
    for module in (CONTAINERS, SERVERS):
        rows = (
            finding_model(module).objects.filter(resolver_team__in=list(result), status="open", disposition__isnull=True)
            .values("resolver_team").annotate(
                n=Count("id"), past=Count("id", filter=Q(slo_date__lt=now)), manual=Count("id", filter=Q(team_locked=True))
            )
        )
        for row in rows:
            result[row["resolver_team"]][module] = row["n"]
            result[row["resolver_team"]]["past_slo"] += row["past"]
            result[row["resolver_team"]]["manual"] += row["manual"]
    return result


def by_vulnerability(team, module, limit=GROUP_LIMIT):
    """The team's open vulnerabilities summed up: per QID for servers, per CVE and package for containers."""
    now = timezone.now()
    open_query = team_findings(team, module).filter(status="open", disposition__isnull=True)
    if module == SERVERS:
        rows = open_query.values("qid", "title").annotate(
            n=Count("id"), assets=Count("server", distinct=True), apps=Count("server__app_id", distinct=True),
            past_slo=Count("id", filter=Q(slo_date__lt=now)), kev=Count("id", filter=Q(cisa_kev=True)),
        )
    else:
        rows = open_query.values("cve_ref__cve", "package_ref__package").annotate(
            n=Count("id"), assets=Count("asset_ref", distinct=True), apps=Count("owner_app_id", distinct=True),
            past_slo=Count("id", filter=Q(slo_date__lt=now)),
        )
    return list(rows.order_by("-n")[:limit])


def by_application(team, module, limit=GROUP_LIMIT):
    now = timezone.now()
    field = _app_field(module)
    rows = (
        team_findings(team, module).filter(status="open", disposition__isnull=True).values(field)
        .annotate(n=Count("id"), past_slo=Count("id", filter=Q(slo_date__lt=now))).order_by("-n", field)[:limit]
    )
    return [{"app_id": r[field] or "", "n": r["n"], "past_slo": r["past_slo"]} for r in rows]


# --- the team's email -----------------------------------------------------------------------

SERVER_TEAM_ORDER = ("-cisa_kev", "severity_rank", "slo_sort", "id")
CONTAINER_TEAM_ORDER = ("severity_rank", "slo_sort", "id")


def _attach(message, team, module, base_name):
    if module == SERVERS:
        from servers.notify import CSV_COLUMNS, with_server_columns

        query = team_findings(team, SERVERS).filter(status="open", disposition__isnull=True).select_related("server").order_by("severity_rank", "slo_sort", "id")
        columns = [("App ID", "server_app_id"), *CSV_COLUMNS]

        def rows():
            for finding in with_server_columns(query.iterator(chunk_size=2000)):
                finding.server_app_id = finding.server.app_id
                yield finding
    else:
        query = team_findings(team, CONTAINERS).filter(status="open", disposition__isnull=True).browse().order_by(*CONTAINER_TEAM_ORDER)
        columns = [("App ID", "owner_app_id"), *CONTAINER_CSV_COLUMNS]

        def rows():
            return query.iterator(chunk_size=2000)

    return attach_csv(message, base_name, lambda handle: write_vulns_csv(handle, rows(), columns))


def send_team_notification(team, user, kind, to, cc=(), follow_up=None, remark="", escalation=None, connection=None,
                           module=CONTAINERS):
    """Emails a resolver team its open vulnerabilities from every application, and logs the attempt."""
    if team is None:
        raise NotificationNotAllowed("This team was deleted.")
    if not to:
        raise NotificationNotAllowed(f"{team.name} has no email for this notification.")
    from .dispositions import not_counted_context

    noun = "server" if module == SERVERS else "container"
    now = timezone.now()
    open_query = team_findings(team, module).filter(status="open", disposition__isnull=True)
    if module == SERVERS:
        top = list(open_query.select_related("server").order_by(*SERVER_TEAM_ORDER)[:EMAIL_TABLE_LIMIT])
    else:
        top = list(open_query.browse().order_by(*CONTAINER_TEAM_ORDER)[:EMAIL_TABLE_LIMIT])
    if not top:
        raise NotificationNotAllowed(f"{team.name} has no open {noun} vulnerabilities.")
    summary = team_summary(team, module, now)
    total = summary["open"]
    to_owner = kind == Notification.ESCALATION or (follow_up is not None and follow_up.status == follow_up.ESCALATED)
    page = reverse("team_detail", args=[team.pk]) + ("?module=servers" if module == SERVERS else "")
    context = {
        "team": team,
        "module": module,
        "noun": noun,
        "is_servers": module == SERVERS,
        "is_escalation": kind == Notification.ESCALATION,
        "is_reminder": kind == Notification.REMINDER,
        "greeting": (team.owner_name if to_owner else team.name) or ("escalation contact" if to_owner else "team"),
        "remark": remark,
        "escalation": escalation,
        "to": to,
        "cc": cc,
        "total": total,
        "summary": summary,
        "by_vulnerability": by_vulnerability(team, module),
        "by_application": by_application(team, module),
        **not_counted_context(module, team_findings(team, module)),
        "findings": top,
        "view_url": f"{settings.SITE_URL}{page}",
        "download_url": f"{settings.SITE_URL}{reverse('team_export', args=[team.pk])}?module={module}&status=open",
        "sent_at": now,
    }
    kev = summary.get("kev")
    subject = (
        f"[Herald] {SUBJECT_PREFIX.get(kind, '')}{team.name}: {total} open {noun} vulnerabilities across "
        f"{summary['apps']} application{'s' if summary['apps'] != 1 else ''} ({summary['past_slo']} past SLO"
        f"{', ' + str(kev) + ' actively exploited' if kev else ''})"
    )
    message = EmailMultiAlternatives(subject=subject, to=list(to), cc=list(cc), connection=connection)
    slug = "".join(c if c.isalnum() else "_" for c in team.name.lower()).strip("_") or "team"
    context["attached"], attachment = _attach(message, team, module, f"{slug}_open_{noun}_vulnerabilities_{now:%Y%m%d}")
    message.body = render_to_string("emails/team_notification.txt", context)
    message.attach_alternative(render_to_string("emails/team_notification.html", context), "text/html")

    log = Notification(
        app_id="", team=team, module=module, follow_up=follow_up, kind=kind, sent_by=user, recipients=", ".join(to),
        cc=", ".join(cc), subject=subject[:255], vuln_count=total, past_slo_count=summary["past_slo"],
        attachment=attachment,
    )
    try:
        message.send()
        log.status = Notification.SENT
    except Exception as exc:
        log.status = Notification.FAILED
        log.error = str(exc) or exc.__class__.__name__
    log.save()
    return log
