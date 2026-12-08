"""Pages for resolver teams, and handing vulnerabilities to them from an application's page."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.http import Http404, StreamingHttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from accounts.permissions import account_assigner_required, admin_required
from core.models import AppSettings
from servers.queries import FINDING_STATUSES, filter_findings

from . import batches, dispositions, followups, teams
from .columns import SEVERITY_ORDER
from .forms import ResolverTeamForm, ResponseForm
from .models import CONTAINERS, SERVERS, Notification, ResolverTeam, SendBatch, SendItem
from .notify import NotificationNotAllowed, stream_vulns_csv
from .queries import VULN_STATUSES, filter_vulns, followup_cutoff, keyset_paginate, not_seen_cutoff, paginate
from .views import RECENT_NOTIFICATIONS, _back, _remark, _safe_next, followup_context


def _module(request, default=SERVERS):
    value = request.GET.get("module") or request.POST.get("module") or default
    return SERVERS if value == SERVERS else CONTAINERS


def _team_page(team, module):
    return reverse("team_detail", args=[team.pk]) + ("?module=containers" if module == CONTAINERS else "")


ATTENTION = "attention"
AVATAR_TONES = 4


def _initials(name):
    words = [w for w in name.replace("-", " ").split() if w[:1].isalnum()]
    letters = "".join(w[0] for w in words[:2]) if len(words) > 1 else name[:2]
    return letters.upper() or "?"


@login_required
def team_list(request):
    scoped = teams.scoped_teams(request.user)
    q = (request.GET.get("q") or "").strip()
    show = ATTENTION if request.GET.get("show") == ATTENTION else ""
    every = list(  # few teams, so count them all: the summary and the attention filter cover every team
        scoped.order_by("name").prefetch_related("follow_ups")
        .annotate(rule_count=Count("routing_rules", filter=Q(routing_rules__enabled=True)))
    )
    counts = teams.team_open_counts(every)
    cutoff, now = followup_cutoff(), timezone.now()
    overdue = []
    for team in every:
        team.counts = counts[team.pk]
        team.counts["open"] = team.counts[SERVERS] + team.counts[CONTAINERS]
        team.counts["by_rules"] = team.counts["open"] - team.counts["manual"]
        team.initials, team.tone = _initials(team.name), team.pk % AVATAR_TONES
        team.open_follow_ups = sorted((f for f in team.follow_ups.all() if f.is_open), key=lambda f: f.module != SERVERS)
        for follow_up in team.open_follow_ups:
            follow_up.overdue = follow_up.is_overdue(cutoff)
            follow_up.days_waiting = (now - follow_up.waiting_since).days if follow_up.waiting_since else 0
            if follow_up.overdue:
                overdue.append(follow_up)
        team.email_module = SERVERS if team.counts[SERVERS] or not team.counts[CONTAINERS] else CONTAINERS
        team.needs_attention = bool(
            team.counts["past_slo"] or any(f.overdue for f in team.open_follow_ups) or not team.has_email
        )
    summary = {
        "servers": sum(t.counts[SERVERS] for t in every),
        "containers": sum(t.counts[CONTAINERS] for t in every),
        "past_slo": sum(t.counts["past_slo"] for t in every),
        "past_slo_teams": sum(1 for t in every if t.counts["past_slo"]),
        "manual": sum(t.counts["manual"] for t in every),
        "by_rules": sum(t.counts["by_rules"] for t in every),
        "overdue": len(overdue),
        "overdue_teams": len({f.team_id for f in overdue}),
        "oldest_overdue": max(overdue, key=lambda f: f.days_waiting, default=None),
        "attention": sum(1 for t in every if t.needs_attention),
    }
    summary["open"] = summary["servers"] + summary["containers"]
    found = every
    if q:
        ids = set(scoped.filter(
            Q(name__icontains=q) | Q(description__icontains=q) | Q(support_emails__icontains=q)
            | Q(owner_name__icontains=q) | Q(owner_email__icontains=q) | Q(extra_emails__icontains=q)
        ).values_list("pk", flat=True))
        found = [t for t in found if t.pk in ids]
    matched = len(found)
    if show:
        found = [t for t in found if t.needs_attention]
    listing = paginate(request, found)
    context = {
        **listing, "page_info": listing, "teams": listing["page"].object_list, "q": q, "show": show,
        "matched": matched, "summary": summary, "tab": "teams", **teams.tab_counts(request.user, len(every)),
    }
    return render(request, "vulns/team_list.html", context)


@admin_required
def team_create(request):
    form = ResolverTeamForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        team = form.save()
        messages.success(request, f"Team {team.name} added.")
        return redirect("team_detail", pk=team.pk)
    return render(request, "vulns/team_form.html", {"form": form, "title": "Add resolver team"})


@admin_required
def team_edit(request, pk):
    team = get_object_or_404(ResolverTeam, pk=pk)
    form = ResolverTeamForm(request.POST or None, instance=team)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, f"Team {team.name} saved.")
        return redirect("team_detail", pk=team.pk)
    return render(request, "vulns/team_form.html", {"form": form, "team": team, "title": f"Edit {team.name}"})


@admin_required
def team_delete(request, pk):
    team = get_object_or_404(ResolverTeam, pk=pk)
    counts = teams.team_open_counts([team])[team.pk]
    if request.method == "POST":
        name = team.name
        followups.close_for_deleted_team(team, request.user)
        released = teams.release_all(team, request.user)
        rule_modules = set(team.routing_rules.values_list("module", flat=True))
        team.delete()  # its routing rules go with it
        if rule_modules:
            from . import routing

            routing.renumber(list(routing.RoutingRule.objects.order_by("position", "id")))
            for module in rule_modules:
                routing.queue(module, request.user)
        messages.success(request, f"Team {name} deleted. {released} vulnerabilities went back to their application teams.")
        return redirect("team_list")
    return render(request, "vulns/team_delete.html", {"team": team, "counts": counts, "rules": list(team.routing_rules.all())})


@login_required
def team_detail(request, pk):
    team = get_object_or_404(teams.scoped_teams(request.user), pk=pk)
    module = _module(request)
    summary = teams.team_summary(team, module)
    params = request.GET.copy()
    params.setdefault("status", "open")
    if module == SERVERS:
        listing = paginate(request, filter_findings(teams.team_findings(team, SERVERS), params))
        rows = list(listing["page"])
        statuses = FINDING_STATUSES
    else:
        listing = keyset_paginate(request, filter_vulns(teams.team_findings(team, CONTAINERS), params))
        rows = listing["page"].rows
        statuses = VULN_STATUSES
    teams.last_changes(module, rows)
    fp_context = dispositions.table_context(module, rows, teams.team_findings(team, module))
    follow_up, events = followup_context(request, team, module)
    other = CONTAINERS if module == SERVERS else SERVERS
    context = {
        **listing,
        "team": team,
        "app": team,  # the follow-up card and its dialogs read the contacts from "app"
        "is_team": True,
        "module": module,
        "summary": summary,
        "send_count": summary["open"],
        "tab_counts": {module: summary["open"], other: teams.team_findings(team, other).filter(status="open", disposition__isnull=True).count()},
        "by_vulnerability": teams.by_vulnerability(team, module, 15),
        "by_application": teams.by_application(team, module, 15),
        "follow_up": follow_up,
        "follow_up_events": events,
        "response_form": ResponseForm(initial={"responded_on": timezone.localdate()}),
        "followup_days": AppSettings.load().followup_overdue_days,
        "notifications": Notification.objects.filter(team=team, module=module).select_related("sent_by")[:RECENT_NOTIFICATIONS],
        "notify_url": reverse("team_notify", args=[team.pk]) + f"?module={module}",
        **send_status_context(team, module),
        "statuses": statuses,
        "severities": SEVERITY_ORDER,
        "environments": [],
        "params": params,
        "cutoff": not_seen_cutoff(),
        "reset_url": _team_page(team, module),
        "teams": ResolverTeam.objects.exclude(pk=team.pk),
        "can_reassign": request.user.can_assign_accounts,
        **fp_context,
    }
    return render(request, "vulns/team_detail.html", context)


@login_required
def team_export(request, pk):
    from servers.notify import CSV_COLUMNS as SERVER_COLUMNS
    from servers.notify import with_server_columns

    from .views import EXPORT_COLUMNS

    team = get_object_or_404(teams.scoped_teams(request.user), pk=pk)
    module = _module(request)
    params = request.GET.copy()
    params.setdefault("status", "open")
    if module == SERVERS:
        def rows():
            query = filter_findings(teams.team_findings(team, SERVERS), params)
            for finding in with_server_columns(query.iterator(chunk_size=2000)):
                finding.server_app_id = finding.server.app_id
                yield finding

        columns = [("App ID", "server_app_id"), *SERVER_COLUMNS]
    else:
        cutoff = not_seen_cutoff()

        def rows():
            for vuln in filter_vulns(teams.team_findings(team, CONTAINERS), params).iterator(chunk_size=2000):
                vuln.export_status = vuln.display_status(cutoff)
                yield vuln

        columns = [("App ID", "owner_app_id"), *EXPORT_COLUMNS]
    noun = "server" if module == SERVERS else "container"
    response = StreamingHttpResponse(stream_vulns_csv(rows(), columns), content_type="text/csv")
    slug = "".join(c if c.isalnum() else "_" for c in team.name.lower()).strip("_") or "team"
    response["Content-Disposition"] = f'attachment; filename="{slug}_{noun}_vulnerabilities_{timezone.now():%Y%m%d}.csv"'
    return response


@admin_required
@require_POST
def team_notify(request, pk):
    team = get_object_or_404(ResolverTeam, pk=pk)
    module = _module(request)
    remark, include = _remark(request)
    try:
        batches.check_team(team, module)
    except NotificationNotAllowed as exc:
        messages.error(request, str(exc))
    else:
        batches.create([], module, remark, include, request.user, source=SendBatch.SINGLE, team=team)
        wait = " A bulk send is running, so it may take up to a minute." if batches.bulk_send_running() else ""
        messages.success(request, f"Email for {team.name} queued. This page shows when it's sent.{wait}")
    return redirect(_team_page(team, module))


@login_required
def team_sends(request, pk):
    team = get_object_or_404(teams.scoped_teams(request.user), pk=pk)
    return render(request, "vulns/_send_status.html", send_status_context(team, _module(request)))


def send_status_context(team, module):
    items = batches.recent_single_sends("", module, team=team)
    return {
        "send_items": items,
        "send_pending": any(i.status in (SendItem.WAITING, SendItem.SENDING) for i in items),
        "send_status_url": reverse("team_sends", args=[team.pk]) + f"?module={module}",
        "bulk_running": batches.bulk_send_running(),
    }


@account_assigner_required
@require_POST
def reassign(request):
    """Hands the ticked vulnerabilities to a resolver team, or back to the application team."""
    module = SERVERS if request.POST.get("module") == SERVERS else CONTAINERS
    choice = request.POST.get("team") or ""
    team = None
    if choice == "rules":
        try:
            changed = teams.follow_rules(module, request.POST.getlist("ids"), request.POST.get("reason"), request.user)
        except ValueError as exc:
            messages.error(request, f"Nothing was reassigned. {exc}")
            return _back(request, "team_list")
        messages.success(
            request, f"The routing rules decide who handles them from now on. {changed} changed team."
        )
        return _back(request, "team_list")
    if choice != "app":
        team = ResolverTeam.objects.filter(pk=choice).first() if choice.isdigit() else None
        if team is None:
            messages.error(request, "Nothing was reassigned. Choose who handles them.")
            return _back(request, "team_list")
    try:
        changed = teams.assign(module, request.POST.getlist("ids"), team, request.POST.get("reason"), request.user)
    except ValueError as exc:
        messages.error(request, f"Nothing was reassigned. {exc}")
        return _back(request, "team_list")
    where = team.name if team else "the application team"
    if changed:
        messages.success(request, f"{changed} vulnerabilit{'y' if changed == 1 else 'ies'} now handled by {where}.")
    else:
        messages.info(request, f"Those vulnerabilities were already handled by {where}.")
    if team and request.POST.get("make_rule") and request.user.is_admin:
        return redirect(_rule_from_selection(request, module, team))
    return _back(request, "team_list")


def _rule_from_selection(request, module, team):
    """The rule editor, filled in to send the ticked vulnerabilities' QIDs (or CVEs) to the team everywhere."""
    from urllib.parse import urlencode

    ids = [int(i) for i in request.POST.getlist("ids") if str(i).isdigit()][: teams.MAX_REASSIGN]
    model = teams.finding_model(module)
    if module == SERVERS:
        field, values = "qid", sorted(set(model.objects.filter(pk__in=ids).values_list("qid", flat=True)))
    else:
        field = "cve"
        values = sorted(set(model.objects.filter(pk__in=ids, cve_ref__isnull=False).values_list("cve_ref__cve", flat=True)))
    label = "QID" if field == "qid" else "CVE"
    name = f"{label} {', '.join(values[:3])}{'…' if len(values) > 3 else ''}" if values else team.name
    query = {"module": module, "team": team.pk, "field": field, "values": "\n".join(values), "name": name[:200],
             "next": _safe_next(request) or ""}
    return reverse("routing_new") + "?" + urlencode(query)


@login_required
def finding_history(request, module, pk):
    """Who handed one vulnerability to which team, and why. Shown in a small page linked from the tables."""
    from accounts.permissions import can_view_app

    module = SERVERS if module == SERVERS else CONTAINERS
    finding = get_object_or_404(teams.finding_model(module), pk=pk)
    app_id = finding.server.app_id if module == SERVERS else finding.owner_app_id
    team_ok = finding.resolver_team_id and teams.scoped_teams(request.user).filter(pk=finding.resolver_team_id).exists()
    app_ok = can_view_app(request.user, app_id) and not (finding.resolver_team_id and teams.hides_handed_over(request.user))
    if not (app_ok or team_ok):
        raise Http404
    context = {
        "finding": finding, "module": module, "app_id": app_id, "changes": teams.history(module, finding.pk),
        "next": _safe_next(request),
    }
    return render(request, "vulns/finding_history.html", context)
