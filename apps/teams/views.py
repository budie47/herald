"""Resolver team pages, handing findings over, and routing rules."""

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db.models import Count, F, Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from apps.accounts.decorators import capability_required
from apps.core import bulk_import
from apps.core.forms import apply_errors
from apps.core.models import SiteSettings
from apps.findings import policy
from apps.findings.selectors import open_counts as finding_counts

from . import importer, routing, services
from .forms import NotifyTeamForm, TeamForm
from .models import FIELDS, Op, ResolverTeam, RoutingRule, Source, TeamChange
from .selectors import open_counts, visible_teams

TOP = 15


def _source(value):
    return value if value in Source.values else Source.SERVER


def _safe_next(url, default):
    return url if url and url.startswith("/") and not url.startswith("//") else default


# Teams ------------------------------------------------------------------------------------------------------------


def team_list(request):
    from apps.notifications.models import OPEN_STATUSES, FollowUp

    q = request.GET.get("q", "").strip()
    # Ordered again: Django drops Meta.ordering from a query with GROUP BY, such as this annotate().
    teams = (
        visible_teams(request.user)
        .annotate(rules=Count("routing_rules", filter=Q(routing_rules__enabled=True)))
        .order_by("name")
    )
    if q:
        teams = teams.filter(
            Q(name__icontains=q)
            | Q(description__icontains=q)
            | Q(emails__icontains=q)
            | Q(escalation_name__icontains=q)
            | Q(escalation_email__icontains=q)
            | Q(extra_emails__icontains=q)
        )
    teams = list(teams)
    counts = open_counts(teams)
    days = SiteSettings.load().follow_up_overdue_days
    follow_ups = {}
    for f in FollowUp.objects.filter(team__in=teams, status__in=OPEN_STATUSES):
        follow_ups.setdefault(f.team_id, []).append(f)
    for team in teams:
        team.counts = counts[team.pk]
        team.counts["open"] = team.counts["cloud"] + team.counts["server"]
        team.open_follow_ups = follow_ups.get(team.pk, [])
        team.overdue = any(f.is_overdue(days) for f in team.open_follow_ups)
    return render(request, "teams/list.html", {"teams": teams, "q": q})


def _team_or_404(request, pk):
    return get_object_or_404(visible_teams(request.user), pk=pk)


def _summary(team, source):
    model = routing.finding_model(source)
    findings = model.objects.filter(resolver_team=team)
    open_ = findings.filter(status="open")
    kind = "cloud" if source == Source.CLOUD else "server"
    overdue = policy.cloud_overdue_q() if source == Source.CLOUD else policy.server_overdue_q()
    app_field = "application__app_id" if source == Source.CLOUD else "host__server__application__app_id"
    return {
        "counts": finding_counts(findings, kind=kind),
        "remediated": findings.filter(status="remediated").count(),
        "apps": open_.values(app_field).distinct().count(),
        "by_vulnerability": list(
            open_.values("vulnerability__key", "vulnerability__title")
            .annotate(
                open=Count("id"), apps=Count(app_field, distinct=True), overdue=Count("id", filter=overdue)
            )
            .order_by("-open", "vulnerability__key")[:TOP]
        ),
        "by_application": list(
            open_.values(app_id=F(app_field))
            .annotate(open=Count("id"), overdue=Count("id", filter=overdue))
            .order_by("-open", "app_id")[:TOP]
        ),
        "manual": open_.filter(team_locked=True).count(),
    }


def team_detail(request, pk):
    from apps.notifications.content import recipients
    from apps.notifications.models import Notification
    from apps.notifications.services import open_follow_up

    team = _team_or_404(request, pk)
    source = _source(request.GET.get("source"))
    follow_up = open_follow_up(team, source)
    to_owner = getattr(follow_up, "status", "") == "escalated"
    list_url = reverse("cloud_findings:list" if source == Source.CLOUD else "server_findings:list")
    context = {
        "team": team,
        "source": source,
        "sources": Source.choices,
        "summary": _summary(team, source),
        "follow_up": follow_up,
        "next_to": recipients(team, to_owner),
        "site": SiteSettings.load(),
        "notify_form": NotifyTeamForm(),
        "emails": Notification.objects.filter(team=team, source=source)[:10],
        "rules": team.routing_rules.filter(source=source).order_by("position"),
        "findings_url": f"{list_url}?team={team.pk}",
    }
    return render(request, "teams/detail.html", context)


@capability_required("teams.manage")
def team_form(request, pk=None):
    team = get_object_or_404(ResolverTeam, pk=pk) if pk else None
    form = TeamForm(request.POST or None, instance=ResolverTeam.objects.get(pk=pk) if pk else None)
    if request.method == "POST" and form.is_valid():
        fields = {k: form.cleaned_data[k] for k in services.TEAM_FIELDS}
        try:
            if team is None:
                team = services.create_team(actor=request.user, request=request, **fields)
            else:
                services.update_team(actor=request.user, team=team, request=request, **fields)
        except ValidationError as exc:
            apply_errors(form, exc)
        else:
            messages.success(request, f"Team {team.name} saved.")
            return redirect("teams:detail", team.pk)
    status = 400 if form.errors else 200
    return render(request, "teams/form.html", {"form": form, "team": team}, status=status)


@capability_required("teams.manage")
def team_delete(request, pk):
    team = get_object_or_404(ResolverTeam, pk=pk)
    if request.method == "POST":
        name = team.name
        released = services.delete_team(actor=request.user, team=team, request=request)
        messages.success(
            request, f"Team {name} deleted. {released} findings went back to their application teams."
        )
        return redirect("teams:list")
    counts = open_counts([team])[team.pk]
    return render(
        request, "teams/delete.html", {"team": team, "counts": counts, "rules": team.routing_rules.all()}
    )


@require_POST
@capability_required("notifications.send")
def team_notify(request, pk):
    from apps.notifications import services as notify

    team = get_object_or_404(ResolverTeam, pk=pk)
    source = _source(request.POST.get("source"))
    form = NotifyTeamForm(request.POST)
    form.is_valid()
    try:
        batch = notify.queue_team(
            actor=request.user,
            source=source,
            team=team,
            remark=form.cleaned_data.get("remark", ""),
            escalate=request.POST.get("escalate") == "1",
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return redirect(f"{reverse('teams:detail', args=[team.pk])}?source={source}")
    messages.success(request, f"Email to team {team.name} queued.")
    return redirect("notifications:batch", batch.pk)


# Import -----------------------------------------------------------------------------------------------------------

IMPORT = bulk_import.ImportPages(
    importer=importer,
    session_key="teams_import",
    template="teams/import.html",
    urls={"upload": "teams:import", "apply": "teams:import_apply", "template": "teams:import_template"},
    noun="team",
    nouns="teams",
    key_label="Team",
    existing_label="Teams already in Herald",
    done_url="teams:list",
    changed_notice="Resolver teams changed since the file was checked. Look over the result again.",
)


@capability_required("teams.manage")
def team_import(request):
    """Upload a CSV or Excel file of resolver teams and their contacts, and see what importing it would do."""
    return IMPORT.upload(request)


@require_POST
@capability_required("teams.manage")
def team_import_apply(request):
    return IMPORT.apply(request)


@capability_required("teams.manage")
def team_import_template(request, fmt):
    """An empty file with the import's columns, as CSV or Excel."""
    return bulk_import.template_response(
        fmt,
        file_stem="herald-resolver-teams-template",
        columns=importer.COLUMNS,
        sheet_title="Resolver teams",
        notes=importer.TEMPLATE_NOTES,
    )


# Handing findings over --------------------------------------------------------------------------------------------


@require_POST
@capability_required("findings.hand_over")
def hand_over(request):
    """The bar under a findings table: hand the ticked findings to a team, back to the application team, or let the
    routing rules decide."""
    source = _source(request.POST.get("source"))
    ids = request.POST.getlist("ids")
    choice = request.POST.get("to", "")
    reason = request.POST.get("reason", "")
    default = reverse("cloud_findings:list" if source == Source.CLOUD else "server_findings:list")
    back = _safe_next(request.POST.get("next"), default)
    try:
        if choice == "rules":
            n = services.follow_rules(
                actor=request.user, source=source, ids=ids, reason=reason, request=request
            )
            messages.success(
                request, f"The routing rules decide again. {n} finding{'s' if n != 1 else ''} moved."
            )
            return redirect(back)
        team = None
        if choice != "app":
            team = ResolverTeam.objects.filter(pk=choice).first() if choice.isdigit() else None
            if team is None:
                raise ValidationError("Choose a team, the application team, or the routing rules.")
        n = services.hand_over(
            actor=request.user, source=source, ids=ids, team=team, reason=reason, request=request
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return redirect(back)
    where = f"team {team.name}" if team else "their application teams"
    messages.success(request, f"{n} finding{'s' if n != 1 else ''} handed to {where}.")
    if team and request.POST.get("make_rule"):
        model = routing.finding_model(source)
        keys = model.objects.filter(pk__in=[i for i in ids if i.isdigit()]).values_list(
            "vulnerability__key", flat=True
        )
        values = sorted({k.removeprefix("QID-") for k in keys})
        field = "qid" if source == Source.SERVER else "cve"
        params = f"source={source}&team={team.pk}&field={field}&values={','.join(values)}"
        return redirect(f"{reverse('teams:rule_new')}?{params}")
    return redirect(back)


def history(source, finding_id):
    return TeamChange.objects.filter(source=source, finding_id=finding_id).select_related("changed_by")


# Routing rules ----------------------------------------------------------------------------------------------------


@capability_required("teams.manage")
def rule_list(request):
    rules = list(RoutingRule.objects.select_related("team", "updated_by").order_by("position", "id"))
    counts = routing.handed_now(rules)
    for rule in rules:
        rule.handed = counts.get(rule.pk, 0)
    return render(request, "teams/rules.html", {"rules": rules})


def _editor_context(request, rule, source, data, error="", preview=None):
    rows = data["conditions"] + [{"field": "", "op": Op.IS, "values": []}] * max(
        1, 3 - len(data["conditions"])
    )
    return {
        "rule": rule,
        "source": source,
        "sources": Source.choices,
        "fields": FIELDS[source],
        "ops": Op.choices,
        "teams": ResolverTeam.objects.all(),
        "others": routing.ordered(exclude=rule),
        "data": data,
        "rows": [{**row, "text": "\n".join(row["values"])} for row in rows],
        "error": error,
        "preview": preview,
    }


def _posted(request):
    return {
        "name": request.POST.get("name", "").strip(),
        "team": request.POST.get("team", ""),
        "enabled": request.POST.get("enabled") == "on",
        "note": request.POST.get("note", "").strip(),
        "after": request.POST.get("after", ""),
        "conditions": [],
    }


@capability_required("teams.manage")
def rule_form(request, pk=None):
    rule = get_object_or_404(RoutingRule, pk=pk) if pk else None
    if request.method != "POST":
        source = rule.source if rule else _source(request.GET.get("source"))
        if rule:
            data = {
                "name": rule.name,
                "team": str(rule.team_id),
                "enabled": rule.enabled,
                "note": rule.note,
                "after": "",
                "conditions": rule.conditions,
            }
        else:
            field = request.GET.get("field", "")
            values = routing.split_values(request.GET.get("values", ""))
            conditions = [{"field": field, "op": Op.IS, "values": values}] if field and values else []
            data = {
                "name": "",
                "team": request.GET.get("team", ""),
                "enabled": True,
                "note": "",
                "after": "",
                "conditions": conditions,
            }
        return render(request, "teams/rule_form.html", _editor_context(request, rule, source, data))

    source = rule.source if rule else _source(request.POST.get("source"))
    data = _posted(request)
    error, preview = "", None
    try:
        data["conditions"] = routing.clean_conditions(
            source, request.POST.getlist("field"), request.POST.getlist("op"), request.POST.getlist("values")
        )
        team = ResolverTeam.objects.filter(pk=data["team"]).first() if data["team"].isdigit() else None
        if team is None:
            raise routing.RuleError("Choose the team that fixes these findings.")
        if not data["name"]:
            raise routing.RuleError("Give the rule a name.")
        if request.POST.get("action") == "preview":
            preview = routing.preview(source, data["conditions"], team, rule, data["after"])
        else:
            rule = services.save_rule(
                actor=request.user,
                rule=rule,
                after=data["after"],
                request=request,
                name=data["name"],
                source=source,
                conditions=data["conditions"],
                team=team,
                enabled=data["enabled"],
                note=data["note"],
            )
            messages.success(request, f"Rule '{rule.name}' saved. Herald is applying the rules now.")
            return redirect("teams:rules")
    except (routing.RuleError, ValidationError) as exc:
        error = " ".join(exc.messages) if isinstance(exc, ValidationError) else str(exc)
        data["conditions"] = [
            {"field": f, "op": o, "values": routing.split_values(v)}
            for f, o, v in zip(
                request.POST.getlist("field"),
                request.POST.getlist("op"),
                request.POST.getlist("values"),
                strict=False,
            )
            if f or v.strip()
        ]
    context = _editor_context(request, rule, source, data, error, preview)
    return render(request, "teams/rule_form.html", context, status=400 if error else 200)


@require_POST
@capability_required("teams.manage")
def rule_action(request, pk, action):
    rule = get_object_or_404(RoutingRule, pk=pk)
    if action == "toggle":
        services.toggle_rule(actor=request.user, rule=rule, request=request)
        messages.success(request, f"Rule '{rule.name}' turned {'on' if rule.enabled else 'off'}.")
    elif action in ("up", "down"):
        services.move_rule(actor=request.user, rule=rule, step=-1 if action == "up" else 1, request=request)
    elif action == "delete":
        services.delete_rule(actor=request.user, rule=rule, request=request)
        messages.success(
            request,
            f"Rule '{rule.name}' deleted. What it handed over goes back unless a later rule takes it.",
        )
    else:
        raise Http404
    return redirect("teams:rules")
