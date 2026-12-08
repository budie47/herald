"""Resolver teams > Routing rules: the list, the editor with its live preview, and turning rules on, off or around."""
from django.contrib import messages
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from accounts.permissions import admin_required

from . import routing, teams
from .models import CONTAINERS, SERVERS, ResolverTeam, RoutingRule
from .views import _safe_next


def _module(value):
    return CONTAINERS if value == CONTAINERS else SERVERS


@admin_required
def routing_list(request):
    rules = list(RoutingRule.objects.select_related("team"))
    counts = routing.open_now(rules)
    for rule in rules:
        rule.open_now = counts.get(rule.pk, 0)
    context = {
        "tab": "rules",
        **teams.tab_counts(request.user),
        "rules": rules,
        "teams_exist": ResolverTeam.objects.exists(),
        "running": _running(),
    }
    return render(request, "settings/routing_list.html", context)


def _running():
    from .jobs import ROUTE
    from .models import Job

    return Job.objects.filter(kind=ROUTE, status__in=[Job.QUEUED, Job.RUNNING]).exists()


def _posted(request):
    """The editor's fields, as typed. Conditions come as parallel lists: field, op and values."""
    return {
        "name": (request.POST.get("name") or "").strip()[:200],
        "module": _module(request.POST.get("module")),
        "team": request.POST.get("team") or "",
        "enabled": request.POST.get("enabled") == "on",
        "note": (request.POST.get("note") or "").strip()[:500],
        "after": request.POST.get("after") or "",
        "fields": request.POST.getlist("field"),
        "ops": request.POST.getlist("op"),
        "values": request.POST.getlist("values"),
    }


def _condition_rows(fields, ops, values):
    rows = [{"field": f, "op": o, "values": v} for f, o, v in zip(fields, ops, values)]
    return rows or [{"field": "", "op": RoutingRule.IS_ONE_OF, "values": ""}]


def _editor(request, rule=None):
    rules = [r for r in RoutingRule.objects.select_related("team") if not rule or r.pk != rule.pk]
    if request.method == "POST":
        data = _posted(request)
    elif rule:
        before = [r for r in RoutingRule.objects.order_by("position", "id") if r.position < rule.position or (r.position == rule.position and r.pk < rule.pk)]
        data = {
            "name": rule.name, "module": rule.module, "team": str(rule.team_id), "enabled": rule.enabled, "note": rule.note,
            "after": str(before[-1].pk) if before else "first",
            "fields": [c["field"] for c in rule.conditions], "ops": [c["op"] for c in rule.conditions],
            "values": ["\n".join(c["values"]) for c in rule.conditions],
        }
    else:  # a new rule, maybe filled in from the reassign bar
        field = request.GET.get("field") or ""
        data = {
            "name": (request.GET.get("name") or "")[:200], "module": _module(request.GET.get("module")),
            "team": request.GET.get("team") or "", "enabled": True, "note": "", "after": "",
            "fields": [field] if field else [], "ops": [RoutingRule.IS_ONE_OF] if field else [],
            "values": [request.GET.get("values") or ""] if field else [],
        }
    error = None
    if request.method == "POST":
        team = ResolverTeam.objects.filter(pk=data["team"]).first() if data["team"].isdigit() else None
        try:
            if not data["name"]:
                raise routing.RuleError("Give the rule a name.")
            if team is None:
                raise routing.RuleError("Choose the team to send them to.")
            conditions = routing.clean_conditions(data["module"], data["fields"], data["ops"], data["values"])
        except routing.RuleError as exc:
            error = str(exc)
        else:
            old_module = rule.module if rule else None
            with transaction.atomic():
                target = rule or RoutingRule(created_by=request.user)
                target.name, target.module, target.team, target.enabled = data["name"], data["module"], team, data["enabled"]
                target.conditions, target.note, target.updated_by = conditions, data["note"], request.user
                target.save()
                routing.place(target, data["after"])
            for module in {target.module, old_module} - {None}:
                routing.queue(module, request.user)
            verb = "saved" if rule else "added"
            messages.success(
                request, f"Rule “{target.name}” {verb}. Herald is moving the matching vulnerabilities now; "
                "counts update when it finishes.",
            )
            return redirect(_safe_next(request) or "routing_list")
    context = {
        "tab": "rules",
        **teams.tab_counts(request.user),
        "rule": rule,
        "data": data,
        "conditions": _condition_rows(data["fields"], data["ops"], data["values"]),
        "error": error,
        "teams": ResolverTeam.objects.all(),
        "rules": rules,
        "fields": RoutingRule.FIELDS,
        "ops": RoutingRule.OP_CHOICES,
        "modules": RoutingRule.MODULE_CHOICES,
        "next": _safe_next(request),
    }
    return render(request, "settings/routing_form.html", context)


@admin_required
def routing_new(request):
    if not ResolverTeam.objects.exists():
        messages.info(request, "Add a resolver team first. Rules send vulnerabilities to one.")
        return redirect("team_create")
    return _editor(request)


@admin_required
def routing_edit(request, pk):
    return _editor(request, get_object_or_404(RoutingRule, pk=pk))


@admin_required
def routing_preview(request):
    """The editor's live preview: what saving would do now. Read-only, so it answers GET."""
    module = _module(request.GET.get("module"))
    rule = RoutingRule.objects.filter(pk=request.GET.get("rule")).first() if (request.GET.get("rule") or "").isdigit() else None
    team = ResolverTeam.objects.filter(pk=request.GET.get("team")).first() if (request.GET.get("team") or "").isdigit() else None
    context = {"module": module, "team": team, "is_servers": module == SERVERS}
    try:
        conditions = routing.clean_conditions(
            module, request.GET.getlist("field"), request.GET.getlist("op"), request.GET.getlist("values")
        )
    except routing.RuleError as exc:
        context["error"] = str(exc)
    else:
        context["p"] = routing.preview(module, conditions, team, rule, request.GET.get("after") or "")
    return render(request, "settings/_routing_preview.html", context)


@admin_required
@require_POST
def routing_toggle(request, pk):
    rule = get_object_or_404(RoutingRule, pk=pk)
    rule.enabled = not rule.enabled
    rule.updated_by = request.user
    rule.save(update_fields=["enabled", "updated_by", "updated_at"])
    routing.queue(rule.module, request.user)
    if rule.enabled:
        messages.success(request, f"Rule “{rule.name}” is on. Herald is moving the matching vulnerabilities now.")
    else:
        messages.success(request, f"Rule “{rule.name}” is off. Its vulnerabilities go back to their application teams, unless a later rule takes them.")
    return redirect("routing_list")


@admin_required
@require_POST
def routing_move(request, pk):
    rule = get_object_or_404(RoutingRule, pk=pk)
    with transaction.atomic():
        moved = routing.move(rule, -1 if request.POST.get("direction") == "up" else 1)
    if moved:
        routing.queue(rule.module, request.user)
    return redirect("routing_list")


@admin_required
@require_POST
def routing_delete(request, pk):
    rule = get_object_or_404(RoutingRule, pk=pk)
    name, module = rule.name, rule.module
    with transaction.atomic():
        # Its vulnerabilities stay with the team until the worker re-runs the rules, which then decides again.
        from .teams import finding_model

        finding_model(module).objects.filter(routing_rule=rule).update(routing_rule=None)
        rule.delete()
        routing.renumber(list(RoutingRule.objects.order_by("position", "id")))
    routing.queue(module, request.user)
    messages.success(request, f"Rule “{name}” deleted. Its vulnerabilities go back to their application teams, unless another rule takes them.")
    return redirect("routing_list")
