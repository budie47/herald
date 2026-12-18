"""Changes to resolver teams, routing rules and who fixes which finding. Each is checked here and audited."""

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from apps.core import audit
from apps.core.text import same
from apps.dashboard.services import request_refresh
from apps.webhooks import services as webhooks

from . import routing
from .models import ResolverTeam, RoutingRule, Source
from .selectors import name_taken

MAX_HAND_OVER = 500
TEAM_FIELDS = ["name", "description", "emails", "escalation_name", "escalation_email", "extra_emails"]
RULE_FIELDS = ["name", "source", "conditions", "team", "enabled", "note"]


# Teams ------------------------------------------------------------------------------------------------------------


def _check_name(team):
    other = name_taken(team.name, exclude=team)
    if other is not None:
        raise ValidationError(
            {"name": f"There is already a team called {other.name} (capitals don't matter)."}
        )


@transaction.atomic
def create_team(*, actor, request=None, **fields):
    team = ResolverTeam(created_by=actor, **{k: fields.get(k, "") for k in TEAM_FIELDS})
    team.name = team.name.strip()
    _check_name(team)
    team.full_clean()
    team.save()
    audit.record("team.created", actor=actor, target=team, request=request)
    return team


@transaction.atomic
def update_team(*, actor, team, request=None, **fields):
    changes = {}
    for name in TEAM_FIELDS:
        # Text typed in a browser ends its lines with \r\n: that alone isn't a change.
        if name in fields and not same(getattr(team, name), fields[name]):
            changes[name] = [getattr(team, name), fields[name]]
            setattr(team, name, fields[name])
    if changes:
        team.name = team.name.strip()
        _check_name(team)
        team.full_clean()
        team.save()
        audit.record("team.updated", actor=actor, target=team, request=request, changes=changes)
    return team


@transaction.atomic
def delete_team(*, actor, team, request=None):
    """Its findings go back to their application teams (with history), its open follow-ups are closed and kept, and
    its routing rules are deleted; the remaining rules then run again. Returns how many findings went back."""
    from apps.notifications.services import close_for_deleted_team

    team = ResolverTeam.objects.select_for_update().get(pk=team.pk)
    close_for_deleted_team(actor=actor, team=team, request=request)
    released = 0
    now = timezone.now()
    for source in Source.values:
        findings = routing.finding_model(source).objects.filter(resolver_team=team)
        routing.record(source, findings, None, f"Team {team.name} was deleted.", actor)
        # Unlocked: other rules may take them now.
        released += findings.update(resolver_team=None, routing_rule=None, team_locked=False, updated_at=now)
    rules = team.routing_rules.count()
    audit.record(
        "team.deleted", actor=actor, target=team, request=request, findings_released=released, rules=rules
    )
    team.delete()
    routing.renumber(routing.ordered())
    routing.request_apply()
    request_refresh()
    return released


# Who fixes a finding ----------------------------------------------------------------------------------------------


def _checked_ids(ids, reason):
    if not (reason or "").strip():
        raise ValidationError("Give a reason for the change.")
    ids = list(dict.fromkeys(int(i) for i in ids if str(i).isdigit()))
    if not ids:
        raise ValidationError("Tick at least one finding.")
    if len(ids) > MAX_HAND_OVER:
        raise ValidationError(f"Change at most {MAX_HAND_OVER} findings at a time.")
    return ids


@transaction.atomic
def hand_over(*, actor, source, ids, team, reason, request=None):
    """Hand findings to a team, or back to their application team when `team` is None. A person's choice: routing
    rules leave these findings alone from now on. Returns how many changed team."""
    ids = _checked_ids(ids, reason)
    model = routing.finding_model(source)
    ids = list(model.objects.select_for_update().filter(pk__in=ids).values_list("pk", flat=True))
    rows = model.objects.filter(pk__in=ids)
    target = team.pk if team else None
    changing = rows.exclude(resolver_team_id=target) if target else rows.filter(resolver_team__isnull=False)
    changed = routing.record(source, changing, team, reason.strip(), actor)
    changing_ids = list(changing.values_list("pk", flat=True))
    now = timezone.now()
    model.objects.filter(pk__in=changing_ids).update(resolver_team=team, updated_at=now)
    model.objects.filter(pk__in=ids).update(team_locked=True, routing_rule=None)
    if changed:
        request_refresh()
        audit.record(
            "findings.handed_over",
            actor=actor,
            request=request,
            source=source,
            findings=changed,
            team=team.name if team else None,
            reason=reason.strip(),
        )
        webhooks.emit(
            "ownership.changed",
            {
                "object": "findings",
                "source": source,
                "findings": changing_ids,
                "team": team.name if team else None,
            },
        )
    return changed


@transaction.atomic
def follow_rules(*, actor, source, ids, reason, request=None):
    """Let the routing rules decide again for findings a person placed. Returns how many changed team."""
    ids = _checked_ids(ids, reason)
    routing.finding_model(source).objects.filter(pk__in=ids).update(team_locked=False)
    changed = routing.apply(source, actor, ids)
    audit.record(
        "findings.follow_rules",
        actor=actor,
        request=request,
        source=source,
        findings=len(ids),
        moved=changed,
        reason=reason.strip(),
    )
    if changed:
        request_refresh()
    return changed


# Routing rules ----------------------------------------------------------------------------------------------------


def _rule_changed(rule, actor, action, request, **details):
    audit.record(f"routing_rule.{action}", actor=actor, target=rule, request=request, **details)
    routing.request_apply()
    request_refresh()


@transaction.atomic
def save_rule(*, actor, rule=None, after="", request=None, **fields):
    """Create a rule (rule=None) or change one. `after`: "first", "last"/"" or another rule's id."""
    creating = rule is None
    rule = rule or RoutingRule(created_by=actor)
    changes = {}
    for name in RULE_FIELDS:
        if name in fields:
            old = getattr(rule, name, None) if not creating else None
            new = fields[name]
            if old != new:
                changes[name] = [str(old) if name == "team" else old, str(new) if name == "team" else new]
            setattr(rule, name, new)
    rule.updated_by = actor
    rule.full_clean()
    rule.save()
    if creating or after:
        routing.place(rule, after)
    _rule_changed(rule, actor, "created" if creating else "updated", request, changes=changes)
    return rule


@transaction.atomic
def toggle_rule(*, actor, rule, request=None):
    """Turning a rule off sends what it handed over back to the application teams, unless a later rule takes it."""
    rule.enabled = not rule.enabled
    rule.updated_by = actor
    rule.save(update_fields=["enabled", "updated_by", "updated_at"])
    _rule_changed(rule, actor, "enabled" if rule.enabled else "disabled", request)
    return rule


@transaction.atomic
def move_rule(*, actor, rule, step, request=None):
    if routing.move(rule, step):
        _rule_changed(rule, actor, "moved", request, step=step)


@transaction.atomic
def delete_rule(*, actor, rule, request=None):
    _rule_changed(rule, actor, "deleted", request, team=rule.team.name)
    rule.delete()
    routing.renumber(routing.ordered())
