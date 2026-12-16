"""Routing rules: hand matching open findings to a resolver team without anyone ticking them.

Enabled rules are checked by position and the first that matches wins. They run in the worker after each import,
each day, and whenever a rule changes or an App ID or server match changes. A finding a person handed over (or back)
has `team_locked` set and rules never move it. A finding a rule handed over that no rule matches any more goes back
to its application team. Every move is recorded in TeamChange with the rule's name, in one INSERT ... SELECT, so a
rule that moves a million findings stays quick.
"""

import re

from django.db import connection, transaction
from django.db.models import CharField, Count, F, Q, Value
from django.db.models.functions import Coalesce, Concat, Left
from django.utils import timezone

from .models import FIELDS, Op, RoutingRule, Source, TeamChange

MAX_CONDITIONS = 10
MAX_VALUES = 200
MAX_VALUE_LENGTH = 300
SAMPLE_SIZE = 10
NUMERIC_FIELDS = {"qid", "port"}

# The columns behind each field. A field with several columns matches when any of them does.
PATHS = {
    Source.SERVER: {
        "qid": ["vulnerability__key"],
        "title": ["vulnerability__title"],
        "port": ["ports"],
        "solution": ["vulnerability__solution"],
        "server": ["host__server__name", "host__name"],
        "environment": ["host__server__environment"],
        "os": ["host__os", "host__server__os"],
        "app_id": ["host__server__application__app_id"],
    },
    Source.CLOUD: {
        "provider": ["account__provider"],
        "account": ["account__account_id", "account__name"],
        "environment": ["environment"],
        "asset_type": ["asset_type"],
        "cluster": ["cluster"],
        "registry": ["registry"],
        "repository": ["repository"],
        "image": ["image"],
        "package": ["package"],
        "cve": ["vulnerability__key"],
        "app_id": ["application__app_id"],
    },
}


class RuleError(ValueError):
    pass


def finding_model(source):
    from apps.findings.models import CloudFinding, ServerFinding

    return CloudFinding if source == Source.CLOUD else ServerFinding


# Matching ---------------------------------------------------------------------------------------------------------


def condition_q(source, condition):
    field, op, values = condition["field"], condition["op"], condition["values"]
    if field == "qid" and op == Op.IS:
        return Q(vulnerability__key__in=[f"QID-{v}" for v in values])  # exact, so the unique index is used
    q = Q()
    for path in PATHS[source][field]:
        for value in values:
            if field == "port":  # ports read "443/TCP, 3389/TCP": "is one of" matches whole port numbers only
                pattern = rf"(^|[^0-9]){re.escape(value)}([^0-9]|$)" if op == Op.IS else re.escape(value)
                q |= Q(**{f"{path}__iregex": pattern})
            elif op == Op.IS:
                q |= Q(**{f"{path}__iexact": value})
            else:
                q |= Q(**{f"{path}__icontains": value})
    return q


def rule_q(rule):
    """Every condition must match."""
    q = Q()
    for condition in rule.conditions:
        q &= condition_q(rule.source, condition)
    return q


def _app_expr(source):
    path = "application__app_id" if source == Source.CLOUD else "host__server__application__app_id"
    return Coalesce(F(path), Value(""))


def _label_expr(source):
    where = F("asset_id") if source == Source.CLOUD else Coalesce(F("host__server__name"), F("host__name"))
    return Left(Concat(F("vulnerability__key"), Value(" on "), where, output_field=CharField()), 300)


# Applying ---------------------------------------------------------------------------------------------------------


def record(source, findings, team, reason, user, rule_name=""):
    """One TeamChange per finding in `findings`, written by the database. Returns how many."""
    rows = findings.annotate(
        r_app=_app_expr(source),
        r_label=_label_expr(source),
        r_old=Coalesce(F("resolver_team__name"), Value("")),
    ).values("id", "r_app", "r_label", "resolver_team_id", "r_old")
    sql, params = rows.query.sql_with_params()
    with connection.cursor() as cursor:
        cursor.execute(
            f"""INSERT INTO {TeamChange._meta.db_table} (source, finding_id, app_id, label, old_team_id,
                   old_team_name, new_team_id, new_team_name, reason, changed_by_id, changed_at, rule_name)
                SELECT %s, sub.id, sub.r_app, sub.r_label, sub.resolver_team_id, sub.r_old, %s, %s, %s, %s, now(), %s
                FROM ({sql}) sub""",  # noqa: S608 (Herald's own table and query; values are parameters)
            [
                source,
                team.pk if team else None,
                team.name if team else "",
                reason,
                user.pk if user else None,
                rule_name[:150],
                *params,  # the subquery comes last in the statement, so its parameters do too
            ],
        )
        return cursor.rowcount


@transaction.atomic
def apply(source, user=None, ids=None):
    """Bring every open finding no person has placed in line with the enabled rules. Returns how many moved.

    `ids` limits the work to some findings.
    """
    model = finding_model(source)
    base = model.objects.filter(status="open", team_locked=False)
    if ids is not None:
        base = base.filter(pk__in=list(ids))
    now = timezone.now()
    moved = 0
    taken = None  # what an earlier rule already matched
    for rule in RoutingRule.objects.filter(source=source, enabled=True).select_related("team"):
        q = rule_q(rule)
        matching = base.filter(q) if taken is None else base.filter(q).exclude(taken)
        stale = matching.exclude(resolver_team_id=rule.team_id, routing_rule_id=rule.pk)
        moved += record(
            source,
            stale.exclude(resolver_team_id=rule.team_id),
            rule.team,
            f"Routing rule: {rule.name}",
            user,
            rule.name,
        )
        # A finding already with this team but placed by another rule changes rule only: no history, no new date.
        stale.exclude(resolver_team_id=rule.team_id).update(
            resolver_team_id=rule.team_id, routing_rule_id=rule.pk, updated_at=now
        )
        stale.update(routing_rule_id=rule.pk)
        taken = q if taken is None else taken | q
    leftover = base.filter(resolver_team__isnull=False)
    if taken is not None:
        leftover = leftover.exclude(taken)
    moved += record(source, leftover, None, "No routing rule matches it any more.", user, "Routing rules")
    leftover.update(resolver_team=None, routing_rule=None, updated_at=now)
    return moved


def apply_all(user=None):
    """Both sources. Returns {source: moved}."""
    return {source: apply(source, user) for source in Source.values}


def request_apply():
    """Run the rules in the worker once the current transaction commits. Repeated requests collapse into one."""
    from .tasks import apply_routing_rules

    def defer():
        try:
            apply_routing_rules.defer()
        except Exception as exc:  # AlreadyEnqueued: a run is already waiting and will see this change too
            if type(exc).__name__ != "AlreadyEnqueued":
                raise

    transaction.on_commit(defer)


# The editor -------------------------------------------------------------------------------------------------------


def split_values(text):
    """Values typed in one box, separated by commas or new lines; duplicates dropped, order kept."""
    return list(dict.fromkeys(v.strip() for v in re.split(r"[,\n\r]+", text or "") if v.strip()))


def clean_conditions(source, fields, ops, texts):
    """Check the conditions the editor posted. Returns them, or raises RuleError saying what to fix."""
    known = dict(FIELDS.get(source, []))
    conditions = []
    for field, op, text in zip(fields, ops, texts, strict=False):
        values = split_values(text)
        if not field and not values:
            continue
        if field not in known:
            raise RuleError("Choose a field for each condition.")
        if op not in Op.values:
            raise RuleError(f"Choose how {known[field]} must match.")
        if not values:
            raise RuleError(f"Give at least one value for {known[field]}.")
        if len(values) > MAX_VALUES:
            raise RuleError(f"{known[field]} can have at most {MAX_VALUES} values.")
        if any(len(v) > MAX_VALUE_LENGTH for v in values):
            raise RuleError(f"Each value can be at most {MAX_VALUE_LENGTH} characters.")
        if field in NUMERIC_FIELDS and not all(v.isdigit() for v in values):
            raise RuleError(f"{known[field]} values must be numbers.")
        conditions.append({"field": field, "op": op, "values": values})
    if not conditions:
        raise RuleError("Add at least one condition.")
    if len(conditions) > MAX_CONDITIONS:
        raise RuleError(f"A rule can have at most {MAX_CONDITIONS} conditions.")
    return conditions


def ordered(exclude=None):
    qs = RoutingRule.objects.order_by("position", "id")
    return list(qs.exclude(pk=exclude.pk) if exclude is not None and exclude.pk else qs)


def renumber(rules):
    for position, rule in enumerate(rules, start=1):
        if rule.position != position:
            rule.position = position
            if rule.pk:
                RoutingRule.objects.filter(pk=rule.pk).update(position=position)


def place(rule, after):
    """Put the rule first ("first"), last ("" or "last") or after the rule with id `after`, and renumber."""
    others = ordered(exclude=rule)
    ids = [r.pk for r in others]
    if after == "first":
        index = 0
    elif str(after).isdigit() and int(after) in ids:
        index = ids.index(int(after)) + 1
    else:
        index = len(others)
    renumber(others[:index] + [rule] + others[index:])


def move(rule, step):
    """Swap the rule with its neighbour: -1 up, +1 down. Returns whether it moved."""
    rules = ordered()
    index = [r.pk for r in rules].index(rule.pk)
    target = index + step
    if not 0 <= target < len(rules):
        return False
    rules[index], rules[target] = rules[target], rules[index]
    renumber(rules)
    return True


def earlier_rules(source, rule=None, after=""):
    """The enabled rules of this source that come before `rule`, placed `after`."""
    rules = ordered(exclude=rule)
    ids = [r.pk for r in rules]
    if after == "first":
        before = []
    elif str(after).isdigit() and int(after) in ids:
        before = rules[: ids.index(int(after)) + 1]
    elif after in ("", "last") and rule is not None and rule.pk:
        before = [r for r in rules if (r.position, r.pk) < (rule.position, rule.pk)]
    else:
        before = rules
    return [r for r in before if r.enabled and r.source == source]


def preview(source, conditions, team, rule=None, after=""):
    """What saving the rule would do now: how many open findings match, and where they are today."""
    model = finding_model(source)
    matching = model.objects.filter(status="open").filter(
        rule_q(RoutingRule(source=source, conditions=conditions))
    )
    taken = Q()
    earlier = earlier_rules(source, rule, after)
    for other in earlier:
        taken |= rule_q(other)
    free = matching.filter(team_locked=False)
    free_taken = free.filter(taken) if earlier else free.none()
    if earlier:
        free = free.exclude(taken)
    team_pk = team.pk if team else None
    app_field = "application__app_id" if source == Source.CLOUD else "host__server__application__app_id"
    totals = matching.aggregate(n=Count("id"), apps=Count(app_field, distinct=True))
    related = (
        ("vulnerability", "application", "account", "resolver_team")
        if source == Source.CLOUD
        else ("vulnerability", "host__server__application", "resolver_team")
    )
    sample = list(matching.select_related(*related).order_by("-severity", "id")[:SAMPLE_SIZE])
    return {
        "match": totals["n"],
        "apps": totals["apps"],
        "from_app": free.filter(resolver_team__isnull=True).count(),
        "from_other": free.filter(resolver_team__isnull=False).exclude(resolver_team_id=team_pk).count(),
        "already": free.filter(resolver_team_id=team_pk).count() if team_pk else 0,
        "manual": matching.filter(team_locked=True).count(),
        "earlier": free_taken.count(),
        "sample": sample,
        "more": max(totals["n"] - len(sample), 0),
    }


def handed_now(rules):
    """{rule id: open findings it has handed over now}."""
    result = {}
    for source in Source.values:
        ids = [r.pk for r in rules if r.source == source]
        if ids:
            rows = (
                finding_model(source)
                .objects.filter(routing_rule__in=ids, status="open")
                .values("routing_rule")
                .annotate(n=Count("id"))
            )
            result.update({row["routing_rule"]: row["n"] for row in rows})
    return result
