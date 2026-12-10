"""Routing rules: hand matching vulnerabilities to a resolver team without anyone ticking them.

Enabled rules are checked by position and the first that matches wins. They run before every full summary refresh
(so after each import and each day) and when a rule changes. A vulnerability a person handed over, or handed back,
has `team_locked` set and rules never move it. One a rule handed over that no rule matches any more goes back to its
application team. Every move is kept in the vulnerability's history, with the rule's name.
"""
import re

from django.db import connection, transaction
from django.db.models import CharField, Count, F, Func, Q, Value
from django.db.models.functions import Coalesce, Concat, Left, NullIf

from .models import CONTAINERS, SERVERS, RoutingRule, TeamAssignment
from .teams import finding_model

MAX_CONDITIONS = 10
MAX_VALUES = 200
MAX_VALUE_LENGTH = 300
SAMPLE_SIZE = 10

# The columns behind each field. A field with several columns matches when any of them does.
PATHS = {
    SERVERS: {
        "qid": ["qid"], "title": ["title"], "port": ["ports"], "solution": ["solution"], "server": ["server__name"],
        "environment": ["server__environment"], "os": ["os", "server__os"], "app_id": ["server__app_id"],
    },
    CONTAINERS: {
        "provider": ["cloud_account__provider"], "account": ["cloud_account__account_id", "cloud_account__account_name"],
        "environment": ["environment"], "asset_type": ["context__asset_type"], "namespace": ["context__namespace"],
        "cluster": ["context__cluster"], "registry": ["context__registry"], "image": ["context__image"],
        "package": ["package_ref__package"], "cve": ["cve_ref__cve"], "app_id": ["owner_app_id"],
    },
}
NUMERIC_FIELDS = {"qid", "port"}


class RuleError(ValueError):
    pass


# --- matching ---------------------------------------------------------------------------------


def condition_q(module, condition):
    field, op, values = condition["field"], condition["op"], condition["values"]
    if field == "qid" and op == RoutingRule.IS_ONE_OF:
        return Q(qid__in=values)  # exact, so the QID index is used
    q = Q()
    for path in PATHS[module][field]:
        for value in values:
            if field == "port":  # ports is a list such as "443, 8443": match whole numbers only for "is one of"
                pattern = rf"(^|[^0-9]){re.escape(value)}([^0-9]|$)" if op == RoutingRule.IS_ONE_OF else re.escape(value)
                q |= Q(**{f"{path}__iregex": pattern})
            elif op == RoutingRule.IS_ONE_OF:
                q |= Q(**{f"{path}__iexact": value})
            else:
                q |= Q(**{f"{path}__icontains": value})
    return q


def rule_q(rule):
    """Every condition must match."""
    q = Q()
    for condition in rule.conditions:
        q &= condition_q(rule.module, condition)
    return q


def open_findings(module):
    return finding_model(module).objects.filter(status="open")


def _app_expr(module):
    return F("server__app_id") if module == SERVERS else Coalesce(F("owner_app_id"), Value(""))


def _label_expr(module):
    if module == SERVERS:
        label = Concat(Value("QID "), F("qid"), Value(" on "), F("server__name"), output_field=CharField())
    else:
        parts = [NullIf(F(path), Value("")) for path in ("cve_ref__cve", "package_ref__package", "asset_ref__asset_id", "alert_id")]
        label = Func(*parts, function="concat_ws", template="concat_ws(' · ', %(expressions)s)", output_field=CharField())
    return Left(label, 300)


# --- applying ---------------------------------------------------------------------------------


def _record(module, findings, team, reason, user, rule_name):
    """Writes one history row per finding, in the database, so a rule moving thousands stays quick."""
    rows = findings.annotate(
        r_app=_app_expr(module), r_label=_label_expr(module), r_old=Coalesce(F("resolver_team__name"), Value("")),
    ).values("id", "r_app", "r_label", "resolver_team_id", "r_old")
    sql, params = rows.query.sql_with_params()
    with connection.cursor() as cursor:
        cursor.execute(
            f"""INSERT INTO {TeamAssignment._meta.db_table} (module, finding_id, app_id, label, old_team_id,
                   old_team_name, new_team_id, new_team_name, reason, changed_by_id, changed_at, rule_name)
                SELECT %s, sub.id, sub.r_app, sub.r_label, sub.resolver_team_id, sub.r_old, %s, %s, %s, %s, now(), %s
                FROM ({sql}) sub""",
            [module, team.pk if team else None, team.name if team else "", reason, user.pk if user else None,
             rule_name[:200], *params],  # the subquery comes last in the statement, so its parameters do too
        )
        return cursor.rowcount


@transaction.atomic
def apply(module, user=None, ids=None):
    """Brings every open vulnerability that no person has placed in line with the enabled rules.

    Returns how many changed team. `ids` limits the work to some vulnerabilities.
    """
    model = finding_model(module)
    base = model.objects.filter(status="open", team_locked=False)
    if ids is not None:
        base = base.filter(pk__in=list(ids))
    moved = 0
    taken = None  # what an earlier rule already matched
    for rule in RoutingRule.objects.filter(module=module, enabled=True).select_related("team"):
        q = rule_q(rule)
        matching = base.filter(q) if taken is None else base.filter(q).exclude(taken)
        stale = matching.exclude(resolver_team_id=rule.team_id, routing_rule_id=rule.pk)
        moved += _record(module, stale.exclude(resolver_team_id=rule.team_id), rule.team, f"Routing rule: {rule.name}",
                         user, rule.name)
        stale.update(resolver_team_id=rule.team_id, routing_rule_id=rule.pk)
        taken = q if taken is None else taken | q
    leftover = base.filter(resolver_team__isnull=False)
    if taken is not None:
        leftover = leftover.exclude(taken)
    moved += _record(module, leftover, None, "No routing rule matches it any more.", user, "Routing rules")
    leftover.update(resolver_team=None, routing_rule=None)
    return moved


def queue(module, user):
    """After a rule or an App ID changes: the worker moves what the rules match and rebuilds the counts.

    A job still waiting for this module will read the rules when it starts, so a second one isn't added. A running
    one may have read them already, so it doesn't count.
    """
    from . import jobs
    from .models import Job

    waiting = Job.objects.filter(kind=jobs.ROUTE, status=Job.QUEUED, payload__module=module).first()
    return waiting or jobs.enqueue(jobs.ROUTE, {"module": module}, user)


def uses_app_id(module):
    """True when an enabled rule of this module has an App ID condition, so a change of App ID can change its matches."""
    return any(
        c.get("field") == "app_id"
        for conditions in RoutingRule.objects.filter(module=module, enabled=True).values_list("conditions", flat=True)
        for c in conditions or ()
    )


def apply_and_refresh(module, user=None):
    from .teams import _refresh_summaries

    moved = apply(module, user)
    _refresh_summaries(module)  # the refresh runs the rules again, which then finds nothing to move
    return moved


# --- the editor -------------------------------------------------------------------------------


def split_values(text):
    """Values typed in one box: separated by commas or new lines, duplicates dropped, order kept."""
    return list(dict.fromkeys(v.strip() for v in re.split(r"[,\n\r]+", text or "") if v.strip()))


def clean_conditions(module, fields, ops, values_texts):
    """Checks the conditions posted by the editor. Returns them, or raises RuleError with what to fix."""
    known = dict(RoutingRule.FIELDS.get(module, []))
    ops_known = dict(RoutingRule.OP_CHOICES)
    conditions = []
    for field, op, text in zip(fields, ops, values_texts):
        values = split_values(text)
        if not field and not values:
            continue
        if field not in known:
            raise RuleError("Choose a field for each condition.")
        if op not in ops_known:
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


def place(rule, after):
    """Puts the rule first ("first"), last ("last" or blank) or after another rule's id, and numbers them again."""
    others = list(RoutingRule.objects.exclude(pk=rule.pk).order_by("position", "id"))
    if after == "first":
        index = 0
    elif after and str(after).isdigit():
        ids = [r.pk for r in others]
        index = ids.index(int(after)) + 1 if int(after) in ids else len(others)
    else:
        index = len(others)
    ordered = others[:index] + [rule] + others[index:]
    renumber(ordered)


def renumber(ordered):
    for position, item in enumerate(ordered, start=1):
        if item.position != position or item.pk is None:
            item.position = position
            if item.pk:
                RoutingRule.objects.filter(pk=item.pk).update(position=position)


def move(rule, step):
    """Swaps a rule with its neighbour: step -1 moves it up, +1 down."""
    ordered = list(RoutingRule.objects.order_by("position", "id"))
    index = [r.pk for r in ordered].index(rule.pk)
    target = index + step
    if 0 <= target < len(ordered):
        ordered[index], ordered[target] = ordered[target], ordered[index]
        renumber(ordered)
        return True
    return False


def open_now(rules):
    """{rule id: open vulnerabilities it hands over now}, counting only those that count (no false positives)."""
    result = {}
    for module in (CONTAINERS, SERVERS):
        ids = [r.pk for r in rules if r.module == module]
        if not ids:
            continue
        rows = (
            finding_model(module).objects.filter(routing_rule__in=ids, status="open", disposition__isnull=True)
            .values("routing_rule").annotate(n=Count("id"))
        )
        result.update({row["routing_rule"]: row["n"] for row in rows})
    return result


def preview(module, conditions, team, rule=None, after=""):
    """What saving the rule would do now: how many open vulnerabilities match and where they are today."""
    q = rule_q(RoutingRule(module=module, conditions=conditions))
    counted = open_findings(module).filter(disposition__isnull=True)
    matching = counted.filter(q)
    earlier = _earlier_rules(module, rule, after)
    taken = Q()
    for other in earlier:
        taken |= rule_q(other)
    free = matching.filter(team_locked=False)
    if earlier:
        free_taken = free.filter(taken)
        free = free.exclude(taken)
    else:
        free_taken = free.none()
    team_pk = team.pk if team else None
    app_field = "server__app_id" if module == SERVERS else "owner_app_id"
    totals = matching.aggregate(n=Count("id"), apps=Count(app_field, distinct=True))
    result = {
        "match": totals["n"],
        "apps": totals["apps"],
        "from_app": free.filter(resolver_team__isnull=True).count(),
        "from_other": free.filter(resolver_team__isnull=False).exclude(resolver_team_id=team_pk).count(),
        "already": free.filter(resolver_team_id=team_pk).count() if team_pk else 0,
        "manual": matching.filter(team_locked=True).count(),
        "manual_here": matching.filter(team_locked=True, resolver_team_id=team_pk).count() if team_pk else 0,
        "earlier": free_taken.count(),
    }
    related = ("server", "resolver_team") if module == SERVERS else ("cloud_account", "asset_ref", "cve_ref", "package_ref", "resolver_team")
    sample = list(matching.select_related(*related).order_by("severity_rank", "id")[:SAMPLE_SIZE])
    for row in sample:
        row.app = row.server.app_id if module == SERVERS else row.owner_app_id
    result["sample"] = sample
    result["more"] = max(result["match"] - len(sample), 0)
    return result


def _earlier_rules(module, rule, after):
    """The enabled rules that would come before this one, given where it is being placed."""
    ordered = [r for r in RoutingRule.objects.order_by("position", "id") if not rule or r.pk != rule.pk]
    if after == "first":
        before = []
    elif after and str(after).isdigit():
        ids = [r.pk for r in ordered]
        before = ordered[: ids.index(int(after)) + 1] if int(after) in ids else ordered
    else:
        before = ordered
    return [r for r in before if r.enabled and r.module == module]
