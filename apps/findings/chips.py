"""The "Filtered by" chips above a findings table: one per active filter, each with a link that removes it."""

from .models import Severity

DISPOSITIONS = {
    "counted": "Counted",
    "pending": "Waiting for approval",
    "excluded": "Not counted",
    "false_positive": "False positive",
    "risk_accepted": "Risk accepted",
}
OWNERS = {
    "unassigned": "No App ID",
    "assigned": "Has an App ID",
    "unmatched": "Host not matched to CMDB",
    "no_app": "Server without App ID",
}


def filter_chips(request, filters, *, not_seen_days, teams=(), extra=None):
    """[(label, url without that filter)] for the filters set in the query string. `extra` labels other keys."""
    labels = {
        "q": lambda v: f"“{v}”",
        "status": lambda v: {"remediated": "Remediated", "all": "Any status"}.get(v),
        "severity": lambda v: Severity(int(v)).label if v.isdigit() and int(v) in Severity.values else None,
        "team": lambda v: {"app": "Application team fixes it", "any": "A resolver team fixes it"}.get(
            v, next((f"Team {t.name}" for t in teams if str(t.pk) == v), None)
        ),
        "disposition": DISPOSITIONS.get,
        "owner": OWNERS.get,
        "slo": lambda v: "Past SLO" if v == "overdue" else None,
        "seen": lambda v: f"Not seen in {not_seen_days}+ days" if v == "not_seen" else None,
        "kev": lambda v: "CISA known exploited" if v else None,
        "app_id": lambda v: f"App ID {v}",
        "account": lambda v: f"Account {v}",
        "server": lambda v: f"Server {v}",
        **(extra or {}),
    }
    chips = []
    for key, value in filters.items():
        if not value or key not in labels or key not in request.GET:
            continue
        label = labels[key](value)
        if label:
            query = request.GET.copy()
            query.pop(key, None)
            query.pop("page", None)
            chips.append((label, "?" + query.urlencode()))
    return chips
