from procrastinate.contrib.django import app

from apps.dashboard.services import request_refresh

from . import routing


@app.task(queue="routing", queueing_lock="routing-apply", lock="routing-apply")
def apply_routing_rules():
    if any(routing.apply_all().values()):
        request_refresh()


@app.periodic(cron="30 2 * * *")
@app.task(queue="routing", queueing_lock="routing-daily", lock="routing-apply")
def apply_routing_rules_daily(timestamp):
    """New findings arrive with imports, which run the rules too; this catches anything else (e.g. CMDB edits)."""
    if any(routing.apply_all().values()):
        request_refresh()
