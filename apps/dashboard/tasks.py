from procrastinate.contrib.django import app

from . import services


@app.task(queue="dashboard", queueing_lock="dashboard-refresh", lock="dashboard-refresh")
def refresh_dashboard():
    services.refresh()


@app.periodic(cron="*/15 * * * *")
@app.task(queue="dashboard", queueing_lock="dashboard-rollover", lock="dashboard-refresh")
def dashboard_new_day(timestamp):
    services.refresh_if_new_day()
