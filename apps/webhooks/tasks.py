from procrastinate.contrib.django import app

from . import services


@app.task(queue="webhooks")
def deliver_webhook(delivery_id):
    services.deliver(delivery_id)


@app.periodic(cron="17 3 * * *")
@app.task(queue="webhooks", queueing_lock="webhooks-prune")
def prune_webhook_deliveries(timestamp):
    services.prune()
