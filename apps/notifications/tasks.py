from procrastinate.contrib.django import app

from . import services


@app.task(queue="email", lock="email-sender")
def send_batch(batch_id):
    services.run_batch(batch_id)
