from procrastinate.contrib.django import app

from . import services


@app.task(queue="imports")
def read_import(run_id):
    services.read_run(run_id)


@app.task(queue="imports")
def apply_import(run_id):
    services.apply_run(run_id)
