"""Migration 0004: Technical contacts become the Support team where there was none; the other removed roles go."""

import pytest
from django.db import connection
from django.db.migrations.executor import MigrationExecutor

pytestmark = pytest.mark.django_db(transaction=True)

BEFORE = [("applications", "0003_api_v1")]
AFTER = [("applications", "0004_department_and_fewer_contact_roles")]


def _migrate(targets):
    executor = MigrationExecutor(connection)
    executor.loader.build_graph()
    executor.migrate(targets)
    return executor.loader.project_state(targets).apps


def test_removed_roles_are_folded_into_support_or_deleted():
    try:
        old = _migrate(BEFORE)
        Application = old.get_model("applications", "Application")
        Contact = old.get_model("applications", "Contact")
        a = Application.objects.create(app_id="APP-A")
        b = Application.objects.create(app_id="APP-B")
        for app, role, email in [
            (a, "technical", "tech@example.com"),
            (a, "business", "biz@example.com"),
            (a, "cms", "cms@example.com"),
            (a, "financial", "fin@example.com"),
            (a, "group", "group@example.com"),
            (a, "other", "cc@example.com"),
            # B has a Support team, so its Technical contacts were never emailed: they go.
            (b, "support", "team@example.com"),
            (b, "technical", "team@example.com"),
            (b, "technical", "tech-b@example.com"),
        ]:
            Contact.objects.create(application=app, role=role, email=email)

        new = _migrate(AFTER)
        Contact = new.get_model("applications", "Contact")
        assert set(Contact.objects.values_list("application__app_id", "role", "email")) == {
            ("APP-A", "support", "tech@example.com"),
            ("APP-A", "group", "group@example.com"),
            ("APP-A", "other", "cc@example.com"),
            ("APP-B", "support", "team@example.com"),
        }
    finally:
        _migrate(MigrationExecutor(connection).loader.graph.leaf_nodes())
