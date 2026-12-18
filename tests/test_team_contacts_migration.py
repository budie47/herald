"""Migrations 0002 and 0003: team contacts are tidied, and names become unique ignoring capitals."""

import pytest
from django.db import connection
from django.db.migrations.executor import MigrationExecutor

pytestmark = pytest.mark.django_db(transaction=True)

BEFORE = [("teams", "0001_initial")]
AFTER = [("teams", "0003_team_name_unique_ignoring_capitals")]


def _migrate(targets):
    executor = MigrationExecutor(connection)
    executor.loader.build_graph()
    executor.migrate(targets)
    return executor.loader.project_state(targets).apps


def test_contacts_are_tidied_and_clashing_names_are_numbered():
    try:
        old = _migrate(BEFORE)
        Team = old.get_model("teams", "ResolverTeam")
        first = Team.objects.create(
            name="Network",
            emails="Net@Example.com;net@example.com\nnet2@example.com",
            escalation_name=" Nora ",
            escalation_email=" Nora@Example.com ",
            extra_emails="NOC@example.com, not an email",
        )
        second = Team.objects.create(name="NETWORK ", emails="x@example.com")
        third = Team.objects.create(name=" network")
        other = Team.objects.create(name="Agents", emails="agents@example.com")
        stamp = Team.objects.get(pk=other.pk).updated_at

        new = _migrate(AFTER)
        Team = new.get_model("teams", "ResolverTeam")
        first = Team.objects.get(pk=first.pk)
        assert (
            first.name,
            first.emails,
            first.escalation_name,
            first.escalation_email,
            first.extra_emails,
        ) == (
            "Network",
            "net@example.com, net2@example.com",
            "Nora",
            "nora@example.com",
            # What isn't an email address is kept, for someone to fix on the edit form.
            "noc@example.com, not, an, email",
        )
        assert Team.objects.get(pk=second.pk).name == "NETWORK (2)"
        assert Team.objects.get(pk=third.pk).name == "network (3)"
        assert Team.objects.get(pk=other.pk).updated_at == stamp
        # From now on the database refuses a name that differs only in capitals.
        from django.db import IntegrityError, transaction

        with pytest.raises(IntegrityError), transaction.atomic():
            Team.objects.create(name="agents")
    finally:
        _migrate(MigrationExecutor(connection).loader.graph.leaf_nodes())


def test_a_new_number_never_takes_another_teams_name():
    from datetime import timedelta

    from django.utils import timezone

    try:
        old = _migrate(BEFORE)
        Team = old.get_model("teams", "ResolverTeam")
        day = timezone.now()
        teams = {}
        for n, name in enumerate(["Alpha", "alpha", "Alpha (2)"]):
            teams[name] = Team.objects.create(name=name)
            Team.objects.filter(pk=teams[name].pk).update(created_at=day + timedelta(days=n))

        new = _migrate(AFTER)
        Team = new.get_model("teams", "ResolverTeam")
        assert Team.objects.get(pk=teams["Alpha"].pk).name == "Alpha"
        assert Team.objects.get(pk=teams["Alpha (2)"].pk).name == "Alpha (2)"  # kept: it was already unique
        assert Team.objects.get(pk=teams["alpha"].pk).name == "alpha (3)"  # the next free number
    finally:
        _migrate(MigrationExecutor(connection).loader.graph.leaf_nodes())
