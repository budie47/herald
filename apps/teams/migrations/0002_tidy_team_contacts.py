"""Get existing resolver teams ready for the two-part team form and for team names that are unique ignoring capitals
(0003 adds that constraint).

Nothing is deleted:

- Names lose spaces at either end. Teams whose names differ only in capitals keep their names, except the newer ones,
  which get the first free " (2)", " (3)"... (shortened to fit 100 characters) so 0003 can be applied. A suffix never
  takes the name of another team, so a team already called "Alpha (2)" keeps it. Rename them afterwards if you like;
  their findings, rules and follow-ups are untouched.
- Team email and Also notify are written the way the form writes them: lower case, separated by ", ", each address
  once. Anything that isn't an email address is kept as it was typed, so nothing is lost; the edit form shows it as
  an error the next time someone saves the team.
- Escalation contact name and email lose spaces at either end, and the email is lower-cased.
"""

import re

from django.db import migrations

MAX_NAME = 100


def _tidy_list(text):
    items = [e.strip() for e in re.split(r"[,;\s]+", text or "") if e.strip()]
    return ", ".join(dict.fromkeys(e.lower() if "@" in e else e for e in items))


def _free_name(base, taken):
    number = 2
    while True:
        suffix = f" ({number})"
        name = base[: MAX_NAME - len(suffix)].rstrip() + suffix
        if name.upper() not in taken:
            return name
        number += 1


def forwards(apps, schema_editor):
    ResolverTeam = apps.get_model("teams", "ResolverTeam")
    teams = list(ResolverTeam.objects.order_by("created_at", "pk"))
    # Every name in use, so a new " (n)" name doesn't take one that a later team already has.
    reserved = {(t.name or "").strip().upper() for t in teams}
    taken = set()
    for team in teams:
        team.name = (team.name or "").strip()
        if team.name.upper() in taken:
            team.name = _free_name(team.name, taken | reserved)
        taken.add(team.name.upper())
        team.emails = _tidy_list(team.emails)
        team.extra_emails = _tidy_list(team.extra_emails)
        team.escalation_name = (team.escalation_name or "").strip()
        team.escalation_email = (team.escalation_email or "").strip().lower()
    # bulk_update leaves updated_at alone: tidying isn't a change anyone made.
    ResolverTeam.objects.bulk_update(
        teams, ["name", "emails", "extra_emails", "escalation_name", "escalation_email"], batch_size=500
    )


class Migration(migrations.Migration):
    dependencies = [("teams", "0001_initial")]

    operations = [migrations.RunPython(forwards, migrations.RunPython.noop)]
