"""Who sees which resolver teams, and the numbers on their pages."""

from django.db.models import Count, Q

from apps.accounts.roles import has_capability

from .models import ResolverTeam


def name_taken(name, exclude=None):
    """The team (other than `exclude`) already called `name`, ignoring capitals."""
    teams = ResolverTeam.objects.filter(name__iexact=(name or "").strip())
    if exclude is not None and exclude.pk:
        teams = teams.exclude(pk=exclude.pk)
    return teams.first()


def teams_of(user):
    """The teams whose emails (team, escalation or also notify) include the user's."""
    email = (getattr(user, "email", "") or "").lower()
    if not email:
        return []
    candidates = ResolverTeam.objects.filter(
        Q(emails__icontains=email) | Q(extra_emails__icontains=email) | Q(escalation_email__iexact=email)
    )
    return [team.pk for team in candidates if email in team.member_emails()]


def visible_teams(user):
    """Staff see every team; others see the teams they are on."""
    if has_capability(user, "applications.view_all"):
        return ResolverTeam.objects.all()
    return ResolverTeam.objects.filter(pk__in=teams_of(user))


def open_counts(teams):
    """{team id: {"cloud": n, "server": n, "manual": n}}: open findings each team has, and how many a person placed."""
    from apps.findings.models import CloudFinding, FindingStatus, ServerFinding

    result = {t.pk: {"cloud": 0, "server": 0, "manual": 0} for t in teams}
    for source, model in (("cloud", CloudFinding), ("server", ServerFinding)):
        rows = (
            model.objects.filter(resolver_team__in=list(result), status=FindingStatus.OPEN)
            .values("resolver_team")
            .annotate(n=Count("id"), manual=Count("id", filter=Q(team_locked=True)))
        )
        for row in rows:
            result[row["resolver_team"]][source] = row["n"]
            result[row["resolver_team"]]["manual"] += row["manual"]
    return result
