"""What the findings pages need from resolver teams (Phase 8)."""


def team_context(request):
    """Teams for the "Handled by" filter (those the user may see) and for the hand-over bar (all, staff only)."""
    from apps.teams.models import ResolverTeam
    from apps.teams.selectors import visible_teams

    can_hand_over = request.user.has_capability("findings.hand_over")
    return {
        "team_choices": visible_teams(request.user),
        "teams": ResolverTeam.objects.all() if can_hand_over else [],
    }


def team_history(source, finding_id):
    from apps.teams.models import TeamChange

    return TeamChange.objects.filter(source=source, finding_id=finding_id).select_related("changed_by")
