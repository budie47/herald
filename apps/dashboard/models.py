"""Prepared totals for the dashboards.

Counting millions of findings on every page view is slow, so a background job (`services.refresh`) counts them once
into these small tables after every import or assignment, and again when the day changes (SLO and Not seen depend on
the date). A dashboard then only adds up a few hundred rows, for everyone or for one user's applications.
"""

from django.db import models

from apps.applications.models import Application


class Source(models.TextChoices):
    CLOUD = "cloud", "Cloud"
    SERVER = "server", "Servers"


class Owner(models.TextChoices):
    APP = "", "Application"
    UNASSIGNED = "unassigned", "Cloud finding without an App ID"
    UNMATCHED = "unmatched", "Qualys host not matched to CMDB"
    NO_APP = "no_app", "CMDB server without an App ID"


class FindingTotal(models.Model):
    """Counts for one source, application (or owner gap) and severity."""

    source = models.CharField(max_length=10, choices=Source.choices)
    application = models.ForeignKey(
        Application, null=True, blank=True, on_delete=models.CASCADE, related_name="+"
    )
    owner = models.CharField(max_length=12, choices=Owner.choices, blank=True)
    # Handed to a resolver team: still the application's, but another team fixes it (Phase 8).
    handed_over = models.BooleanField(default=False)
    severity = models.PositiveSmallIntegerField()
    open = models.PositiveIntegerField(default=0)
    overdue = models.PositiveIntegerField(default=0)
    not_seen = models.PositiveIntegerField(default=0)
    kev = models.PositiveIntegerField(default=0)
    fixed_30d = models.PositiveIntegerField("remediated in the last 30 days", default=0)
    excluded = models.PositiveIntegerField(
        "open but not counted", default=0, help_text="Approved false positives and risk acceptances."
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["source", "application", "owner", "handed_over", "severity"],
                nulls_distinct=False,
                name="findingtotal_unique",
            )
        ]

    def __str__(self):
        return f"{self.source} {self.application_id or self.owner} sev {self.severity}: {self.open} open"


class WeeklyFlow(models.Model):
    """Findings first detected and remediated per week (Monday), for the last 13 weeks."""

    source = models.CharField(max_length=10, choices=Source.choices)
    application = models.ForeignKey(
        Application, null=True, blank=True, on_delete=models.CASCADE, related_name="+"
    )
    owner = models.CharField(max_length=12, choices=Owner.choices, blank=True)
    week = models.DateField()
    found = models.PositiveIntegerField(default=0)
    fixed = models.PositiveIntegerField(default=0)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["source", "application", "owner", "week"],
                nulls_distinct=False,
                name="weeklyflow_unique",
            )
        ]

    def __str__(self):
        return f"{self.source} week of {self.week}: {self.found} found, {self.fixed} fixed"


class Refresh(models.Model):
    """When the totals were last counted. One row (pk=1)."""

    finished_at = models.DateTimeField(null=True)
    day = models.DateField(null=True, help_text="Local date the totals were counted for.")
    seconds = models.FloatField(default=0)

    def __str__(self):
        return f"Dashboard totals counted {self.finished_at}"

    @classmethod
    def load(cls):
        return cls.objects.get_or_create(pk=1)[0]
