"""Resolver teams and routing rules.

Some findings on an application are fixed by another team: security agents, network, a cloud platform team. Such a
finding is handed to a resolver team, by a person or by a routing rule. It stays on its application (the owner still
sees it), but the application's email only counts it, and the team's own email lists it.
"""

import re

from django.conf import settings
from django.db import models


def split_emails(text):
    """Emails typed in one box, separated by commas, semicolons, spaces or new lines; lower-cased, duplicates dropped."""
    return list(dict.fromkeys(e.strip().lower() for e in re.split(r"[,;\s]+", text or "") if e.strip()))


class Source(models.TextChoices):
    CLOUD = "cloud", "Cloud findings (Salus)"
    SERVER = "server", "Server findings (Qualys)"


class ResolverTeam(models.Model):
    name = models.CharField("team name", max_length=100, unique=True)
    emails = models.TextField(
        "team email",
        blank=True,
        help_text="Receives the team's emails. Separate several with commas or new lines.",
    )
    escalation_name = models.CharField("escalation contact", max_length=150, blank=True)
    escalation_email = models.EmailField("escalation email", blank=True, help_text="Receives escalations.")
    extra_emails = models.TextField(
        "also notify",
        blank=True,
        help_text="Copied on every email. Separate several with commas or new lines.",
    )
    description = models.TextField(
        blank=True, help_text="What this team fixes, for example the agents it runs."
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name

    def email_list(self):
        return split_emails(self.emails)

    def extra_email_list(self):
        return split_emails(self.extra_emails)

    def member_emails(self):
        """People whose email is on the team see its page and its findings."""
        return set(self.email_list()) | set(self.extra_email_list()) | {self.escalation_email.lower()} - {""}

    @property
    def has_email(self):
        return bool(self.email_list())


class Op(models.TextChoices):
    IS = "in", "is one of"
    CONTAINS = "contains", "contains any of"


# The fields a rule can test, per source, in the order the editor lists them.
FIELDS = {
    Source.SERVER: [
        ("qid", "QID"),
        ("title", "Title"),
        ("port", "Port"),
        ("solution", "Solution"),
        ("server", "Server"),
        ("environment", "Environment"),
        ("os", "Operating system"),
        ("app_id", "App ID"),
    ],
    Source.CLOUD: [
        ("provider", "Provider"),
        ("account", "Cloud account"),
        ("environment", "Environment"),
        ("asset_type", "Asset type"),
        ("cluster", "Cluster"),
        ("registry", "Registry"),
        ("repository", "Repository"),
        ("image", "Image"),
        ("package", "Package"),
        ("cve", "CVE"),
        ("app_id", "App ID"),
    ],
}


class RoutingRule(models.Model):
    """Hands matching open findings to a team. Enabled rules are checked by position; the first match wins. Every
    condition must match; within one condition any value may. Findings a person placed are never moved by a rule."""

    name = models.CharField(max_length=150)
    source = models.CharField(max_length=10, choices=Source.choices)
    conditions = models.JSONField(
        default=list, help_text='[{"field": "qid", "op": "in", "values": ["380644"]}]'
    )
    team = models.ForeignKey(ResolverTeam, on_delete=models.CASCADE, related_name="routing_rules")
    position = models.PositiveIntegerField(default=0)
    enabled = models.BooleanField(default=True)
    note = models.CharField(max_length=500, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["position", "id"]

    def __str__(self):
        return self.name

    def described(self):
        """[(field label, operator label, values)] for lists and history."""
        labels = dict(FIELDS.get(self.source, []))
        return [(labels.get(c["field"], c["field"]), Op(c["op"]).label, c["values"]) for c in self.conditions]


class TeamChange(models.Model):
    """History: who or which rule handed a finding to a team, or back to its application team, and why."""

    source = models.CharField(max_length=10, choices=Source.choices)
    finding_id = models.BigIntegerField()
    app_id = models.CharField(max_length=64, blank=True)
    label = models.CharField(
        max_length=300, blank=True, help_text="e.g. 'QID-380644 on srv-a', kept if it goes."
    )
    old_team = models.ForeignKey(
        ResolverTeam, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    new_team = models.ForeignKey(
        ResolverTeam, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    old_team_name = models.CharField(max_length=100, blank=True)
    new_team_name = models.CharField(max_length=100, blank=True)
    reason = models.TextField()
    rule_name = models.CharField(
        max_length=150, blank=True, help_text="Set when a routing rule made the change."
    )
    changed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    changed_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-changed_at", "-id"]
        indexes = [models.Index(fields=["source", "finding_id", "-changed_at"], name="teamchange_finding")]

    def __str__(self):
        return f"{self.label}: {self.old_team_name or 'application team'} -> {self.new_team_name or 'application team'}"
