from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.contrib.postgres.indexes import GinIndex
from django.db import models

RETIRED_STATUSES = {"retired", "non-operational"}


class AppSource(models.TextChoices):
    NONE = "", "Unassigned"
    CMDB = "cmdb", "CMDB"
    MANUAL = "manual", "Assigned in Herald"


class Server(models.Model):
    """A server from CMDB. Its App ID (CMDB `u_id`) decides who owns its vulnerabilities."""

    name = models.CharField(max_length=255)
    name_key = models.CharField(max_length=255, unique=True, editable=False)
    application = models.ForeignKey(
        "applications.Application", null=True, blank=True, on_delete=models.SET_NULL, related_name="servers"
    )
    app_source = models.CharField(
        max_length=10, choices=AppSource.choices, blank=True, default=AppSource.NONE
    )
    cmdb_app_id = models.CharField("CMDB App ID", max_length=64, blank=True)
    assigned_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    fqdn = models.CharField(max_length=255, blank=True)
    ci_id = models.CharField("CI ID", max_length=100, blank=True, db_index=True)
    ip_addresses = ArrayField(models.CharField(max_length=45), default=list, blank=True)
    environment = models.CharField(max_length=100, blank=True)
    sys_class = models.CharField("class", max_length=100, blank=True)
    os = models.CharField("OS", max_length=200, blank=True)
    os_version = models.CharField("OS version", max_length=100, blank=True)
    operational_status = models.CharField(max_length=100, blank=True)
    install_status = models.CharField(max_length=100, blank=True)
    hosting_model = models.CharField(max_length=200, blank=True)
    location = models.CharField(max_length=200, blank=True)
    assignment_group = models.CharField(max_length=200, blank=True)
    owned_by = models.CharField(max_length=200, blank=True)
    managed_by = models.CharField(max_length=200, blank=True)
    company = models.CharField(max_length=200, blank=True)
    # Every CMDB column as it was in the last file, for the server page.
    attributes = models.JSONField(default=dict, blank=True)
    last_import = models.ForeignKey(
        "ingest.ImportRun", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name_key"]
        indexes = [
            GinIndex(fields=["ip_addresses"], name="server_ips_gin"),
            models.Index(fields=["updated_at", "id"], name="server_updated"),
        ]

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        self.name = self.name.strip()
        self.name_key = self.name.lower()
        super().save(*args, **kwargs)

    @property
    def is_retired(self):
        return self.operational_status.lower() in RETIRED_STATUSES or self.install_status.lower() == "retired"
