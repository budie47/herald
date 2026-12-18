from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models.functions import Upper


def validate_app_id(value):
    if "/" in value or any(ch.isspace() for ch in value) or "," in value or ";" in value:
        raise ValidationError("An App ID can't contain '/', ',', ';' or spaces.")


class Source(models.TextChoices):
    MANUAL = "manual", "Added in Herald"
    CMDB = "cmdb", "CMDB"
    SALUS = "salus", "Salus"


class Application(models.Model):
    app_id = models.CharField("App ID", max_length=64, validators=[validate_app_id])
    name = models.CharField(max_length=200, blank=True)
    service = models.CharField("business service", max_length=200, blank=True)
    department = models.CharField(max_length=200, blank=True)
    portfolio = models.CharField("service portfolio", max_length=200, blank=True)
    service_area = models.CharField("service area", max_length=200, blank=True)
    data_classification = models.CharField("data classification", max_length=100, blank=True)
    notes = models.TextField(blank=True)
    source = models.CharField(max_length=20, choices=Source.choices, default=Source.MANUAL)
    # Once someone edits contacts in Herald, imports (Salus) stop overwriting them.
    contacts_managed_in_herald = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["app_id"]
        indexes = [models.Index(fields=["updated_at", "id"], name="application_updated")]
        constraints = [
            models.UniqueConstraint(
                Upper("app_id"),
                name="application_app_id_unique_ci",
                violation_error_message="That App ID is already registered (capitals don't matter).",
            )
        ]

    def __str__(self):
        return f"{self.app_id} {self.name}".strip()

    def save(self, *args, **kwargs):
        self.app_id = self.app_id.strip()
        super().save(*args, **kwargs)


class ContactRole(models.TextChoices):
    SUPPORT = "support", "Support team"
    OWNER = "owner", "Application owner"
    GROUP = "group", "Group contact"
    OTHER = "other", "Also notify"


class Contact(models.Model):
    application = models.ForeignKey(Application, on_delete=models.CASCADE, related_name="contacts")
    role = models.CharField(max_length=20, choices=ContactRole.choices)
    email = models.EmailField()
    name = models.CharField(max_length=150, blank=True)
    source = models.CharField(max_length=20, choices=Source.choices, default=Source.MANUAL)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["role", "email"]
        constraints = [
            models.UniqueConstraint(fields=["application", "role", "email"], name="contact_unique_per_role"),
        ]
        indexes = [models.Index(fields=["email"])]

    def __str__(self):
        return f"{self.email} ({self.get_role_display()})"

    def save(self, *args, **kwargs):
        self.email = self.email.strip().lower()
        super().save(*args, **kwargs)


class Provider(models.TextChoices):
    AWS = "aws", "AWS"
    AZURE = "azure", "Azure"
    GCP = "gcp", "Google Cloud"
    OTHER = "other", "Other"


class CloudAccount(models.Model):
    """An AWS account or Azure subscription. Findings without their own App ID follow the account's App ID."""

    provider = models.CharField(max_length=10, choices=Provider.choices)
    account_id = models.CharField("account ID", max_length=100)
    name = models.CharField(max_length=200, blank=True)
    environment = models.CharField(max_length=50, blank=True)
    application = models.ForeignKey(
        Application, null=True, blank=True, on_delete=models.SET_NULL, related_name="cloud_accounts"
    )
    assigned_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    assigned_at = models.DateTimeField(null=True, blank=True)
    # Set when a Salus import assigned the account (assigned_by is then empty); cleared by any manual change.
    assigned_import = models.ForeignKey(
        "ingest.ImportRun", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    notes = models.TextField(blank=True)
    source = models.CharField(max_length=20, choices=Source.choices, default=Source.MANUAL)
    # Organisation columns from the latest Salus import (CSB ID, CMS, function, firm, country).
    attributes = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["provider", "account_id"]
        indexes = [models.Index(fields=["updated_at", "id"], name="cloudaccount_updated")]
        constraints = [
            models.UniqueConstraint(fields=["provider", "account_id"], name="cloud_account_unique"),
        ]

    def __str__(self):
        label = f"{self.get_provider_display()} {self.account_id}"
        return f"{label} ({self.name})" if self.name else label

    def save(self, *args, **kwargs):
        self.account_id = self.account_id.strip()
        super().save(*args, **kwargs)
