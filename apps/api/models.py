import hashlib
import hmac
import secrets
from datetime import timedelta

from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone

TOKEN_PREFIX = "hrd"  # noqa: S105 (not a secret: marks Herald tokens)


def _hash(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


class Scope(models.TextChoices):
    """What a token may read. Every scope is read-only: the API has no write endpoints yet."""

    APPLICATIONS = "applications:read", "Applications and cloud accounts, and look-ups by ID"
    CONTACTS = "contacts:read", "Application contacts (names and emails)"
    SERVERS = "servers:read", "Servers from CMDB, with OS and version"
    FINDINGS = "findings:read", "Cloud and server findings, summaries and dashboard totals"


ALL_SCOPES = list(Scope.values)


class ServiceAccount(models.Model):
    """Another system (for example the End of Life application) that calls Herald's API. Not a person.

    It holds the API tokens that system uses, shares one rate limit across them and can be disabled as a whole.
    """

    name = models.CharField(
        max_length=100, unique=True, help_text="The system, for example 'EoL application'."
    )
    description = models.TextField(blank=True)
    owner_email = models.EmailField(
        "owner email",
        blank=True,
        help_text="Who to contact about this system, for example its team's mailbox.",
    )
    rate_limit = models.PositiveIntegerField(
        "requests per minute",
        default=600,
        validators=[MinValueValidator(1), MaxValueValidator(100_000)],
        help_text="Shared by all its tokens. Further calls in the same minute get 429 Too Many Requests.",
    )
    is_active = models.BooleanField(default=True)
    # OAuth2 client credentials: the system may instead send an access token from the company identity provider.
    oauth_client_id = models.CharField(
        "identity provider client ID",
        max_length=200,
        blank=True,
        help_text="The app's client ID at the identity provider (the token's azp, client_id or appid claim).",
    )
    oauth_scopes = ArrayField(
        models.CharField(max_length=40, choices=Scope.choices),
        default=list,
        blank=True,
        verbose_name="scopes for identity provider tokens",
    )
    oauth_last_used_at = models.DateTimeField(null=True, blank=True)
    oauth_last_refused_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(
                fields=["oauth_client_id"],
                condition=~models.Q(oauth_client_id=""),
                name="serviceaccount_oauth_client_unique",
                violation_error_message="Another service account already uses this client ID.",
            )
        ]

    def __str__(self):
        return self.name


class ApiToken(models.Model):
    """A key a service account sends as `Authorization: Bearer hrd_...`.

    Only a hash of the key is stored. The key itself is shown once, when it is created.
    """

    # The caller is a service account (see also apps.api.oauth.ExternalToken), not a signed-in user.
    is_service = True
    kind = "token"

    service_account = models.ForeignKey(ServiceAccount, on_delete=models.CASCADE, related_name="tokens")
    name = models.CharField(max_length=100, help_text="Where it is used, for example 'production sync'.")
    scopes = ArrayField(models.CharField(max_length=40, choices=Scope.choices), default=list)
    lookup = models.CharField(max_length=16, unique=True)
    key_hash = models.CharField(max_length=64)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    # Calls with a revoked or expired token are written to the audit log at most once an hour.
    last_refused_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.service_account_id and self.service_account.name}: {self.name} ({self.lookup})"

    @classmethod
    def issue(cls, *, service_account, name, created_by, scopes=None, valid_days=None):
        """Create a token. Returns (token, raw key); the raw key is never stored."""
        lookup = secrets.token_hex(4)
        raw = f"{TOKEN_PREFIX}_{lookup}_{secrets.token_urlsafe(32)}"
        expires_at = timezone.now() + timedelta(days=valid_days) if valid_days else None
        token = cls.objects.create(
            service_account=service_account,
            name=name,
            scopes=sorted(set(ALL_SCOPES if scopes is None else scopes)),
            lookup=lookup,
            key_hash=_hash(raw),
            created_by=created_by,
            expires_at=expires_at,
        )
        return token, raw

    @classmethod
    def find(cls, raw):
        """The token whose key this is, usable or not; None for an unknown or tampered key."""
        parts = (raw or "").split("_")
        if len(parts) < 3 or parts[0] != TOKEN_PREFIX:
            return None
        token = cls.objects.select_related("service_account").filter(lookup=parts[1]).first()
        if token is None or not hmac.compare_digest(token.key_hash, _hash(raw)):
            return None
        return token

    @classmethod
    def authenticate(cls, raw):
        token = cls.find(raw)
        if token is None or not token.is_usable:
            return None
        token.record_use()
        return token

    def record_use(self):
        now = timezone.now()
        # Record use at most every five minutes, so busy clients don't write on every call.
        if self.last_used_at is None or now - self.last_used_at > timedelta(minutes=5):
            ApiToken.objects.filter(pk=self.pk).update(last_used_at=now)
            self.last_used_at = now

    def has_scope(self, scope):
        return scope in self.scopes

    @property
    def is_expired(self):
        return self.expires_at is not None and self.expires_at <= timezone.now()

    @property
    def is_usable(self):
        return self.revoked_at is None and not self.is_expired and self.service_account.is_active

    @property
    def status(self):
        if self.revoked_at:
            return "Revoked"
        if self.is_expired:
            return "Expired"
        if not self.service_account.is_active:
            return "Account disabled"
        return "Active"


class RateWindow(models.Model):
    """Calls a service account made in the current minute. One row per account, shared by every web worker."""

    service_account = models.OneToOneField(
        ServiceAccount, primary_key=True, on_delete=models.CASCADE, related_name="+"
    )
    window_start = models.DateTimeField()
    hits = models.PositiveIntegerField(default=0)

    def __str__(self):
        return f"{self.hits} calls since {self.window_start:%H:%M}"
