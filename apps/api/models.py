import hashlib
import hmac
import secrets
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone

TOKEN_PREFIX = "hrd"  # noqa: S105 (not a secret: marks Herald tokens)


def _hash(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


class ApiToken(models.Model):
    """A key for another system (for example the End of Life application) to call Herald's API.

    Only a hash of the key is stored. The key itself is shown once, when it is created.
    """

    name = models.CharField(max_length=100, help_text="Which system uses it, for example 'EoL service'.")
    lookup = models.CharField(max_length=16, unique=True)
    key_hash = models.CharField(max_length=64)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.name} ({self.lookup})"

    @classmethod
    def issue(cls, *, name, created_by, valid_days=None):
        lookup = secrets.token_hex(4)
        raw = f"{TOKEN_PREFIX}_{lookup}_{secrets.token_urlsafe(32)}"
        expires_at = timezone.now() + timedelta(days=valid_days) if valid_days else None
        token = cls.objects.create(
            name=name, lookup=lookup, key_hash=_hash(raw), created_by=created_by, expires_at=expires_at
        )
        return token, raw

    @classmethod
    def authenticate(cls, raw):
        parts = (raw or "").split("_")
        if len(parts) < 3 or parts[0] != TOKEN_PREFIX:
            return None
        token = cls.objects.filter(lookup=parts[1]).first()
        if token is None or not token.is_usable or not hmac.compare_digest(token.key_hash, _hash(raw)):
            return None
        now = timezone.now()
        # Record use at most every five minutes, so busy clients don't write on every call.
        if token.last_used_at is None or now - token.last_used_at > timedelta(minutes=5):
            cls.objects.filter(pk=token.pk).update(last_used_at=now)
        return token

    @property
    def is_expired(self):
        return self.expires_at is not None and self.expires_at <= timezone.now()

    @property
    def is_usable(self):
        return self.revoked_at is None and not self.is_expired

    @property
    def status(self):
        if self.revoked_at:
            return "Revoked"
        if self.is_expired:
            return "Expired"
        return "Active"
