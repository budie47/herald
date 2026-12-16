"""Roles and what each one may do.

Every permission check in Herald goes through `has_capability`, so this file is the single place to read or change
who can do what. Later phases add their capabilities here.
"""

from django.db import models


class Role(models.TextChoices):
    SUPERADMIN = "superadmin", "Superadmin"
    ADMINISTRATOR = "administrator", "Administrator"
    OPERATION = "operation", "Operation"
    USER = "user", "User"


ROLE_DESCRIPTIONS = {
    Role.SUPERADMIN: "Everything, including users, roles and API tokens.",
    Role.ADMINISTRATOR: "Manage settings, upload data, manage applications and send notifications.",
    Role.OPERATION: "View everything and keep application ownership up to date.",
    Role.USER: "View only the applications where their email is a contact.",
}

ALL = frozenset(Role)
ADMINS = frozenset({Role.SUPERADMIN, Role.ADMINISTRATOR})

# capability -> (description, roles that have it)
CAPABILITIES = {
    "users.manage": ("Create users, assign roles and reset passwords", frozenset({Role.SUPERADMIN})),
    "api_tokens.manage": ("Create and revoke API tokens", frozenset({Role.SUPERADMIN})),
    "settings.manage": ("Change email and general settings", ADMINS),
    "audit.view": ("View the audit log", ADMINS),
}


def has_capability(user, capability):
    if capability not in CAPABILITIES:
        raise KeyError(f"Unknown capability: {capability}")
    if not getattr(user, "is_authenticated", False) or not user.is_active:
        return False
    return user.role in CAPABILITIES[capability][1]


def capabilities_for(user):
    return {name for name in CAPABILITIES if has_capability(user, name)}
