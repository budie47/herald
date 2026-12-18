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
    Role.SUPERADMIN: "Everything, including users, roles and purging all data.",
    Role.ADMINISTRATOR: "Manage settings, service accounts, upload data, manage applications and send notifications.",
    Role.OPERATION: "View everything and keep application ownership up to date.",
    Role.USER: "View only the applications where their email is a contact.",
}

ALL = frozenset(Role)
ADMINS = frozenset({Role.SUPERADMIN, Role.ADMINISTRATOR})
STAFF = frozenset({Role.SUPERADMIN, Role.ADMINISTRATOR, Role.OPERATION})

# capability -> (description, roles that have it)
CAPABILITIES = {
    "users.manage": ("Create users, assign roles and reset passwords", frozenset({Role.SUPERADMIN})),
    "service_accounts.manage": ("Manage service accounts and their API tokens", ADMINS),
    "webhooks.manage": ("Manage webhooks that tell other systems about changes", ADMINS),
    "teams.manage": ("Add and edit resolver teams and their routing rules", ADMINS),
    "findings.hand_over": ("Hand findings to a resolver team, or back to the application team", STAFF),
    "dispositions.decide": (
        "Approve, reject, renew and revoke false positives and risk acceptances (not their own)",
        ADMINS,
    ),
    "settings.manage": ("Change email and general settings", ADMINS),
    "audit.view": ("View the audit log", ADMINS),
    "applications.view_all": ("See every application (Users see only those where they are a contact)", STAFF),
    "applications.manage": ("Add, edit and delete applications and their contacts", ADMINS),
    "cloud_accounts.assign": ("Add cloud accounts and assign them to App IDs", STAFF),
    "servers.assign": ("Assign servers without a CMDB App ID", STAFF),
    "imports.manage": ("Upload, apply and discard data imports", ADMINS),
    "notifications.view": ("See follow-ups, sent emails and send batches", STAFF),
    "notifications.send": ("Email application teams, record responses and escalate", ADMINS),
    "data.purge": ("Purge all data, leaving Herald like a new install", frozenset({Role.SUPERADMIN})),
}


def has_capability(user, capability):
    if capability not in CAPABILITIES:
        raise KeyError(f"Unknown capability: {capability}")
    if not getattr(user, "is_authenticated", False) or not user.is_active:
        return False
    return user.role in CAPABILITIES[capability][1]


def capabilities_for(user):
    return {name for name in CAPABILITIES if has_capability(user, name)}
