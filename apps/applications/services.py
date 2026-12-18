"""Changes to applications, contacts and cloud accounts. Each one is checked here and written to the audit log."""

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from apps.core import audit
from apps.core.text import same
from apps.dashboard.services import request_refresh
from apps.dispositions.services import request_sync as request_disposition_sync
from apps.findings.models import AppSource as FindingAppSource
from apps.findings.models import CloudFinding
from apps.teams.routing import request_apply as request_routing
from apps.webhooks import services as webhooks

from .models import Application, CloudAccount, Contact, ContactRole, Source
from .selectors import find_application

APP_FIELDS = ["name", "service", "department", "portfolio", "service_area", "data_classification", "notes"]


def _changed(application, change, **extra):
    webhooks.emit("application.changed", {"app_id": application.app_id, "change": change, **extra})


@transaction.atomic
def create_application(*, actor, app_id, request=None, contacts=None, **fields):
    """Register an App ID by hand. `contacts`, if given, is set_contacts's keyword arguments."""
    app_id = app_id.strip()
    if find_application(app_id):
        raise ValidationError({"app_id": f"{app_id} is already in Herald (capitals don't matter)."})
    app = Application(app_id=app_id, source=Source.MANUAL, **{k: fields.get(k, "") for k in APP_FIELDS})
    app.full_clean()
    app.save()
    # Findings whose Salus App ID was this one (say it was deleted and is registered again) belong to it again.
    CloudFinding.objects.filter(salus_app_id__iexact=app.app_id, application__isnull=True).update(
        application=app, app_source=FindingAppSource.FINDING, updated_at=timezone.now()
    )
    request_refresh()
    request_routing()
    request_disposition_sync()
    audit.record("application.created", actor=actor, target=app, request=request)
    _changed(app, "created")
    if contacts:
        set_contacts(actor=actor, application=app, request=request, **contacts)
    return app


@transaction.atomic
def update_application(*, actor, application, request=None, **fields):
    """Change the given fields (of APP_FIELDS); the others keep their values."""
    changes = {}
    for name in APP_FIELDS:
        if name not in fields:
            continue
        new = fields[name]
        old = getattr(application, name)
        # Text typed in a browser ends its lines with \r\n: that alone isn't a change.
        if not same(old, new):
            changes[name] = [old, new]
            setattr(application, name, new)
    if changes:
        application.save()
        audit.record("application.updated", actor=actor, target=application, request=request, changes=changes)
        _changed(application, "updated", fields=sorted(changes))
    return application


@transaction.atomic
def delete_application(*, actor, application, request=None):
    from apps.findings.services import touch_server_findings

    now = timezone.now()
    server_ids = list(application.servers.values_list("pk", flat=True))
    # They lose their App ID when the application goes: give them a new updated_at for API syncs.
    servers = application.servers.update(updated_at=now)
    accounts = application.cloud_accounts.update(updated_at=now)
    touch_server_findings(server_ids=server_ids)
    findings = CloudFinding.objects.filter(application=application).update(
        application=None, app_source=FindingAppSource.NONE, updated_at=now
    )
    request_refresh()
    request_routing()
    request_disposition_sync()
    audit.record(
        "application.deleted",
        actor=actor,
        target=application,
        request=request,
        servers_unassigned=servers,
        accounts_unassigned=accounts,
        cloud_findings_unassigned=findings,
    )
    _changed(application, "deleted")
    application.delete()


@transaction.atomic
def set_contacts(
    *,
    actor,
    application,
    support_name="",
    support_emails=(),
    owner_name="",
    owner_emails=(),
    extra_emails=(),
    request=None,
):
    """Make the application's Support team, Application owner and Also notify contacts match the form.

    Contacts that stay keep where they came from; new ones are added in Herald. Group contacts (from Salus) aren't
    touched. The form shows one name per role (the first): contacts already there are renamed only when that name
    changes, so contacts with names of their own (from before) keep them while other contacts are edited. Any change
    means the contacts are managed in Herald from now on. Returns whether anything changed."""
    wanted = {
        ContactRole.SUPPORT: (list(support_emails), support_name.strip()),
        ContactRole.OWNER: (list(owner_emails), owner_name.strip()),
        ContactRole.OTHER: (list(extra_emails), None),
    }
    changed = False
    for role, (emails, name) in wanted.items():
        current = {c.email: c for c in application.contacts.filter(role=role)}
        shown = next((c.name for c in current.values() if c.name), "")
        rename = name is not None and name != shown
        for email, contact in current.items():
            if email not in emails:
                audit.record(
                    "contact.removed",
                    actor=actor,
                    target=application,
                    request=request,
                    role=role,
                    email=email,
                )
                contact.delete()
                changed = True
        for email in emails:
            contact = current.get(email)
            if contact is None:
                Contact.objects.create(application=application, role=role, email=email, name=name or "")
                audit.record(
                    "contact.added", actor=actor, target=application, request=request, role=role, email=email
                )
                changed = True
            elif rename and contact.name != name:
                audit.record(
                    "contact.updated",
                    actor=actor,
                    target=application,
                    request=request,
                    role=role,
                    email=email,
                    name=[contact.name, name],
                )
                contact.name = name
                contact.save(update_fields=["name"])
                changed = True
    if changed:
        application.contacts_managed_in_herald = True
        application.save(update_fields=["contacts_managed_in_herald", "updated_at"])
        _changed(application, "contacts")
    return changed


@transaction.atomic
def create_cloud_account(*, actor, provider, account_id, name="", environment="", notes="", request=None):
    account_id = account_id.strip()
    if CloudAccount.objects.filter(provider=provider, account_id=account_id).exists():
        raise ValidationError({"account_id": "This account is already in Herald."})
    account = CloudAccount.objects.create(
        provider=provider, account_id=account_id, name=name, environment=environment, notes=notes
    )
    audit.record("cloud_account.created", actor=actor, target=account, request=request)
    return account


@transaction.atomic
def assign_cloud_account(*, actor, account, app_id, request=None):
    """Give the account an App ID, or clear it with an empty app_id."""
    account = CloudAccount.objects.select_for_update().get(pk=account.pk)
    application = None
    if app_id:
        application = find_application(app_id)
        if application is None:
            raise ValidationError(f"{app_id} isn't a registered App ID.")
    _set_account_application(account, application, actor=actor, request=request)
    return account


@transaction.atomic
def auto_assign_cloud_account(*, account, application, run, alerts):
    """A Salus import gives the account the App ID all its open alerts carry (see apps.findings.salus).

    Only an account that has never had an App ID: one that someone assigned or cleared (assigned_at is set) is left
    to people. Returns whether the account was assigned."""
    account = CloudAccount.objects.select_for_update().get(pk=account.pk)
    if account.application_id or account.assigned_at:
        return False
    _set_account_application(
        account,
        application,
        actor=None,
        import_run=run,
        actor_label=f"Salus import {run.pk}",
        import_id=run.pk,
        alerts=alerts,
    )
    return True


def _set_account_application(account, application, *, actor, request=None, import_run=None, **details):
    """Change a locked account's App ID, move the findings that follow it and record who did it.

    actor is the person, or None with import_run (and an actor_label for the audit) when an import did it."""
    old = account.application.app_id if account.application else None
    new = application.app_id if application else None
    if old == new:
        return
    account.application = application
    account.assigned_by = actor
    account.assigned_import = import_run
    account.assigned_at = timezone.now()
    account.save(update_fields=["application", "assigned_by", "assigned_import", "assigned_at", "updated_at"])
    # Findings without an App ID of their own follow the account.
    moved = (
        CloudFinding.objects.filter(account=account)
        .exclude(app_source=FindingAppSource.FINDING)
        .update(
            application=application,
            app_source=FindingAppSource.ACCOUNT if application else FindingAppSource.NONE,
            updated_at=timezone.now(),
        )
    )
    request_refresh()
    request_routing()
    request_disposition_sync()
    audit.record(
        "cloud_account.assigned",
        actor=actor,
        target=account,
        request=request,
        app_id=[old, new],
        findings=moved,
        **details,
    )
    webhooks.emit(
        "ownership.changed",
        {
            "object": "cloud_account",
            "provider": account.provider,
            "account_id": account.account_id,
            "app_id": [old, new],
            "findings_moved": moved,
        },
    )
