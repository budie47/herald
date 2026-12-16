"""Changes to applications, contacts and cloud accounts. Each one is checked here and written to the audit log."""

from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.core import audit
from apps.dashboard.services import request_refresh
from apps.dispositions.services import request_sync as request_disposition_sync
from apps.findings.models import AppSource as FindingAppSource
from apps.findings.models import CloudFinding
from apps.teams.routing import request_apply as request_routing
from apps.webhooks import services as webhooks

from .models import Application, CloudAccount, Contact, Source
from .selectors import find_application

APP_FIELDS = ["name", "service", "portfolio", "service_area", "data_classification", "notes"]


def _changed(application, change, **extra):
    webhooks.emit("application.changed", {"app_id": application.app_id, "change": change, **extra})


@transaction.atomic
def create_application(*, actor, app_id, request=None, **fields):
    app_id = app_id.strip()
    if find_application(app_id):
        raise ValidationError({"app_id": f"{app_id} is already registered."})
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
    return app


@transaction.atomic
def update_application(*, actor, application, request=None, **fields):
    changes = {}
    for name in APP_FIELDS:
        new = fields.get(name, "")
        old = getattr(application, name)
        if old != new:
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
def add_contact(*, actor, application, role, email, name="", request=None):
    try:
        with transaction.atomic():
            contact = Contact.objects.create(application=application, role=role, email=email, name=name)
    except IntegrityError as exc:
        raise ValidationError({"email": "This email already has that role on this application."}) from exc
    application.contacts_managed_in_herald = True
    application.save(update_fields=["contacts_managed_in_herald", "updated_at"])
    audit.record(
        "contact.added", actor=actor, target=application, request=request, role=role, email=contact.email
    )
    _changed(application, "contacts")
    return contact


@transaction.atomic
def remove_contact(*, actor, contact, request=None):
    application = contact.application
    audit.record(
        "contact.removed",
        actor=actor,
        target=application,
        request=request,
        role=contact.role,
        email=contact.email,
    )
    contact.delete()
    application.contacts_managed_in_herald = True
    application.save(update_fields=["contacts_managed_in_herald", "updated_at"])
    _changed(application, "contacts")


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
    old = account.application.app_id if account.application else None
    new = application.app_id if application else None
    if old == new:
        return account
    account.application = application
    account.assigned_by = actor
    account.assigned_at = timezone.now()
    account.save(update_fields=["application", "assigned_by", "assigned_at", "updated_at"])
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
    return account
