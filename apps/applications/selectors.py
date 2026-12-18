"""Who can see which applications. Every list, page and API call goes through these."""

from django.db.models import Count, Exists, OuterRef, Q

from apps.accounts.roles import has_capability

from .models import Application, CloudAccount, Contact, ContactRole


def visible_applications(user):
    """Administrators and Operation see every application; Users see those where their email is a contact."""
    qs = Application.objects.all()
    if has_capability(user, "applications.view_all"):
        return qs
    mine = Contact.objects.filter(email=user.email.lower()).values("application_id")
    return qs.filter(pk__in=mine)


def can_view_application(user, application):
    return visible_applications(user).filter(pk=application.pk).exists()


def visible_cloud_accounts(user):
    qs = CloudAccount.objects.select_related("application")
    if has_capability(user, "applications.view_all"):
        return qs
    return qs.filter(application__in=visible_applications(user))


def application_list(user, *, q="", contacts="", source=""):
    qs = visible_applications(user)
    if q:
        qs = qs.filter(
            Q(app_id__icontains=q)
            | Q(name__icontains=q)
            | Q(service__icontains=q)
            | Q(department__icontains=q)
            | Q(portfolio__icontains=q)
            | Q(pk__in=Contact.objects.filter(email__icontains=q).values("application_id"))
        )
    has_support = Exists(Contact.objects.filter(application=OuterRef("pk"), role=ContactRole.SUPPORT))
    has_owner = Exists(Contact.objects.filter(application=OuterRef("pk"), role=ContactRole.OWNER))
    qs = qs.annotate(
        has_support=has_support,
        has_owner=has_owner,
        contact_count=Count("contacts", distinct=True),
        server_count=Count("servers", distinct=True),
        account_count=Count("cloud_accounts", distinct=True),
    )
    if contacts == "none":
        qs = qs.filter(contact_count=0)
    elif contacts == "no_support":
        qs = qs.filter(has_support=False)
    elif contacts == "no_owner":
        qs = qs.filter(has_owner=False)
    if source:
        qs = qs.filter(source=source)
    return qs.order_by("app_id")


def find_application(app_id):
    return Application.objects.filter(app_id__iexact=(app_id or "").strip()).first()
