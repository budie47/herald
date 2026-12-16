"""SLO and Not seen rules shared by the pages, the API and the dashboard totals.

Cloud findings carry Salus's own SLO date. Qualys has none, so a server finding is due a set number of days (Settings >
Findings policy) after Qualys first detected it. Not seen: an open finding the scanner last reported more than
`not_seen_days` ago.
"""

from datetime import timedelta

from django.db.models import Case, DateTimeField, ExpressionWrapper, F, Q, Value, When
from django.utils import timezone

from apps.core.models import SiteSettings


def load():
    return SiteSettings.load()


def server_overdue_q(site=None, now=None):
    """Open server findings past their SLO. One condition per severity so the (status, severity) index helps."""
    site = site or load()
    now = now or timezone.now()
    q = Q(pk__in=[])
    for severity, days in site.slo_days().items():
        q |= Q(severity=severity, first_seen__lt=now - timedelta(days=days))
    return Q(status="open") & q


def with_server_due(qs, site=None):
    """Annotate `slo_due` (a datetime, None for Info) on a ServerFinding queryset."""
    site = site or load()
    whens = [
        When(
            severity=severity,
            then=ExpressionWrapper(
                F("first_seen") + Value(timedelta(days=days)), output_field=DateTimeField()
            ),
        )
        for severity, days in site.slo_days().items()
    ]
    return qs.annotate(slo_due=Case(*whens, default=None, output_field=DateTimeField()))


def cloud_overdue_q(today=None):
    return Q(status="open", slo_date__lt=today or timezone.localdate())


def cloud_not_seen_q(site=None, today=None):
    site = site or load()
    return Q(
        status="open", last_seen__lt=(today or timezone.localdate()) - timedelta(days=site.not_seen_days)
    )


def server_not_seen_q(site=None, now=None):
    site = site or load()
    return Q(status="open", last_seen__lt=(now or timezone.now()) - timedelta(days=site.not_seen_days))
