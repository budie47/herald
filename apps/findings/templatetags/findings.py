from django import template
from django.utils import timezone
from django.utils.dateformat import format as date_format

from apps.ingest.values import from_stamp

register = template.Library()


@register.filter
def stamp_local(value, fmt="j M Y H:i"):
    """A staged UTC timestamp ('2026-12-16T04:51:00+00:00') shown in Herald's time zone."""
    try:
        moment = from_stamp(value)
    except (TypeError, ValueError):
        return value
    return date_format(timezone.localtime(moment), fmt) if moment else ""
