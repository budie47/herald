"""Small filters for the page layout: severity classes, days until a date, bar widths and initials."""

import re
from datetime import datetime

from django import template
from django.utils import timezone

register = template.Library()

SEVERITY_CLASSES = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}
URL = re.compile(r"https?://[^\s()<>\"']+")


@register.filter
def sev_class(value):
    """5 -> 'critical', for the sev-* classes."""
    try:
        return SEVERITY_CLASSES.get(int(value), "info")
    except (TypeError, ValueError):
        return "info"


@register.filter
def days_until(value):
    """Whole days from today to a date or datetime (negative when it has passed), in Herald's time zone."""
    if not value:
        return None
    if isinstance(value, datetime):
        value = timezone.localtime(value).date()
    return (value - timezone.localdate()).days


@register.filter
def percent(value, total):
    """value as a percentage of total, for data-width (0 when total is 0)."""
    try:
        return round(int(value) * 100 / int(total), 1) if int(total) else 0
    except (TypeError, ValueError):
        return 0


@register.filter
def first_url(text):
    """The first http(s) link in a scanner's text, such as the vendor advisory in a Qualys solution."""
    match = URL.search(text or "")
    return match.group(0).rstrip(".,;") if match else ""


@register.filter
def short_url(url):
    """'https://www.example.com/a/b/' -> 'example.com/a/b', for a link's label."""
    text = re.sub(r"^https?://(www\.)?", "", url or "").rstrip("/")
    return text if len(text) <= 48 else text[:47] + "…"


@register.filter
def initials(value):
    """Two letters for an avatar: 'Ann Lee' -> 'AL', 'ann.lee@example.com' -> 'AL'."""
    words = re.split(r"[\s._@-]+", (value or "").strip())
    words = [w for w in words if w and w[0].isalnum()]
    if not words:
        return "?"
    if "@" in (value or "") and len(words) > 1:
        words = words[:-2] or words[:1]  # drop the email domain
    return (words[0][0] + (words[1][0] if len(words) > 1 else words[0][1:2])).upper()


@register.simple_tag
def page_query(request, number):
    """The current query string with page set to number (for pagination links)."""
    query = request.GET.copy()
    query["page"] = number
    return "?" + query.urlencode()


@register.filter
def page_range(page):
    """Page numbers to show, with Paginator.ELLIPSIS where some are skipped: 1 2 3 … 16."""
    return page.paginator.get_elided_page_range(page.number, on_each_side=1, on_ends=1)


@register.filter
def where_label(finding):
    """A cloud finding's image or asset in a few words: 'team/service:1.3' without the registry host."""
    image = finding.image or ""
    if finding.registry and image.startswith(finding.registry + "/"):
        image = image[len(finding.registry) + 1 :]
    if "/" in image or ":" in image:
        return image
    if image:
        return f"{finding.asset_type} {image}"
    return finding.repository or finding.asset_type


@register.filter
def split_commas(text):
    """'Easy Exploit,Public Exploit' -> ['Easy Exploit', 'Public Exploit']."""
    return [part.strip() for part in (text or "").split(",") if part.strip()]
