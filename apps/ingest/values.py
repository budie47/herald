"""Parsing cell text shared by the sources: dates and email lists."""

import re
from datetime import date, datetime

from django.core.exceptions import ValidationError
from django.core.validators import validate_email

DATE_FORMATS = [
    "%d %B %Y",  # Salus: 15 December 2026
    "%d %b %Y",
    "%Y-%m-%d",
    "%Y-%m-%d %H:%M:%S",  # an Excel date cell
    "%Y-%m-%dT%H:%M:%S",
    "%b %d, %Y %I:%M %p",  # Qualys: Dec 16, 2026 12:51 PM
    "%b %d, %Y",
    "%B %d, %Y",
    "%d/%m/%Y",
    "%d-%b-%Y",
]


class BadValue(ValueError):
    pass


def parse_date(text):
    """Text -> date, None when empty. Raises BadValue for text that isn't a date Herald knows."""
    text = (text or "").strip()
    if not text or text in {"-", "'-", "N/A", "n/a"}:
        return None
    for fmt in DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    raise BadValue(text)


def iso(value):
    return value.isoformat() if isinstance(value, date) else (value or "")


def from_iso(text):
    return date.fromisoformat(text) if text else None


def split_emails(text):
    """'a@x.com; B@x.com, not-an-email' -> ['a@x.com', 'b@x.com']. Invalid parts are dropped."""
    emails = []
    for token in re.split(r"[;,\s]+", text or ""):
        token = token.strip().lower()
        if not token:
            continue
        try:
            validate_email(token)
        except ValidationError:
            continue
        if token not in emails:
            emails.append(token)
    return emails
