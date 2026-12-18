"""Small text rules shared by forms, imports and services."""

import re

# The longest email address a mail server accepts (RFC 5321), and what an EmailField column holds. Django's
# validate_email checks the parts of an address but not its total length.
EMAIL_MAX_LENGTH = 254

_SEPARATORS = re.compile(r"[\s,;]+")


def one_newline(value):
    """Line ends as \\n. A browser sends a text box's lines with \\r\\n and a file may use either, so the same text
    typed in Herald and read from a file compares equal."""
    if not isinstance(value, str):
        return value
    return value.replace("\r\n", "\n").replace("\r", "\n")


def same(a, b):
    """Whether two values are the same, ignoring how lines end."""
    return one_newline(a) == one_newline(b)


def has_content(text):
    """Whether an email box holds anything besides separators (commas, semicolons, spaces, new lines)."""
    return bool(_SEPARATORS.sub("", text or ""))
