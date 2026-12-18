"""Locks that keep two requests from doing the same thing at once, across every web worker."""

import hashlib

from django.db import connection


def advisory_lock(name):
    """Wait for, then hold, the PostgreSQL advisory lock called `name` until the current transaction ends.

    Call it inside transaction.atomic(). Another request asking for the same name waits until this transaction has
    committed or rolled back, so it then sees what this one did."""
    if connection.vendor != "postgresql":  # pragma: no cover - Herald runs on PostgreSQL only
        return
    key = int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big", signed=True)
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", [key])
