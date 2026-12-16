#!/bin/sh
set -e

# Only the web container migrates, so the worker never races it.
if [ "${HERALD_RUN_MIGRATIONS:-1}" = "1" ]; then
    python manage.py migrate --noinput
    python manage.py bootstrap
fi

exec "$@"
