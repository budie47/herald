FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DJANGO_SETTINGS_MODULE=herald.settings.prod

WORKDIR /app

# DEV=1 also installs the test and lint tools (used by `docker compose run --rm web pytest`).
ARG DEV=0
COPY requirements.txt requirements-dev.txt ./
RUN pip install -r requirements.txt && if [ "$DEV" = "1" ]; then pip install -r requirements-dev.txt; fi

COPY . .
RUN DJANGO_SECRET_KEY=collectstatic-only-key-not-used-at-runtime-0000 python manage.py collectstatic --noinput \
    && chmod +x docker/entrypoint.sh \
    && useradd --create-home herald \
    && mkdir -p /data/uploads \
    && chown -R herald /app /data/uploads
USER herald

EXPOSE 8000
ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["gunicorn", "herald.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "2", \
     "--worker-class", "gthread", "--threads", "4", "--timeout", "120", "--access-logfile", "-"]
