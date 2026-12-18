# Operations Runbook

Running, backing up, upgrading, monitoring, securing, tuning, and troubleshooting **Herald 2** in production. For initial blank-server installation see the [Installation guide](installation.md); for exhaustive variable and table definitions see [Technical reference](reference.md).

---

## 1. Quick start (local evaluation)

For local development or evaluation with Mailpit catching all emails:

```bash
cp .env.example .env
sed -i "s/^DJANGO_SECRET_KEY=.*/DJANGO_SECRET_KEY=$(openssl rand -hex 32)/; s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/; s/^SUPERADMIN_PASSWORD=.*/SUPERADMIN_PASSWORD=$(openssl rand -hex 16)/" .env
docker compose up -d --build
```

- Herald UI: http://localhost:8000 (sign in with `SUPERADMIN_EMAIL` and `SUPERADMIN_PASSWORD` from `.env`).
- Mailpit UI (dev only): http://localhost:8025.

> **Production rule:** Never leave `COMPOSE_PROFILES=dev` in a production `.env`. Mailpit has no authentication and exposes every email (including password reset links). Follow the [Installation guide](installation.md) for production HTTPS deployment.

---

## 2. Routine operational tasks

| Cadence | Task | How |
|---|---|---|
| **Daily (automated)** | PostgreSQL dump + retention | Cron job `/usr/local/bin/herald-backup.sh` (see [Installation](installation.md#9-set-up-automated-daily-backups)) |
| **Daily / Weekly** | Verify containers, `/healthz`, disk space, and worker logs | See [Health checks and logs](#4-health-checks-and-logs) |
| **Weekly** | Check **Notifications > Batches** & **Settings > Webhooks** for failed/check items | Resolve any `Check` emails or failed webhook deliveries |
| **Monthly** | Test a backup restore to a staging container; check OS/Docker security updates | `sudo apt update && sudo apt upgrade` + restore drill |
| **Quarterly** | Review active users, API service accounts/tokens, and TLS cert expiry | **Settings > Users**, **Settings > Service accounts**, `openssl x509 -enddate` |

---

## 3. Backups, restore, and disaster recovery

### What must be backed up

| Asset | Contains | Priority |
|---|---|---|
| **PostgreSQL database (`db`)** | Applications, contacts, servers, cloud accounts, all findings, history, settings, users, false-positive evidence files, audit log, and job queue | **Critical** (daily automated `pg_dump`) |
| **`.env` file** | `DJANGO_SECRET_KEY`, `POSTGRES_PASSWORD`, `HERALD_ENCRYPTION_KEY`, OIDC/OAuth2 credentials | **Critical** (store in encrypted secret vault) |
| **`uploads` Docker volume** | Original uploaded report files from applied imports | Optional (useful for compliance archive) |

### Manual backup

```bash
cd /opt/herald
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' \
  | sudo tee /var/backups/herald/herald-$(date -u +%F).dump > /dev/null
```

Keep the single quotes: the database user and name are read inside the `db` container, as `.env` sets them. (Written
as `"${POSTGRES_USER:-herald}"`, your shell would fill in `herald`, which fails if `.env` names another database.)
`/var/backups/herald` is the backup folder from the installation (`chmod 700`).

### Restore into the database

Stop `web` and `worker` first so no open connections or background jobs interfere with `pg_restore`:

```bash
cd /opt/herald
docker compose stop web worker
docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists' < /var/backups/herald/herald-2026-12-17.dump
docker compose start web worker
```

Verify with `curl -s http://127.0.0.1:8000/healthz` and check `docker compose logs --tail=50 web worker`.

### Before Settings > Purge all data

**Settings > Purge all data** (Superadmin) deletes every application, finding, team, follow-up, import (with its
uploaded files) and the audit log, keeping users, settings, service accounts and webhooks (see the
[Administrator guide](admin-guide.md#purging-all-data)). Take a manual backup just before, as above, and keep it until
you are sure nothing is needed from it (the purge page shows the command, writing to `/var/backups/herald`). To undo
a purge, restore that backup as above. Restoring the database alone brings back import records whose uploaded files
the purge deleted; that only matters for an import that was never applied.

### Disaster recovery on a brand-new host

1. Provision the new Ubuntu host, install Docker and Nginx, and clone Herald (Steps 2–4 of [Installation](installation.md)).
2. Restore your saved `.env` (preserving `HERALD_ENCRYPTION_KEY` so stored SMTP passwords and webhook secrets remain readable) and Nginx TLS certificates.
3. Start PostgreSQL alone (`docker compose up -d db`), wait until healthy, then run `pg_restore` from your latest off-host `.dump`.
4. Start the full stack (`docker compose up -d --build`) and verify `/healthz` and the dashboard.

---

## 4. Health checks and logs

### Health endpoints

- `GET /healthz` → `200 {"status": "ok", "database": "ok"}` (or `503` if PostgreSQL is unreachable). Used by Docker's `web` container health check (`docker/healthcheck.py`).
- `GET /api/v1/health` → `200 {"status": "ok"}` (no authentication required; useful for external API monitors).

### Quick health check commands

```bash
cd /opt/herald
docker compose ps
curl -s http://127.0.0.1:8000/healthz && echo
df -h / /var/lib/docker /var/backups/herald
docker stats --no-stream
```

### Reading logs

All logs stream to `stdout`/`stderr` (Gunicorn access logs + Django/worker logs). Procrastinate's logger is capped at `WARNING` so sensitive job arguments are never printed.

```bash
docker compose logs -f --tail=100 web worker
docker compose logs --since=1h worker | grep -iE "error|warning|traceback"
sudo tail -n 100 /var/log/nginx/error.log
```

For business/security activity (sign-ins, lockouts, refused API tokens, failed webhooks, ownership changes), check **Settings > Audit log**.

---

## 5. Starting, stopping, upgrading, and rolling back

### Start / Stop / Restart

```bash
cd /opt/herald
docker compose stop web worker        # graceful stop leaving db up
docker compose start web worker       # bring back up
docker compose restart worker         # restart worker only
docker compose down                   # stop & remove containers (preserves volumes!)
```

> **Never run `docker compose down -v`** in production — `-v` deletes the `db-data` and `uploads` volumes permanently.

### Standard zero-race upgrade

1. **Take a pre-upgrade backup** and record the current commit hash:
   ```bash
   cd /opt/herald
   git rev-parse --short HEAD > /tmp/herald-before-upgrade.sha
   sudo /usr/local/bin/herald-backup.sh
   ```
2. **Pull and rebuild:**
   ```bash
   git pull --ff-only
   docker compose up -d --build
   ```
   `web` runs `migrate --noinput` and `bootstrap` before becoming healthy; `worker` starts only after `web` is healthy, preventing migration races.
3. **Verify:**
   ```bash
   docker compose ps
   docker compose logs --tail=50 web worker
   curl -s http://127.0.0.1:8000/healthz && echo
   ```

### Upgrading on a restricted (offline) server

Rebuild and export `herald-images.tar.gz` + `herald-src.tar.gz` on your connected build machine (see [Installation — Restricted network](installation.md#10-installing-on-a-restricted-network)), back up the DB on the target host, load the image, extract the code, and run `docker compose up -d --no-build`.

### Rolling back an upgrade

If a release introduced a schema migration, **you must restore the pre-upgrade database dump** along with checking out the previous commit:

```bash
cd /opt/herald
docker compose stop web worker
git checkout "$(cat /tmp/herald-before-upgrade.sha)"
docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists' < /var/backups/herald/<pre-upgrade>.dump
docker compose up -d --build
```

---

## 6. Secrets and encryption key rotation

Herald encrypts **SMTP passwords** and **webhook signing secrets** at rest using Fernet (`apps/core/crypto.py`).
- Key source: `HERALD_ENCRYPTION_KEY` in `.env`, or (if unset) an HKDF-SHA256 key derived from `DJANGO_SECRET_KEY`.
- Generate a dedicated Fernet key:
  ```bash
  python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  ```
- **What happens if the key changes:** Herald raises `SecretUnreadable` (`"The stored secret can't be read with the current key."`) when accessing old secrets. Re-enter the SMTP password in **Settings > Email** and click **Rotate secret** on each webhook in **Settings > Webhooks** (updating receivers with the new `whsec_...` secret). User passwords and API tokens (SHA-256 hashed) are unaffected.

---

## 7. Background jobs (Procrastinate)

The `worker` container consumes all 6 queues (`imports`, `email`, `dashboard`, `routing`, `dispositions`, `webhooks`) and triggers 4 UTC periodic schedules (see [Technical reference — Background jobs](reference.md#procrastinate-queues-tasks-and-utc-cron-schedules)).

### Inspecting the job queue in PostgreSQL

```bash
# Count jobs by queue and status
docker compose exec db psql -U herald -d herald -c \
  "SELECT queue_name, status, count(*) FROM procrastinate_jobs GROUP BY 1, 2 ORDER BY 1, 2;"

# Show recent failed jobs
docker compose exec db psql -U herald -d herald -c \
  "SELECT id, queue_name, task_name, status, scheduled_at FROM procrastinate_jobs WHERE status = 'failed' ORDER BY id DESC LIMIT 20;"
```

If `worker` is stopped, web pages and API v1 keep working, while imports wait in **Waiting to be read**, emails remain **Waiting**, and dashboard totals freeze. Starting `worker` catches everything up automatically.

---

## 8. Common CLI administration tasks

All commands run from `/opt/herald`:

```bash
# Unlock a user locked out by django-axes after 5 failed sign-ins
docker compose exec web python manage.py axes_reset_username user@company.com

# Reset a Superadmin (or any user) password from the CLI
docker compose exec web python manage.py changepassword admin@company.com

# List all users and their roles
docker compose exec web python manage.py shell -c \
  "from apps.accounts.models import User; [print(u.email, u.role, 'active' if u.is_active else 'INACTIVE') for u in User.objects.all()]"

# Force a dashboard recount right now
docker compose exec web python manage.py shell -c \
  "from apps.dashboard.services import refresh; r = refresh(); print('Done in', round(r.seconds, 2), 's')"

# Run routing rules right now
docker compose exec web python manage.py shell -c \
  "from apps.teams.routing import apply_all; print(apply_all())"

# Run disposition expiry/sync right now
docker compose exec web python manage.py shell -c \
  "from apps.dispositions.services import sync_all; print(sync_all())"

# Check total database size and the 15 largest tables
docker compose exec db psql -U herald -d herald -c \
  "SELECT pg_size_pretty(pg_database_size(current_database())) AS db_size;"
docker compose exec db psql -U herald -d herald -c \
  "SELECT relname AS table, pg_size_pretty(pg_total_relation_size(relid)) AS total_size
   FROM pg_catalog.pg_statio_user_tables ORDER BY pg_total_relation_size(relid) DESC LIMIT 15;"
```

---

## 9. Tuning for a larger server

The defaults (`DB_MEMORY=1g`, `WEB_MEMORY=512m`, `WORKER_MEMORY=512m`) fit a 2–4 GB host. On an **8 GB / 4 vCPU** production server with millions of findings:

1. Raise memory caps in `.env`:
   ```bash
   DB_MEMORY=4g
   WEB_MEMORY=1g
   WORKER_MEMORY=1g
   ```
2. Optionally pass PostgreSQL tuning flags via a `docker-compose.override.yml` (so `git pull` stays clean):
   ```yaml
   services:
     db:
       shm_size: 1g
       command:
         - postgres
         - -c
         - shared_buffers=1GB
         - -c
         - effective_cache_size=3GB
         - -c
         - work_mem=32MB
         - -c
         - maintenance_work_mem=256MB
   ```
3. Apply with `docker compose up -d`.

---

## 10. Security operations

- **Audit log review:** Filter **Settings > Audit log** for `auth.locked_out`, `auth.sso_failed`, `api_token.refused`, `api_oauth.refused`, `api.rate_limited`, and `webhook.delivery_failed`.
- **Compromised API token or service account:** Revoke the individual token or click **Disable** on the service account under **Settings > Service accounts** — takes effect immediately for both `hrd_` tokens and OAuth2 client credentials.
- **Compromised user account:** Deactivate the user under **Settings > Users** (blocks web sessions, password login, and OIDC SSO immediately).
- **Compromised webhook secret:** Click **Rotate secret** on the webhook in **Settings > Webhooks**; takes effect immediately, including for queued retries.
- **Proxy hardening:** Ensure `HERALD_PORT=127.0.0.1:8000` so no client can bypass Nginx and spoof `X-Real-IP` or `X-Forwarded-Proto`.

---

## 11. Troubleshooting playbook

| Symptom | Likely cause & fix |
|---|---|
| **Import stuck in `Waiting to be read`** | `worker` is stopped or crashed. Run `docker compose ps` and `docker compose logs --tail=100 worker`. Restart with `docker compose up -d worker`. |
| **Apply refused: "Another file of this kind was applied after this preview was made"** | Stale preview guard triggered because another import of the same kind was applied meanwhile. Discard and re-upload the file. |
| **Emails don't arrive** | Run **Settings > Email > Send a test email**. Check **Notifications > Sent emails** for SMTP errors, confirm `worker` is running, and verify outbound firewall rules to the SMTP relay. |
| **An email row is marked `Check`** | The worker stopped mid-SMTP send. Verify in your mail relay logs (or with the team) whether the message went out before re-sending. |
| **Dashboard numbers look stale** | Check the timestamp under the Dashboard title. Click **Recount** (Administrators) and confirm `worker` is running. |
| **User locked out after failed sign-ins** | Wait 15 minutes or run `docker compose exec web python manage.py axes_reset_username <email>`. |
| **SSO fails with "Single sign-on didn't sign you in"** | Check **Settings > Audit log** (`auth.sso_failed`) and `web` logs. Common causes: user has no Herald account while `HERALD_OIDC_CREATE_USERS=0`, user is inactive, IdP sent `email_verified: false`, or redirect URI mismatch (`<HERALD_SITE_URL>/oidc/callback/`). |
| **API returns `401` on OAuth2 token** | Check `web` logs (`Identity provider token refused: ...`). Verify `HERALD_OAUTH_ISSUER`, `HERALD_OAUTH_JWKS_URL`, `HERALD_OAUTH_AUDIENCE` (empty for Cognito), and `ServiceAccount.oauth_client_id`. |
| **`SecretUnreadable`: "The stored secret can't be read with the current key"** | `HERALD_ENCRYPTION_KEY` (or `DJANGO_SECRET_KEY` when unset) changed. Re-save the SMTP password in **Settings > Email** and rotate webhook secrets. |
| **Webhook deliveries keep failing** | Open the webhook page to inspect HTTP status/error per delivery. Confirm receiver answers `2xx` within 10s without HTTP redirects, then click **Send again**. |
| **Upload fails with HTTP 413 Request Entity Too Large** | Nginx `client_max_body_size` is smaller than the file. Raise `client_max_body_size` in `/etc/nginx/sites-available/herald` (e.g. `210M`) and `HERALD_MAX_UPLOAD_MB` in `.env`. |
| **Container OOM-killed during giant import** | Check `docker inspect <container> --format '{{.State.OOMKilled}}'`. Raise `WORKER_MEMORY` or `DB_MEMORY` in `.env` and `docker compose up -d`. |
