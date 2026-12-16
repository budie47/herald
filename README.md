# Herald

Application ownership and vulnerability notifications: Herald collects cloud findings (Salus) and server findings
(Qualys, matched to applications through CMDB), works out which application owns each one, and helps the team notify
and follow up with the right people.

This is **Herald 2**, a rebuild from scratch. It is built in phases; this branch contains **Phase 0 (foundation)**.

| Phase | Status |
|---|---|
| 0. Foundation: sign-in, roles, users, email settings, audit log, API tokens, CI | Done |
| 1. Applications, contacts, cloud accounts, CMDB import | Next |
| 2. Cloud findings (Salus) | Planned |
| 3. Server findings (Qualys) | Planned |
| 4. Dashboards | Planned |
| 5. Notifications and follow-ups | Planned |
| 6. API v1 for the End of Life application | Planned |

## Stack

Python 3.12, Django 5.2 LTS, PostgreSQL 16, Django Ninja (REST API with OpenAPI docs), Bootstrap 5 and htmx served
locally, Procrastinate (background jobs in PostgreSQL), Docker Compose.

## Quick start

```bash
cp .env.example .env
sed -i "s/^DJANGO_SECRET_KEY=.*/DJANGO_SECRET_KEY=$(openssl rand -hex 32)/; s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/; s/^SUPERADMIN_PASSWORD=.*/SUPERADMIN_PASSWORD=$(openssl rand -hex 16)/" .env
docker compose up -d --build
```

- Herald: http://localhost:8000 (`HERALD_PORT`)
- Mailpit, which catches every email in development: http://localhost:8025 (`MAILPIT_UI_PORT`)

Sign in with `SUPERADMIN_EMAIL` and `SUPERADMIN_PASSWORD` from `.env`. You must choose a new password at first sign-in.
Herald refuses to start without `DJANGO_SECRET_KEY` (at least 32 characters) and `POSTGRES_PASSWORD`.

For production, remove `COMPOSE_PROFILES=dev` and the `HERALD_SMTP_*` lines from `.env`, and set the real SMTP server
in **Settings > Email**.

## Services

| Service | Does |
|---|---|
| `db` | PostgreSQL 16. Data in the `db-data` volume |
| `web` | Gunicorn on port 8000. Runs migrations and `bootstrap` at start. Health check: `/healthz` |
| `worker` | Background jobs (`manage.py procrastinate worker`): emails now, imports later |
| `mailpit` | Development only (`COMPOSE_PROFILES=dev`) |

## Roles

| Role | Can do (Phase 0) |
|---|---|
| Superadmin | Everything: users, roles, API tokens, settings, audit log |
| Administrator | Email settings, audit log |
| Operation | Sign in (more in later phases) |
| User | Sign in (later: only their own applications) |

All permission checks go through [`apps/accounts/roles.py`](apps/accounts/roles.py). **Settings > Roles** shows the
same table.

## Sign-in and passwords

- Email and password. Five failed attempts for one email from one address lock that pair for 15 minutes
  (`HERALD_LOGIN_FAILURE_LIMIT`, `HERALD_LOGIN_LOCKOUT_MINUTES`).
- Superadmins add users with a temporary password, which must be changed at first sign-in.
- **Forgot password?** emails a one-hour link to existing, active accounts only. The page looks the same whether or
  not the account exists. The link is created by the worker at send time, so it is never stored in the job table or
  the logs.

## API

Interactive documentation: `/api/v1/docs` (signed-in users). Other systems use a token from **Settings > API tokens**
(Superadmin):

```bash
curl -H "Authorization: Bearer hrd_..." http://localhost:8000/api/v1/me
```

Tokens are shown once and stored only as a SHA-256 hash. They can expire and be revoked, and their last use is
recorded.

## Running behind HTTPS

Put a reverse proxy in front that terminates TLS, keeps the `Host` header, sets `X-Forwarded-Proto` and `X-Real-IP`,
and is the only way to reach Herald (`HERALD_PORT=127.0.0.1:8000`). Then set in `.env`:

```bash
DJANGO_ALLOWED_HOSTS=herald.example.com
DJANGO_CSRF_TRUSTED_ORIGINS=https://herald.example.com
HERALD_SITE_URL=https://herald.example.com
HERALD_TRUST_X_REAL_IP=1
DJANGO_SECURE_PROXY_SSL_HEADER=1
DJANGO_SESSION_COOKIE_SECURE=1
DJANGO_CSRF_COOKIE_SECURE=1
DJANGO_SECURE_SSL_REDIRECT=1
DJANGO_SECURE_HSTS_SECONDS=3600
```

## Security defaults

- Strict Content Security Policy: no inline scripts or styles, every asset served by Herald itself.
- SMTP password encrypted with Fernet (`HERALD_ENCRYPTION_KEY`, or a key derived from `DJANGO_SECRET_KEY`).
- Every sign-in, user change, settings change and token change is written to the append-only **audit log**.

## Development

```
apps/
  accounts/   users, roles, sign-in, password reset, user management
  core/       settings, email, audit log, health check
  api/        Django Ninja API and tokens
herald/settings/  base, dev, prod, test
```

Rule: business logic lives in `services.py`; views and API endpoints stay thin and call it.

Run the tests (needs `HERALD_DEV_IMAGE=1` in `.env` when building):

```bash
docker compose exec -e DJANGO_SETTINGS_MODULE=herald.settings.test web pytest
```

Or locally against any PostgreSQL:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
POSTGRES_HOST=localhost POSTGRES_PASSWORD=... .venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

CI (`.github/workflows/ci.yml`) runs lint, a missing-migrations check, the tests and a Docker build on every push
and pull request.
