# Operations

Installing, configuring, running and upgrading Herald. Herald runs with Docker Compose on one host; everything it needs
is in this repository.

## What runs

| Service | Does | Memory limit |
|---|---|---|
| `db` | PostgreSQL 16. Data in the `db-data` volume | `DB_MEMORY`, 1 GB |
| `web` | Gunicorn (2 processes × 4 threads) on port 8000. Runs migrations and `bootstrap` at every start. Health check: `/healthz` | `WEB_MEMORY`, 512 MB |
| `worker` | Background jobs (`manage.py procrastinate worker`): imports, emails, dashboard totals, routing rules, false positives, webhooks. Starts once `web` is healthy | `WORKER_MEMORY`, 512 MB |
| `mailpit` | Development only (`COMPOSE_PROFILES=dev`): catches every email, web UI on `MAILPIT_UI_PORT` (8025) | |

Volumes: `db-data` (the database) and `uploads` (uploaded import files, shared by `web`, which saves them, and
`worker`, which reads them). Everything else, including false-positive evidence files, is in the database.

Background jobs are stored in PostgreSQL, so there is no separate queue server.

## Install

```bash
git clone <repository> herald && cd herald
cp .env.example .env
sed -i "s/^DJANGO_SECRET_KEY=.*/DJANGO_SECRET_KEY=$(openssl rand -hex 32)/; s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/; s/^SUPERADMIN_PASSWORD=.*/SUPERADMIN_PASSWORD=$(openssl rand -hex 16)/" .env
docker compose up -d --build
```

- Herald is on http://localhost:8000 (`HERALD_PORT`). In development, Mailpit is on http://localhost:8025.
- Sign in with `SUPERADMIN_EMAIL` and the `SUPERADMIN_PASSWORD` from `.env`, then choose a new password.
- Herald refuses to start without `DJANGO_SECRET_KEY` (at least 32 characters) and `POSTGRES_PASSWORD`.

On first start, `bootstrap` creates the first Superadmin (only while there is none) and the settings row. If
`HERALD_SMTP_HOST` is set, it pre-fills **Settings > Email** once; after that, email settings live in the database and
are changed in Herald.

Then follow [First steps on a new Herald](admin-guide.md#first-steps-on-a-new-herald).

## Production checklist

- Remove `COMPOSE_PROFILES=dev` and the `HERALD_SMTP_*` lines from `.env`, and set the real SMTP server in **Settings >
  Email**.
- Put Herald behind HTTPS (next section) and publish it only on localhost: `HERALD_PORT=127.0.0.1:8000`.
- Set `HERALD_SITE_URL` to the address people use. Emailed links use it.
- Set `HERALD_ENCRYPTION_KEY` (see [Secrets](#secrets)) and keep it with your backups.
- Check `HERALD_TIME_ZONE` (default `Asia/Kuala_Lumpur`). Dates on pages, and Qualys report times, are read in it.
- Change the database password only together with the data volume: `POSTGRES_PASSWORD` sets it on the first start of
  `db`.

## Running behind HTTPS

Put a reverse proxy in front that terminates TLS, keeps the `Host` header, sets `X-Forwarded-Proto` and `X-Real-IP`,
and is the only way to reach Herald. Then set:

```bash
HERALD_PORT=127.0.0.1:8000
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

`HERALD_TRUST_X_REAL_IP=1` makes sign-in lockouts and the audit log use the client's address instead of the proxy's.
Only set it when the proxy is the only way in. Raise `DJANGO_SECURE_HSTS_SECONDS` once everything works over HTTPS.

## Configuration

All configuration is in `.env`, read by `docker-compose.yml`. Settings changed in Herald itself (email, findings
policy) are in the database, not here.

### Required

| Variable | Meaning |
|---|---|
| `DJANGO_SECRET_KEY` | Random, at least 32 characters. Signs sessions and links. Changing it signs everyone out |
| `POSTGRES_PASSWORD` | The database password |
| `SUPERADMIN_EMAIL`, `SUPERADMIN_PASSWORD` | The first Superadmin, created only while there is none (default email `admin@herald.local`) |

### Address and security

| Variable | Default | Meaning |
|---|---|---|
| `HERALD_SITE_URL` | `http://localhost:8000` | Where people reach Herald; used in emails and the single sign-on redirect |
| `HERALD_PORT` | `8000` | Where the host publishes `web`. Use `127.0.0.1:8000` behind a proxy |
| `DJANGO_ALLOWED_HOSTS` | `localhost,127.0.0.1` | Host names Herald answers to |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | `http://localhost:8000,http://127.0.0.1:8000` | Origins allowed to post forms |
| `HERALD_TRUST_X_REAL_IP` | `0` | Take the client address from `X-Real-IP` |
| `DJANGO_SECURE_PROXY_SSL_HEADER` | `0` | Trust `X-Forwarded-Proto: https` from the proxy |
| `DJANGO_SESSION_COOKIE_SECURE`, `DJANGO_CSRF_COOKIE_SECURE` | `0` | Send cookies over HTTPS only |
| `DJANGO_SECURE_SSL_REDIRECT` | `0` | Redirect HTTP to HTTPS |
| `DJANGO_SECURE_HSTS_SECONDS` | `0` | HSTS lifetime |
| `HERALD_ENCRYPTION_KEY` | derived | Fernet key for stored secrets (see [Secrets](#secrets)) |

### Behaviour

| Variable | Default | Meaning |
|---|---|---|
| `HERALD_TIME_ZONE` | `Asia/Kuala_Lumpur` | Time zone for dates and for reading Qualys report times |
| `HERALD_MAX_UPLOAD_MB` | `200` | Largest import file |
| `HERALD_WEBHOOK_ALLOW_HTTP` | `0` | Allow `http://` webhook URLs (development only) |
| `POSTGRES_DB`, `POSTGRES_USER` | `herald` | Database name and user |
| `DB_MEMORY`, `WEB_MEMORY`, `WORKER_MEMORY` | `1g`, `512m`, `512m` | Container memory limits |
| `COMPOSE_PROJECT_NAME` | `herald` | Prefix for containers, volumes and the image |

### Email (first start only)

`HERALD_SMTP_HOST`, `HERALD_SMTP_PORT` (25), `HERALD_SMTP_SECURITY` (`none`, `starttls` or `ssl`) and
`HERALD_SMTP_SENDER` pre-fill **Settings > Email** when the settings row is first created. Change email in Herald
after that.

### Single sign-on (OpenID Connect)

Off while `HERALD_OIDC_CLIENT_ID` is empty. Works with any OpenID Connect provider (Entra ID, Cognito, Okta,
Keycloak).

1. Register Herald with the provider. Redirect URI: `<HERALD_SITE_URL>/oidc/callback/`. Scopes: `openid email
   profile`.
2. Copy the endpoints from the provider's `/.well-known/openid-configuration`:

| Variable | Meaning |
|---|---|
| `HERALD_OIDC_CLIENT_ID`, `HERALD_OIDC_CLIENT_SECRET` | Herald's client at the provider |
| `HERALD_OIDC_AUTHORIZATION_ENDPOINT`, `HERALD_OIDC_TOKEN_ENDPOINT`, `HERALD_OIDC_USERINFO_ENDPOINT`, `HERALD_OIDC_JWKS_ENDPOINT` | The provider's endpoints (all required when single sign-on is on) |
| `HERALD_OIDC_SIGN_ALGO` | ID token signature algorithm, `RS256` |
| `HERALD_OIDC_PROVIDER_NAME` | The button reads "Sign in with \<name\>"; default `company sign-in` |
| `HERALD_OIDC_CREATE_USERS` | `1`: people without a Herald user get one with the User role and no password. `0` (default): only existing users can sign in |

Herald uses the authorization code flow with PKCE and matches people by email (`email`, else an email-shaped
`preferred_username` or `upn`; refused when `email_verified` is false). Inactive users are refused. Roles are still
given in Herald, and password sign-in keeps working. Sign-ins are audited with `method: sso`, refusals as
`auth.sso_failed`.

### API access with identity provider tokens (OAuth2 client credentials)

Off while `HERALD_OAUTH_ISSUER` is empty. Lets service accounts call the API with an access token from the company
identity provider instead of a Herald token.

| Variable | Default | Meaning |
|---|---|---|
| `HERALD_OAUTH_ISSUER` | | Accepted issuer(s), comma-separated |
| `HERALD_OAUTH_JWKS_URL` | | The provider's signing keys (cached an hour) |
| `HERALD_OAUTH_AUDIENCE` | | Required audience; leave empty for Cognito |
| `HERALD_OAUTH_ALGORITHMS` | `RS256` | Accepted signature algorithms |
| `HERALD_OAUTH_CLIENT_ID_CLAIMS` | `azp,client_id,appid` | Claims that name the calling client, tried in order |

An Administrator then puts the client's ID and the scopes it may use on its service account. See the
[API guide](api/README.md#2-or-use-your-identity-provider-oauth2-client-credentials).

### Development

| Variable | Default | Meaning |
|---|---|---|
| `COMPOSE_PROFILES` | `dev` in `.env.example` | `dev` starts Mailpit |
| `MAILPIT_UI_PORT` | `8025` | Mailpit's web UI |
| `HERALD_DEV_IMAGE` | `0` | `1` builds the image with the test and lint tools |

### Read by Herald but not passed by Docker Compose

These settings exist, but `docker-compose.yml` doesn't pass them into the containers, so setting them in `.env` alone
has no effect. Add them to the `x-app-env` block of `docker-compose.yml` to use them.

| Variable | Default | Meaning |
|---|---|---|
| `HERALD_LOGIN_FAILURE_LIMIT` | `5` | Failed sign-ins for one email from one address before it is locked |
| `HERALD_LOGIN_LOCKOUT_MINUTES` | `15` | How long the lock lasts |
| `HERALD_LOG_LEVEL` | `INFO` | Log level |
| `DJANGO_SECURE_HSTS_INCLUDE_SUBDOMAINS`, `DJANGO_SECURE_HSTS_PRELOAD` | `0` | HSTS options |

## Secrets

The SMTP password and webhook signing secrets are stored encrypted with Fernet. The key is `HERALD_ENCRYPTION_KEY`
or, when that is empty, a key derived from `DJANGO_SECRET_KEY`. Generate one with:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

If the key changes, Herald can't read those secrets any more: enter the SMTP password again in **Settings > Email**
and rotate each webhook's secret. API tokens are stored as SHA-256 hashes and aren't affected; neither are passwords.

## Background jobs

The worker takes jobs from these queues:

| Queue | Jobs |
|---|---|
| `imports` | Read an uploaded file into a preview; apply it |
| `email` | Send batches of notification emails (one sender at a time, at the rate set in Settings), password reset links, false-positive updates |
| `dashboard` | Recount the prepared totals |
| `routing` | Apply the routing rules |
| `dispositions` | Keep false positives and risk acceptances in line: expiry, new matches, reminders |
| `webhooks` | Deliver webhook events |

Scheduled jobs, in **UTC** (the times in Kuala Lumpur are 8 hours later):

| When (UTC) | Job |
|---|---|
| Every 15 minutes | Recount the dashboard if the day has changed |
| 02:30 daily | Apply the routing rules |
| 03:15 daily | False positives: expire, extend wider scopes to new matches, send reminders |
| 03:17 daily | Delete webhook deliveries older than 30 days |

Imports, ownership changes, policy changes and rule changes also queue the dashboard, routing and false-positive jobs
straight away. Nothing is sent to application teams on a schedule: emails and reminders are always started by a
person.

If the worker is down, pages still work, but imports wait in **Waiting to be read**, emails stay queued, and totals
stop updating. They catch up when it starts again.

## Health and logs

- `GET /healthz` answers `{"status": "ok", "database": "ok"}`, or 503 when the database is unreachable. Docker uses it
  for the `web` health check. `GET /api/v1/health` answers `{"status": "ok"}` without a token.
- Logs go to standard output: `docker compose logs -f web worker`. Gunicorn writes an access log line per request.
- The audit log (**Settings > Audit log**) records who did what, including refused API calls and failed webhook
  deliveries.

## Backups and restore

Back up the database. It holds everything except uploaded import files: applications, findings, history, settings,
users, false-positive evidence and the job queue.

```bash
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > herald-$(date +%F).dump
```

Restore into an empty database:

```bash
docker compose stop web worker
docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists' < herald-2026-12-17.dump
docker compose start web worker
```

Also keep `.env`, above all `DJANGO_SECRET_KEY` and `HERALD_ENCRYPTION_KEY` (see [Secrets](#secrets)). The `uploads`
volume holds the original files of applied imports; back it up if you want to keep them.

## Upgrades

```bash
git pull
docker compose up -d --build
```

`web` applies database migrations and `bootstrap` when it starts; `worker` starts once `web` is healthy, so they never
race. Read the commit messages for anything to do by hand. Back up first.

## Troubleshooting

| Problem | What to check |
|---|---|
| Emails don't arrive | **Settings > Email > Send a test email**. **Notifications > Sent emails** shows each email's status and error. Is the worker running? |
| An email is marked **Check** | The worker stopped while sending it. Check with the mail server before sending again |
| An import stays **Waiting to be read** | The worker isn't running: `docker compose ps`, `docker compose logs worker` |
| "Another file of this kind was applied after this preview was made" | Upload the file again: the preview is out of date |
| The dashboard looks stale | It shows when it was counted. **Recount** (Administrators), and check the worker |
| Someone is locked out after failed sign-ins | Wait 15 minutes, or `docker compose exec web python manage.py axes_reset_username <email>` |
| Nobody can sign in as Superadmin | `docker compose exec web python manage.py changepassword <email>` |
| "The stored secret can't be read with the current key" | The encryption key changed: see [Secrets](#secrets) |
| A webhook keeps failing | Its page lists every delivery with the response; **Send again** once the receiver is fixed |
