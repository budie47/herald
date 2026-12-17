# Installation Guide

This guide takes you from a blank **Ubuntu 24.04 LTS** server to a production **Herald 2** deployment behind **Nginx HTTPS** with automated daily backups.

> **Before you start:** Complete the [Requirements](requirements.md) checklist and replace every `<PLACEHOLDER>` (including the angle brackets) with your own values.

---

## 1. What you will build

```
Users & API clients (HTTPS 443)
        │
        ▼
  Nginx on host  ──(127.0.0.1:8000)──▶  web (Gunicorn + Django 5.2)
                                              │          │
                                              │       /data/uploads (Docker volume)
                                              │          │
                                              ▼          ▼
                                        db (PostgreSQL 16) ◀── worker (Procrastinate)
                                                                      │
                                                                 SMTP / Webhooks
```

### Values to have ready

| Placeholder | Example |
|---|---|
| `<HERALD_HOST>` | `herald.company.com` |
| `<REPO_URL>` | `https://github.com/<org>/herald.git` (or SSH URL) |
| `<SUPERADMIN_EMAIL>` | `alice.tan@company.com` |
| `<TIME_ZONE>` | `Asia/Kuala_Lumpur` (IANA time zone name) |

---

## 2. Prepare the server

Update system packages, install base tools, and configure the firewall:

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y ca-certificates curl git nginx openssl ufw
```

Configure UFW to allow only SSH, HTTP (redirect), and HTTPS:

```bash
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo ufw status
```

> **Expected result:** `ufw status` shows `Status: active` with rules for `OpenSSH`, `80/tcp`, and `443/tcp` only. Do **not** open port `8000` or `5432`.

> **Docker & UFW note:** Docker manipulates `iptables` directly and can bypass `ufw` for containers bound to `0.0.0.0`. In Step 5 we set `HERALD_PORT=127.0.0.1:8000` so `web` listens strictly on localhost.

---

## 3. Install Docker Engine and Compose

Install Docker from Docker's official repository:

```bash
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] \
  https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker "$USER"
```

Log out and back in (or run `newgrp docker`) so your group membership takes effect, then verify:

```bash
docker --version
docker compose version
```

> **Expected result:** Docker 25+ and Docker Compose v2.24+.

---

## 4. Download Herald 2

Clone Herald into `/opt/herald`:

```bash
sudo mkdir -p /opt/herald
sudo chown "$USER:$USER" /opt/herald
git clone <REPO_URL> /opt/herald
cd /opt/herald
```

If Herald 2 is still on the `rebuild` branch prior to cut-over:

```bash
git checkout rebuild
```

### Private repositories (optional)

Create a dedicated read-only SSH deploy key on the server and add the public key to your repository's **Deploy Keys** (read-only):

```bash
ssh-keygen -t ed25519 -f ~/.ssh/herald_deploy -N "" -C "herald-server-deploy"
cat ~/.ssh/herald_deploy.pub
```

Add an SSH config entry in `~/.ssh/config`:

```text
Host github.com
  IdentityFile ~/.ssh/herald_deploy
  IdentitiesOnly yes
```

---

## 5. Create `.env` for production

Copy `.env.example` and lock down file permissions immediately (it holds secrets):

```bash
cd /opt/herald
cp .env.example .env
chmod 600 .env
```

Generate cryptographic secrets:

```bash
DJANGO_KEY=$(openssl rand -hex 32)
DB_PASS=$(openssl rand -hex 24)
ADMIN_PASS=$(openssl rand -hex 16)
# Generate a valid 32-byte urlsafe base64 Fernet key using OpenSSL:
FERNET_KEY=$(openssl rand 32 | openssl base64 -A | tr '+/' '-_')

echo "Temporary Superadmin password (save this now): $ADMIN_PASS"
```

Now write a clean **production** `.env` (removing `COMPOSE_PROFILES=dev` and `HERALD_SMTP_*` Mailpit settings so Mailpit never runs in production):

```bash
cat > /opt/herald/.env <<EOF
# --- Core secrets (back up securely with your DB dumps!) ---
DJANGO_SECRET_KEY=${DJANGO_KEY}
POSTGRES_PASSWORD=${DB_PASS}
HERALD_ENCRYPTION_KEY=${FERNET_KEY}

# --- Initial Superadmin (used once on first start while no Superadmin exists) ---
SUPERADMIN_EMAIL=<SUPERADMIN_EMAIL>
SUPERADMIN_PASSWORD=${ADMIN_PASS}

# --- Host, URL & TLS behind Nginx ---
HERALD_PORT=127.0.0.1:8000
HERALD_SITE_URL=https://<HERALD_HOST>
DJANGO_ALLOWED_HOSTS=<HERALD_HOST>
DJANGO_CSRF_TRUSTED_ORIGINS=https://<HERALD_HOST>
HERALD_TRUST_X_REAL_IP=1
DJANGO_SECURE_PROXY_SSL_HEADER=1
DJANGO_SESSION_COOKIE_SECURE=1
DJANGO_CSRF_COOKIE_SECURE=1
DJANGO_SECURE_SSL_REDIRECT=1
DJANGO_SECURE_HSTS_SECONDS=3600

# --- Behaviour & limits ---
HERALD_TIME_ZONE=<TIME_ZONE>
HERALD_MAX_UPLOAD_MB=200
HERALD_WEBHOOK_ALLOW_HTTP=0

# --- Container memory limits (adjust for larger hosts) ---
DB_MEMORY=1g
WEB_MEMORY=512m
WORKER_MEMORY=512m

# --- Optional: OpenID Connect SSO (leave empty to disable) ---
HERALD_OIDC_CLIENT_ID=
HERALD_OIDC_CLIENT_SECRET=
HERALD_OIDC_AUTHORIZATION_ENDPOINT=
HERALD_OIDC_TOKEN_ENDPOINT=
HERALD_OIDC_USERINFO_ENDPOINT=
HERALD_OIDC_JWKS_ENDPOINT=
HERALD_OIDC_SIGN_ALGO=RS256
HERALD_OIDC_PROVIDER_NAME=company sign-in
HERALD_OIDC_CREATE_USERS=0

# --- Optional: OAuth2 client credentials for API v1 (leave empty to disable) ---
HERALD_OAUTH_ISSUER=
HERALD_OAUTH_JWKS_URL=
HERALD_OAUTH_AUDIENCE=
HERALD_OAUTH_ALGORITHMS=RS256
HERALD_OAUTH_CLIENT_ID_CLAIMS=azp,client_id,appid
EOF
chmod 600 /opt/herald/.env
```

> **Important:**
> - **Back up `.env` immediately** to a secure vault. Losing `HERALD_ENCRYPTION_KEY` makes stored SMTP passwords and webhook signing secrets unreadable.
> - `POSTGRES_PASSWORD` initializes PostgreSQL only on first container creation. Do not change it later without changing the password inside PostgreSQL too.
> - After you sign in and change the Superadmin password, you can blank out `SUPERADMIN_PASSWORD=` in `.env`.

---

## 6. Build and start Herald

```bash
cd /opt/herald
docker compose up -d --build
```

Docker Compose will:
1. Start `db` (PostgreSQL 16) and wait until `pg_isready` passes.
2. Start `web`, whose entrypoint runs `manage.py migrate --noinput` and `manage.py bootstrap` (creating `SiteSettings` and the first Superadmin), then launches Gunicorn on port 8000.
3. Wait until `web`'s `/healthz` health check passes, then start `worker` (`manage.py procrastinate worker`) with `HERALD_RUN_MIGRATIONS=0` so migrations never race.

Verify all three containers are running and healthy:

```bash
docker compose ps
curl -s http://127.0.0.1:8000/healthz
```

> **Expected result:**
> - `db`, `web`, and `worker` are `Up` (`healthy` for `db` and `web`). `mailpit` is **not** running.
> - `curl` returns `{"status": "ok", "database": "ok"}`.

---

## 7. Configure HTTPS with Nginx

Place your certificate chain and private key on the server:

```bash
sudo mkdir -p /etc/nginx/ssl
# Copy your cert and key into place, then lock permissions:
sudo chmod 644 /etc/nginx/ssl/herald.crt
sudo chmod 600 /etc/nginx/ssl/herald.key
```

Create `/etc/nginx/sites-available/herald`:

```nginx
# Redirect all HTTP traffic to HTTPS
server {
    listen 80;
    listen [::]:80;
    server_name <HERALD_HOST>;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name <HERALD_HOST>;

    ssl_certificate     /etc/nginx/ssl/herald.crt;
    ssl_certificate_key /etc/nginx/ssl/herald.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    ssl_session_timeout 1d;
    ssl_session_cache   shared:HeraldSSL:10m;

    # Slightly above HERALD_MAX_UPLOAD_MB (200 MB) to allow multipart form overhead
    client_max_body_size 210M;

    # Keep Nginx timeouts aligned with Gunicorn (--timeout 120) and large streaming CSV exports
    proxy_connect_timeout 10s;
    proxy_send_timeout    180s;
    proxy_read_timeout    180s;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;

        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # Do not buffer streaming CSV exports
        proxy_buffering off;
    }
}
```

Enable the site, remove the default site, test, and reload Nginx:

```bash
sudo ln -sf /etc/nginx/sites-available/herald /etc/nginx/sites-enabled/herald
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl reload nginx
```

Verify over HTTPS:

```bash
curl -sS https://<HERALD_HOST>/healthz
```

> **Expected result:** `{"status": "ok", "database": "ok"}` with valid TLS.

Once HTTPS works reliably for all users, raise `DJANGO_SECURE_HSTS_SECONDS=31536000` (1 year) in `.env` and restart `web`:

```bash
docker compose up -d web
```

---

## 8. First sign-in and initial setup

1. Open `https://<HERALD_HOST>` in a browser.
2. Sign in with `<SUPERADMIN_EMAIL>` and the temporary `SUPERADMIN_PASSWORD` from Step 5.
3. Herald immediately redirects you to **Change password**. Choose a strong password (minimum 12 characters, not common or all-numeric).
4. Configure email under **Settings > Email**: enter SMTP host, port, security mode, optional credentials, sender address, rate limit, attachment cap, and optional global copy list (**Copy every notification to**), then click **Send a test email**.
5. Review **Settings > Findings policy** (server SLO days per severity, Not seen days, follow-up overdue days, and whether application teams see handed-over findings).
6. Add at least one additional **Administrator** under **Settings > Users** so four-eyes approval works for false positives.
7. Upload your initial data under **Imports** in this recommended order:
   1. **CMDB servers** (registers servers and App IDs)
   2. **Qualys server findings** (matches hosts against CMDB servers)
   3. **Salus cloud findings** (registers cloud accounts, App IDs, and pre-fills contacts)

See [Administrator guide — First steps on a new Herald](admin-guide.md#first-steps-on-a-new-herald) for full details.

---

## 9. Set up automated daily backups

Create a backup directory and a daily backup script that keeps the newest 14 compressed dumps:

```bash
sudo mkdir -p /var/backups/herald
sudo chmod 700 /var/backups/herald
```

Create `/usr/local/bin/herald-backup.sh`:

```bash
#!/bin/bash
set -euo pipefail

BACKUP_DIR="/var/backups/herald"
HERALD_DIR="/opt/herald"
STAMP=$(date -u +%Y-%m-%d_%H%M%S)
DUMP_FILE="${BACKUP_DIR}/herald-${STAMP}.dump"

cd "${HERALD_DIR}"
docker compose exec -T db pg_dump -U "${POSTGRES_USER:-herald}" -Fc "${POSTGRES_DB:-herald}" > "${DUMP_FILE}"
chmod 600 "${DUMP_FILE}"

# Keep the 14 newest dumps
ls -1t "${BACKUP_DIR}"/herald-*.dump | tail -n +15 | xargs -r rm -f
```

Make it executable, test it once, and schedule it at 01:30 daily via root cron:

```bash
sudo chmod 700 /usr/local/bin/herald-backup.sh
sudo /usr/local/bin/herald-backup.sh
ls -lh /var/backups/herald/
```

Add to root's crontab (`sudo crontab -e`):

```cron
30 1 * * * /usr/local/bin/herald-backup.sh >> /var/log/herald-backup.log 2>&1
```

> **Off-host copy:** Ship `/var/backups/herald/` and a secure encrypted copy of `/opt/herald/.env` to external storage (NFS, S3, or your enterprise backup agent).

---

## 10. Installing on a restricted network

If the production server cannot reach Docker Hub, PyPI, or GitHub, build and export the images on an internet-connected build host with the **same CPU architecture** (e.g. `linux/amd64`):

### On the connected build host

```bash
git clone <REPO_URL> herald && cd herald
git checkout rebuild

# Build the Herald app image and pull PostgreSQL 16
docker build -t herald-app:release .
docker pull postgres:16-alpine

# Export both images into one compressed archive
docker save herald-app:release postgres:16-alpine | gzip > herald-images.tar.gz

# Package the repository (without .git or .env)
git archive --format=tar.gz -o herald-src.tar.gz HEAD
```

Transfer `herald-images.tar.gz` and `herald-src.tar.gz` to the production server.

### On the restricted production server

```bash
sudo mkdir -p /opt/herald && sudo chown "$USER:$USER" /opt/herald
tar -xzf herald-src.tar.gz -C /opt/herald
gunzip -c herald-images.tar.gz | docker load

# Tag the image to match COMPOSE_PROJECT_NAME (default "herald")
docker tag herald-app:release herald-app
```

Create `/opt/herald/.env` as in Step 5, then start **without** `--build`:

```bash
cd /opt/herald
docker compose up -d --no-build
```

Because Herald 2 bundles Bootstrap, Bootstrap Icons, and htmx inside the image, **no internet access is needed at runtime either**.

---

## 11. Cut-over from Herald 1 (`legacy-final`)

Herald 2 uses a completely redesigned schema (normalized `Vulnerability`, Procrastinate tables, `apps.*` labels, no MFS12). **It starts with a fresh PostgreSQL database rather than migrating Herald 1's schema in place.**

Recommended cut-over procedure:

1. **Archive Herald 1:** Take a final `pg_dump` of Herald 1 and save its `.env` and any exported lists (contacts, resolver teams, routing rules, active false positives) for reference.
2. **Deploy Herald 2 on a staging/test host** (or a fresh Docker Compose project name, e.g. `COMPOSE_PROJECT_NAME=herald2`, on a separate port).
3. **Bootstrap Herald 2:** Configure SMTP, Findings Policy, Users, Resolver Teams, Routing Rules, Service Accounts, and Webhooks.
4. **Load current reports:** Upload the latest CMDB, Qualys, and Salus files; verify counts, ownership gaps, and routing rules against Herald 1.
5. **Re-record any active false positives / risk acceptances** (with their existing RITMs/evidence and review dates) and verify API v1 endpoints with any consuming team (e.g. EoL app).
6. **Switch DNS / Nginx upstream** to Herald 2 and retire the Herald 1 containers while keeping the `legacy-final` git tag and final Herald 1 backup archived for audit retention.
