# 3. Manual installation

This guide takes you from a blank **Ubuntu 24.04 LTS** server to a working Herald with HTTPS. Every step was run on a
clean Ubuntu 24.04 machine, except where marked **Not tested in the clean install**. The test used real Nginx with a
self-signed certificate and a test mail server in place of your own certificate and SMTP relay.

**Time needed:** about 30 to 45 minutes, once you have everything in the [requirements checklist](02-requirements.md#29-pre-installation-checklist).

## 3.1 What you'll build

```mermaid
flowchart LR
    U[Users] -->|HTTPS 443| N[Nginx]
    N -->|127.0.0.1:8000| W[Herald web]
    W --> D[(PostgreSQL)]
    K[Herald worker] --> D
    W --> S[Your SMTP relay]
    K --> S
```

### Steps at a glance

1. Prepare the server
2. Install Docker
3. Download Herald
4. Create the configuration
5. Build and start Herald
6. Check that it's running
7. Set up HTTPS with Nginx
8. Sign in for the first time
9. Configure email
10. Create users
11. Load data
12. Set up backups
13. Final checks

### Values you'll need

Have these ready. **Don't paste real passwords into tickets or chat.**

| Value | Example |
|---|---|
| `<HERALD_SERVER>` | `herald.company.com` |
| `<ADMIN_EMAIL>` | `herald-admin@company.com` |
| `<SMTP_HOST>` | `smtp.company.com` |
| `<SMTP_PORT>` | `587` |
| `<SMTP_SECURITY>` | `starttls`, `ssl`, or `none` |
| `<SMTP_SENDER>` | `Herald <herald@company.com>` |

## 3.2 Step 1: Prepare the server

Sign in over SSH with an account that has `sudo`, then update the system and install the basic tools.

```bash
sudo apt-get update
```

```bash
sudo apt-get -y upgrade
```

```bash
sudo apt-get install -y ca-certificates curl git openssl nginx
```

If the upgrade installs a new kernel, restart before continuing:

```bash
sudo reboot
```

**Expected result:** `git --version` and `nginx -v` both print a version.

### Firewall

**Not tested in the clean install.** Skip this if your network team manages the firewall elsewhere. Replace
`<ADMIN_NETWORK>` with the range administrators connect from, such as `10.0.5.0/24`.

```bash
sudo ufw allow from <ADMIN_NETWORK> to any port 22 proto tcp
```

```bash
sudo ufw allow 80/tcp
```

```bash
sudo ufw allow 443/tcp
```

```bash
sudo ufw enable
```

> **Check the SSH rule first.** A wrong rule can lock you out of the server.

## 3.3 Step 2: Install Docker

Add Docker's official package source:

```bash
sudo install -m 0755 -d /etc/apt/keyrings
```

```bash
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
```

```bash
sudo chmod a+r /etc/apt/keyrings/docker.asc
```

```bash
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
```

Install Docker:

```bash
sudo apt-get update
```

```bash
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

Start Docker now and on every boot:

```bash
sudo systemctl enable --now docker
```

Confirm it works:

```bash
sudo docker --version
```

```bash
sudo docker compose version
```

**Expected result:** both commands print a version. The clean-install test used Docker 29.10 and Compose 5.8.

<a id="34-step-3-download-herald"></a>

## 3.4 Step 3: Download Herald

```bash
sudo git clone https://github.com/budie47/herald.git /opt/herald
```

```bash
cd /opt/herald
```

**Expected result:** `ls` shows `docker-compose.yml`, `Dockerfile`, `manage.py`, and the app folders.

### If the repository is private

Use a **read-only deploy key**, so the server can pull code but can't change it.

1. Create a key on the server:

   ```bash
   sudo ssh-keygen -t ed25519 -f /root/.ssh/herald_deploy -N "" -C "herald-server"
   ```

2. Show the **public** key:

   ```bash
   sudo cat /root/.ssh/herald_deploy.pub
   ```

3. In GitHub, open the repository's **Settings > Deploy keys > Add deploy key**, paste it, and leave **Allow write
   access** unticked.

4. Clone over SSH:

   ```bash
   sudo GIT_SSH_COMMAND="ssh -i /root/.ssh/herald_deploy" git clone git@github.com:budie47/herald.git /opt/herald
   ```

5. Make future pulls use the key:

   ```bash
   sudo git -C /opt/herald config core.sshCommand "ssh -i /root/.ssh/herald_deploy"
   ```

**Not tested in the clean install**, because the repository was public at the time.

## 3.5 Step 4: Create the configuration

Herald reads its settings from `/opt/herald/.env`. This block generates strong secrets for you.

**Edit the six values at the top**, then paste the whole block into the terminal:

```bash
HERALD_HOST="<HERALD_SERVER>"
HERALD_ADMIN_EMAIL="<ADMIN_EMAIL>"
SMTP_HOST="<SMTP_HOST>"
SMTP_PORT="<SMTP_PORT>"
SMTP_SECURITY="<SMTP_SECURITY>"
SMTP_SENDER="<SMTP_SENDER>"

sudo tee /opt/herald/.env >/dev/null <<EOF
DJANGO_SECRET_KEY=$(openssl rand -hex 48)
DJANGO_DEBUG=0
DJANGO_ALLOWED_HOSTS=${HERALD_HOST},localhost,127.0.0.1
DJANGO_CSRF_TRUSTED_ORIGINS=https://${HERALD_HOST}
HERALD_SITE_URL=https://${HERALD_HOST}
HERALD_PORT=127.0.0.1:8000

DJANGO_SECURE_PROXY_SSL_HEADER=1
DJANGO_SESSION_COOKIE_SECURE=1
DJANGO_CSRF_COOKIE_SECURE=1
DJANGO_SECURE_SSL_REDIRECT=1
DJANGO_SECURE_HSTS_SECONDS=3600

POSTGRES_DB=herald
POSTGRES_USER=herald
POSTGRES_PASSWORD=$(openssl rand -hex 24)

SUPERADMIN_EMAIL=${HERALD_ADMIN_EMAIL}
SUPERADMIN_PASSWORD=$(openssl rand -hex 16)

HERALD_SMTP_HOST=${SMTP_HOST}
HERALD_SMTP_PORT=${SMTP_PORT}
HERALD_SMTP_SECURITY=${SMTP_SECURITY}
HERALD_SMTP_SENDER="${SMTP_SENDER}"
EOF
```

Then restrict who can read it:

```bash
sudo chmod 600 /opt/herald/.env
```

**Expected result:** this shows only the setting names, with values hidden:

```bash
sudo sed -E 's/=.*/=<set>/' /opt/herald/.env
```

### What each setting does

| Setting | Purpose |
|---|---|
| `DJANGO_SECRET_KEY` | **Required.** Signs security tokens and encrypts the SMTP password. Herald refuses to start with a missing or published value. **Don't change it casually** |
| `DJANGO_DEBUG` | Must be `0` in production |
| `DJANGO_ALLOWED_HOSTS` | Names Herald answers to. A missing name causes "Bad Request (400)" |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | Must exactly match the browser address, including `https://`. A mismatch causes "403 Forbidden" at sign-in |
| `HERALD_SITE_URL` | Used for links in emails |
| `HERALD_PORT` | `127.0.0.1:8000` makes Herald reachable only through Nginx |
| `DJANGO_SECURE_PROXY_SSL_HEADER` | Trusts Nginx to report that the visitor used HTTPS |
| `DJANGO_SESSION_COOKIE_SECURE`, `DJANGO_CSRF_COOKIE_SECURE` | Send sign-in cookies over HTTPS only |
| `DJANGO_SECURE_SSL_REDIRECT` | Redirects any plain HTTP request to HTTPS. Needs the proxy setting above |
| `DJANGO_SECURE_HSTS_SECONDS` | How long browsers must use HTTPS for this site. Starts at one hour |
| `POSTGRES_*` | Database name, user, and password. `POSTGRES_PASSWORD` is **required** |
| `SUPERADMIN_*` | Creates the first account, once only |
| `HERALD_SMTP_*` | Initial email settings. After first start, change them in **Settings > Email** |

> **Back up `.env` safely.** If you lose `DJANGO_SECRET_KEY`, you'll need to re-enter the SMTP password. If you lose
> `POSTGRES_PASSWORD`, you can't connect to the existing database without resetting it.
>
> **Avoid `$` in values.** Docker Compose treats `$` as the start of a variable.

## 3.6 Step 5: Build and start Herald

```bash
cd /opt/herald
```

```bash
sudo docker compose up -d --build db web worker
```

The first build downloads images and packages, and takes a few minutes.

> **Always name the services `db web worker`.** Running `docker compose up` alone also starts **Mailpit**, a development
> tool with no password that would capture your emails.

## 3.7 Step 6: Check that it's running

```bash
sudo docker compose ps
```

**Expected result:** `db` is `Up (healthy)`, and `web` and `worker` are `Up`.

```bash
curl -s -o /dev/null -w "%{http_code}\n" -H "Host: localhost" -H "X-Forwarded-Proto: https" http://127.0.0.1:8000/login/
```

**Expected result:** `200`. The extra header stands in for Nginx, which you'll add in the next step. Without it, Herald
correctly answers `301` and redirects to HTTPS.

```bash
sudo docker compose logs worker | grep "worker started"
```

**Expected result:** a line ending in `Herald worker started.`

Confirm Herald isn't exposed directly:

```bash
sudo ss -ltnp | grep ':8000'
```

**Expected result:** the address is `127.0.0.1:8000`. If it shows `0.0.0.0:8000`, fix `HERALD_PORT` in `.env`, then run the
start command again.

<a id="38-step-7-set-up-https-with-nginx"></a>

## 3.8 Step 7: Set up HTTPS with Nginx

> **Just testing?** You can skip this step and use [Testing without Nginx](#317-testing-without-nginx) instead.

### Add your certificate

Copy your certificate and private key to the server, then install them. The certificate file should include the full
chain.

```bash
sudo mkdir -p /etc/nginx/ssl
```

```bash
sudo install -m 644 herald.crt /etc/nginx/ssl/herald.crt
```

```bash
sudo install -m 600 herald.key /etc/nginx/ssl/herald.key
```

**For a test server only**, you can make a self-signed certificate. Browsers will show a warning:

```bash
sudo openssl req -x509 -nodes -newkey rsa:2048 -days 365 -keyout /etc/nginx/ssl/herald.key -out /etc/nginx/ssl/herald.crt -subj "/CN=<HERALD_SERVER>" -addext "subjectAltName=DNS:<HERALD_SERVER>"
```

### Create the shared proxy settings

```bash
sudo tee /etc/nginx/snippets/herald-proxy.conf >/dev/null <<'EOF'
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
EOF
```

### Create the site

```bash
sudo tee /etc/nginx/sites-available/herald >/dev/null <<'EOF'
server {
    listen 80;
    server_name HERALD_HOST;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name HERALD_HOST;

    ssl_certificate     /etc/nginx/ssl/herald.crt;
    ssl_certificate_key /etc/nginx/ssl/herald.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    # Small by default, so nobody can fill the disk through the sign-in page.
    client_max_body_size 1m;
    proxy_read_timeout 300s;
    proxy_send_timeout 300s;

    location / {
        proxy_pass http://127.0.0.1:8000;
        include /etc/nginx/snippets/herald-proxy.conf;
    }

    # Scan uploads: up to 512 MB per file.
    location ~ ^/imports/(\d+/add/)?$ {
        client_max_body_size 512m;
        proxy_pass http://127.0.0.1:8000;
        include /etc/nginx/snippets/herald-proxy.conf;
    }

    # Server scan uploads (MFS12, Qualys): up to 512 MB per file.
    location ~ ^/servers/imports/(\d+/add/)?$ {
        client_max_body_size 512m;
        proxy_pass http://127.0.0.1:8000;
        include /etc/nginx/snippets/herald-proxy.conf;
    }

    # CMDB report uploads: up to 100 MB per file.
    location = /servers/cmdb/ {
        client_max_body_size 105m;
        proxy_pass http://127.0.0.1:8000;
        include /etc/nginx/snippets/herald-proxy.conf;
    }

    # Contact uploads: up to 10 MB per file.
    location = /applications/contacts/ {
        client_max_body_size 12m;
        proxy_pass http://127.0.0.1:8000;
        include /etc/nginx/snippets/herald-proxy.conf;
    }

    # False positive evidence: up to 5 files of 10 MB each.
    location = /false-positives/new/ {
        client_max_body_size 55m;
        proxy_pass http://127.0.0.1:8000;
        include /etc/nginx/snippets/herald-proxy.conf;
    }
}
EOF
```

Put in your server name:

```bash
sudo sed -i "s/HERALD_HOST/<HERALD_SERVER>/g" /etc/nginx/sites-available/herald
```

Turn on the site:

```bash
sudo ln -sf /etc/nginx/sites-available/herald /etc/nginx/sites-enabled/herald
```

```bash
sudo rm -f /etc/nginx/sites-enabled/default
```

```bash
sudo nginx -t
```

**Expected result:** `syntax is ok` and `test is successful`.

```bash
sudo systemctl reload nginx
```

Check it:

```bash
curl -I https://<HERALD_SERVER>/login/
```

**Expected result:** `HTTP/2 200` with one `strict-transport-security` header. For a self-signed certificate, add `-k`.

### Why these settings matter

| Setting | Why |
|---|---|
| Port 80 redirect | Moves everyone to HTTPS |
| `X-Forwarded-Proto $scheme` | Tells Herald the real protocol. Nginx overwrites any value sent by the visitor |
| `client_max_body_size 1m` | Stops anonymous large uploads, as in [finding S4](07-code-review.md#finding-s4) |
| Larger upload paths | Allow real data uploads: scans, CMDB reports, contacts and false positive evidence |
| `proxy_read_timeout 300s` | Prevents timeouts while a large email is built |

Herald itself now adds the HTTPS-only cookie flags and the `Strict-Transport-Security` header, so they aren't repeated in
Nginx.

### Lengthen HSTS once HTTPS works

HSTS makes browsers remember to use HTTPS. It starts at one hour so a mistake is easy to recover from. After you've
confirmed sign-in works over HTTPS, raise it to one year:

```bash
sudo sed -i 's/^DJANGO_SECURE_HSTS_SECONDS=.*/DJANGO_SECURE_HSTS_SECONDS=31536000/' /opt/herald/.env
```

```bash
sudo docker compose up -d web worker
```

Leave `DJANGO_SECURE_HSTS_INCLUDE_SUBDOMAINS` and `DJANGO_SECURE_HSTS_PRELOAD` off unless **every** subdomain of your
domain uses HTTPS. While they're off, `manage.py check --deploy` shows warnings `W005` and `W021`, which is expected.

### If you can't use HTTPS yet

For a short private test, you can skip Nginx and open Herald directly on port 8000. See
[Testing without Nginx](#317-testing-without-nginx).

## 3.9 Step 8: Sign in for the first time

Show the temporary password:

```bash
sudo grep '^SUPERADMIN_PASSWORD=' /opt/herald/.env
```

1. Open `https://<HERALD_SERVER>` in a browser.
2. Sign in with `<ADMIN_EMAIL>` and that temporary password.
3. Herald requires you to choose a new password. Use a long, unique one and store it in your password manager.

**Expected result:** the Herald dashboard opens with no data.

Once you've signed in, the value in `.env` is no longer used. Clear it so it isn't left on disk:

```bash
sudo sed -i "s/^SUPERADMIN_PASSWORD=.*/SUPERADMIN_PASSWORD=/" /opt/herald/.env
```

## 3.10 Step 9: Configure email

1. Go to **Settings > Email Setting**. The status card at the top shows whether email is set up and where it's sent.
2. Check the SMTP server, port, security, username, sender, and largest attachment size. Choosing a **Security**
   option fills in its usual port.
3. Enter the SMTP password if your relay needs one. It's stored encrypted and is never shown again.
4. Check **Emails per minute** suits your relay's rate limit.
5. Click **Save changes** in the bar at the bottom of the page.
6. In the status card, enter your own address under **Send a test email** and click **Send test**. The test uses the
   saved settings, so save first.

**Expected result:** a green message appears, and the email reaches your inbox.

The **worker** sends every notification, so emails only go out while it's running.

Set **Largest email attachment** below your relay's limit. Herald zips larger files, and links to a signed-in download
when the file is still too large.

## 3.11 Step 10: Create users

Only the Superadmin can create users.

1. Go to **Settings > Users** and click **Add user**.
2. Enter their email and name, and pick a role card.
3. Type a temporary password, or click **Generate** for a random one.
4. Click **Create user**, then share the temporary password through a secure channel. They must change it at first
   sign-in.

See [Roles and permissions](06-user-guide.md#62-roles-and-permissions) to choose the right role. **Settings > Roles**
shows the same permissions as a table.

**Create at least two Administrators** (or one besides the Superadmin). False positive and risk acceptance requests
need someone other than the requester to approve them. See [11.2](11-false-positives.md#112-who-can-do-what).

## 3.12 Step 11: Load data

Before loading real data, read [Upload rules](06-user-guide.md#upload-rules). Then:

1. Upload scan batches under **Cloud Accounts > Upload Data**.
2. Assign unassigned accounts under **Cloud Accounts > Needs assignment**.
3. Load contacts under **Applications > Import contacts**.
4. Optionally, set up **Resolver teams** and their routing rules for vulnerabilities fixed by teams other than the
   application team. See [10. Resolver teams](10-resolver-teams.md).
5. Decide **Settings > General > Show handed-over vulnerabilities to application teams**.

For server vulnerabilities, upload the CMDB report first. See [9.3](09-servers.md#93-monthly-upload-the-cmdb-report).

To try Herald first, generate fake files:

```bash
cd /opt/herald
```

```bash
sudo docker compose exec web python manage.py sample_data --out /tmp/sample
```

```bash
sudo docker compose cp web:/tmp/sample ./sample
```

Delete the `sample` folder once you've finished.

> **Don't load sample data into production.** The contacts in it use fake addresses.

## 3.13 Step 12: Set up backups

Create the backup script:

```bash
sudo tee /usr/local/sbin/herald-backup >/dev/null <<'SCRIPT'
#!/bin/bash
# Daily Herald backup. Keeps the newest 14 backups.
set -euo pipefail
umask 077
BACKUP_ROOT=/var/backups/herald
KEEP=14
STAMP=$(date +%Y%m%d-%H%M%S)
DIR="$BACKUP_ROOT/$STAMP.partial"
mkdir -p "$DIR"
cd /opt/herald
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' </dev/null > "$DIR/herald.dump"
docker compose exec -T db pg_restore --list < "$DIR/herald.dump" > /dev/null
cp .env "$DIR/env.backup"
git rev-parse HEAD > "$DIR/commit.txt"
(cd "$DIR" && sha256sum herald.dump env.backup commit.txt > SHA256SUMS)
mv "$DIR" "$BACKUP_ROOT/$STAMP"
ls -1dt "$BACKUP_ROOT"/20*/ | grep -v partial | tail -n +$((KEEP + 1)) | xargs -r rm -rf
echo "Herald backup complete: $BACKUP_ROOT/$STAMP"
SCRIPT
```

```bash
sudo chmod 700 /usr/local/sbin/herald-backup
```

```bash
sudo install -d -m 700 /var/backups/herald
```

Run it once:

```bash
sudo /usr/local/sbin/herald-backup
```

**Expected result:** `Herald backup complete: /var/backups/herald/...`

Schedule it for 01:00 every day:

```bash
echo '0 1 * * * root /usr/local/sbin/herald-backup >> /var/log/herald-backup.log 2>&1' | sudo tee /etc/cron.d/herald-backup
```

> **Copy backups off this server.** A backup on the same disk won't survive a disk failure. The backup contains your
> `.env` secrets, so store it somewhere encrypted with restricted access.

Learn how to restore in [Operations](04-operations.md#restore).

## 3.14 Step 13: Final checks

- [ ] `https://<HERALD_SERVER>` opens with a valid certificate
- [ ] `http://<HERALD_SERVER>` redirects to HTTPS
- [ ] HSTS raised to one year after confirming HTTPS works
- [ ] Superadmin signed in and changed the temporary password
- [ ] `sudo docker compose ps` shows `db`, `web`, and `worker` running, with **no `mailpit`**
- [ ] Port 8000 is bound to `127.0.0.1` only
- [ ] A test email arrived
- [ ] At least two people can approve false positives (Administrators or the Superadmin)
- [ ] A backup ran and is copied off the server
- [ ] A restore has been tested
- [ ] [What to fix first](07-code-review.md#2-what-to-fix-first) has an owner and a plan

## 3.15 Common installation problems

| Symptom | Likely cause | Fix |
|---|---|---|
| `Set POSTGRES_PASSWORD in .env` or `Set DJANGO_SECRET_KEY in .env` | A required value is missing | Create `.env` as in Step 4 |
| Web exits with `DJANGO_SECRET_KEY is missing or still a published placeholder` | The key is empty or an example value | Generate one with `openssl rand -hex 48` |
| `DJANGO_SECURE_SSL_REDIRECT needs DJANGO_SECURE_PROXY_SSL_HEADER=1` | Redirect is on without the proxy setting | Set `DJANGO_SECURE_PROXY_SSL_HEADER=1` |
| **Too many redirects** in the browser | Nginx isn't sending `X-Forwarded-Proto` | Check `herald-proxy.conf` is included |
| **Bad Request (400)** | Server name isn't in `DJANGO_ALLOWED_HOSTS` | Add it, then run `sudo docker compose up -d web worker` |
| **403 Forbidden** at sign-in | `DJANGO_CSRF_TRUSTED_ORIGINS` doesn't match the browser address | Set it to `https://<HERALD_SERVER>`, then restart as above |
| **502 Bad Gateway** | Web isn't running or is still starting | `sudo docker compose ps`, then `sudo docker compose logs web` |
| **413 Request Entity Too Large** | File is over the limit for that page | Check the Nginx upload locations |
| `syntax error near unexpected token 'newline'` | A placeholder such as `<HERALD_SERVER>` was left in the command | Replace the whole placeholder, **including the angle brackets** |
| `curl: no URL specified` | A long command was split over two lines when copied from the PDF | Copy from the Markdown file, or join it onto one line |
| Pages have no styling | Browser can't reach `cdn.jsdelivr.net` | Allow it, or see the restricted network section below |
| `permission denied ... docker.sock` | Command run without `sudo` | Use `sudo` |
| Port 8000 already in use | Another program uses it | Set `HERALD_PORT=127.0.0.1:8010`, and update both `proxy_pass` lines |
| Database password error after editing `.env` | PostgreSQL keeps its first password | Restore the old value, or change it inside PostgreSQL too |
| Test email fails | Relay, port, security, or sender is wrong | Read the error shown, and check the relay allows this server's IP |

More help is in [Troubleshooting](04-operations.md#48-troubleshooting).

<a id="316-installing-on-a-restricted-network"></a>

## 3.16 Installing on a restricted network

Use this when the Herald server can't reach Docker Hub, PyPI, or GitHub. You'll prepare Herald on a connected machine
and move it across. The image steps below were tested.

### On a connected machine

Use the same CPU architecture as the server, normally `amd64`.

```bash
git clone https://github.com/budie47/herald.git herald
```

```bash
cd herald
```

```bash
docker compose build web worker
```

```bash
docker pull postgres:16-alpine
```

```bash
docker save herald-web:latest herald-worker:latest postgres:16-alpine | gzip > herald-images.tar.gz
```

```bash
tar --exclude=.git -czf herald-source.tar.gz .
```

Move `herald-images.tar.gz` (about 170 MB) and `herald-source.tar.gz` to the server through your approved transfer
process. Install Docker from your internal package mirror, or use Docker's offline `.deb` packages.

> **The folder must be named `herald`.** Docker Compose uses it to name the images `herald-web` and `herald-worker`.

### On the Herald server

```bash
sudo mkdir -p /opt/herald
```

```bash
sudo tar -xzf herald-source.tar.gz -C /opt/herald
```

```bash
gunzip -c herald-images.tar.gz | sudo docker load
```

Create `.env` as in [Step 4](#35-step-4-create-the-configuration), then start without building:

```bash
cd /opt/herald
```

```bash
sudo docker compose up -d --no-build db web worker
```

Continue from [Step 6](#37-step-6-check-that-its-running). The backup script records a Git commit, so on a server with no
`.git` folder, change the `git rev-parse` line to write your release version instead.

### Page styling without internet

Herald's pages load Bootstrap from `cdn.jsdelivr.net`. If browsers can't reach it, either allow that one address or make
the small code change in [finding S10](07-code-review.md#finding-s10) to serve those files from Herald.

<a id="317-testing-without-nginx"></a>

## 3.17 Testing without Nginx

Use this for a **short test only**. Herald is published directly on port 8000 over plain HTTP, with no Nginx.

```mermaid
flowchart LR
    U[Test users] -->|HTTP 8000| W[Herald web]
    W --> D[(PostgreSQL)]
    K[Herald worker] --> D
```

> **What you give up**
>
> - **Passwords travel unencrypted.** Use test accounts and fake data only.
> - **Anyone who can reach port 8000 can upload very large files without signing in.** Herald saves each upload
>   temporarily before rejecting it, so enough of them could fill the disk. Nginx is what blocks this, as described in
>   [finding S4](07-code-review.md#finding-s4).
> - **The server firewall may not protect port 8000,** because Docker can bypass `ufw` for published ports. Restrict
>   the port on your network firewall to your test machines.

### Step 1: Set the server's address

Use the server's IP address or DNS name. **Don't use angle brackets** in this command:

```bash
SERVER=192.168.1.50
```

Run the next commands in the same terminal, so they can use `$SERVER`.

### Step 2: Switch the configuration to direct HTTP

This changes nine settings in `/opt/herald/.env`. It works on a `.env` created by
[Step 4](#35-step-4-create-the-configuration):

```bash
sudo sed -i -e "s|^HERALD_PORT=.*|HERALD_PORT=8000|" -e "s|^DJANGO_ALLOWED_HOSTS=.*|DJANGO_ALLOWED_HOSTS=${SERVER},localhost,127.0.0.1|" -e "s|^DJANGO_CSRF_TRUSTED_ORIGINS=.*|DJANGO_CSRF_TRUSTED_ORIGINS=http://${SERVER}:8000|" -e "s|^HERALD_SITE_URL=.*|HERALD_SITE_URL=http://${SERVER}:8000|" -e "s|^DJANGO_SECURE_PROXY_SSL_HEADER=.*|DJANGO_SECURE_PROXY_SSL_HEADER=0|" -e "s|^DJANGO_SESSION_COOKIE_SECURE=.*|DJANGO_SESSION_COOKIE_SECURE=0|" -e "s|^DJANGO_CSRF_COOKIE_SECURE=.*|DJANGO_CSRF_COOKIE_SECURE=0|" -e "s|^DJANGO_SECURE_SSL_REDIRECT=.*|DJANGO_SECURE_SSL_REDIRECT=0|" -e "s|^DJANGO_SECURE_HSTS_SECONDS=.*|DJANGO_SECURE_HSTS_SECONDS=0|" /opt/herald/.env
```

Check the result. This shows only the changed settings, with no secrets:

```bash
sudo grep -E '^(HERALD_PORT|HERALD_SITE_URL|DJANGO_ALLOWED_HOSTS|DJANGO_CSRF_TRUSTED_ORIGINS|DJANGO_SECURE_[A-Z_]+|DJANGO_[A-Z]+_COOKIE_SECURE)=' /opt/herald/.env
```

**Expected result:** `HERALD_PORT=8000`, three `http://` or server-name values, and every `SECURE` setting at `0`.

| Setting | Test value | Why |
|---|---|---|
| `HERALD_PORT` | `8000` | Publishes Herald on every network interface |
| `DJANGO_ALLOWED_HOSTS` | Your server's address | Herald only answers to listed names |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | `http://` address with `:8000` | Must match the browser address exactly, or sign-in fails with 403 |
| `HERALD_SITE_URL` | `http://` address with `:8000` | Used for links in emails |
| HTTPS and cookie settings | `0` | Secure-only cookies can't work over HTTP, so sign-in would fail |

### Step 3: Restart Herald

```bash
cd /opt/herald
```

```bash
sudo docker compose up -d db web worker
```

### Step 4: Check it

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://$SERVER:8000/login/
```

**Expected result:** `200`. Then open `http://` followed by your server's address and `:8000` in a browser, such as
`http://192.168.1.50:8000`, and continue from [Step 8](#39-step-8-sign-in-for-the-first-time).

### If Nginx is already installed

Turn it off, so it doesn't keep ports 80 and 443:

```bash
sudo systemctl disable --now nginx
```

### If the browser keeps switching to HTTPS

It remembered HTTPS from an earlier visit under that name. Use the IP address instead, or wait for the remembered setting
to expire. That's one hour with the guide's starting value.

### Moving to HTTPS later

1. In `.env`, put back the values from [Step 4](#35-step-4-create-the-configuration), including
   `HERALD_PORT=127.0.0.1:8000` and the five HTTPS settings.
2. Follow [Step 7](#38-step-7-set-up-https-with-nginx).
3. If you turned Nginx off, turn it back on with `sudo systemctl enable --now nginx`.
4. Restart Herald with `sudo docker compose up -d db web worker`.
