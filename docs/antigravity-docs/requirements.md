# Requirements

Use this page as a pre-installation checklist. Most deployment delays come from waiting on DNS records, TLS certificates, firewall rules, SMTP relay approval, or identity provider (OIDC/OAuth2) registration — request those first.

---

## 1. Server sizing

| Environment | vCPU | RAM | Disk | Suitable for |
|---|---|---|---|---|
| **Development / Pilot** | 2 vCPU | 2–4 GB | 30 GB SSD | Local testing or pilot up to ~100,000 findings |
| **Minimum production** | 2 vCPU | 4 GB | 100 GB SSD | Up to 6 million findings (slower large imports) |
| **Recommended production** | 4 vCPU | 8 GB | 200 GB SSD | 6 million+ findings with fast imports, room for growth, and host headroom |

### Why storage matters

- **Use SSD/NVMe storage.** Large Salus and Qualys imports write heavily to PostgreSQL (`StagedRow` staging + bulk upserts + index updates). Spinning disks dramatically slow down previews and applies.
- **Database footprint:** Expect roughly 1 GB per million findings (varies with text/JSONB size), plus PostgreSQL WAL and temporary staging space during imports. Keep **at least twice the current database size free** on disk.
- **Evidence files live in PostgreSQL:** False-positive evidence uploads (up to 5 files × 10 MB per request) are stored as binary blobs in `dispositions_evidence` so they are automatically backed up with the database. Factor this in if teams upload many screenshots or archives.
- **Uploaded report files:** Original import files (up to 200 MB each by default) are stored in the Docker `uploads` volume (deleted when discarded; kept when applied).
- **Off-host backups:** Store database dumps and `.env` backups on separate storage from the Herald server.

### Default container memory limits

`docker-compose.yml` caps each container so one runaway job cannot starve the host OS or Nginx. Override these in `.env` on larger hosts:

| Service | Default limit | `.env` variable | Notes |
|---|---|---|---|
| `db` (PostgreSQL 16) | **1 GB** (`shm_size: 256m`) | `DB_MEMORY` | Shared memory is set to 256 MB for parallel/large queries |
| `web` (Gunicorn: 2 workers × 4 threads) | **512 MB** | `WEB_MEMORY` | Serves web UI, API v1, and static files |
| `worker` (Procrastinate) | **512 MB** | `WORKER_MEMORY` | Processes imports, emails, dashboard refreshes, routing, dispositions, webhooks |

Total default container allocation: **2 GB**. On a 4 GB+ host, see [Operations — Tuning for a larger server](operations.md#9-tuning-for-a-larger-server).

---

## 2. Host software

| Software | Version | Purpose |
|---|---|---|
| **Operating system** | **Ubuntu 24.04 LTS** (or 26.04 LTS) | Primary tested Linux host (other Docker-capable Linux distros work; package commands differ) |
| **Docker Engine** | 25 or newer | Runs `db`, `web`, and `worker` containers |
| **Docker Compose plugin** | 2.24 or newer (`docker compose`) | Orchestrates the stack |
| **Nginx** | 1.24 or newer | TLS/HTTPS reverse proxy on the host |
| **Git** | Any current version | Clones and updates the repository |
| **OpenSSL** | Any current version | Generates cryptographic secrets |

Python, PostgreSQL, Gunicorn, and all application libraries run **inside Docker containers** — nothing needs to be installed on the host Python environment.

### Versions inside the containers

| Component | Exact version | Role |
|---|---|---|
| Python | `3.12` (`python:3.12-slim`) | Runtime |
| PostgreSQL | `16` (`postgres:16-alpine`) | Primary database + Procrastinate job queue |
| Django | `5.2.20` (LTS, supported to April 2028) | Web framework |
| Django Ninja | `1.8.0` | REST API v1 + OpenAPI 3.1 generation |
| Procrastinate | `3.12.0` (`procrastinate[django]`) | PostgreSQL-backed background job queue |
| Gunicorn | `27.0.1` | WSGI HTTP server (`gthread`) |
| psycopg | `3.3.10` (`psycopg[binary]`) | PostgreSQL driver |
| WhiteNoise | `6.12.0` | Compressed static asset serving |
| django-axes | `9.1.0` | Login brute-force lockout |
| django-csp | `4.0` | Content Security Policy enforcement |
| cryptography | `51.0.1` | Fernet encryption & HKDF key derivation |
| openpyxl | `3.1.5` | Streaming Excel (`.xlsx`/`.xlsm`) reader |
| mozilla-django-oidc | `5.0.2` | OpenID Connect SSO (PKCE) |
| PyJWT | `2.15.1` (`pyjwt[crypto]`) | OAuth2 JWT + JWKS verification |
| Bootstrap / Icons / htmx | `5.3.9` / `1.13.2` / `2.0.11` | **Vendored locally** inside the image (no CDN) |
| Mailpit *(dev profile only)* | `axllent/mailpit:v1.21` | Local email trap — **never enable in production** |

---

## 3. Network and firewall

### Ports

| Direction | Port | Protocol | Source / Destination | Purpose |
|---|---|---|---|---|
| **Inbound** | `443` | TCP (HTTPS) | User browsers & API consumers (e.g. EoL app) | Herald UI and `/api/v1/` via Nginx |
| **Inbound** | `80` | TCP (HTTP) | User browsers | Immediate redirect to HTTPS |
| **Inbound** | `22` | TCP (SSH) | Admin bastion / management network only | Server administration |
| **Outbound** | `25`, `465`, or `587` | TCP (SMTP) | Company mail relay | Sending vulnerability notifications & password resets |
| **Outbound** | `443` | TCP (HTTPS) | Webhook receivers *(if used)* | Delivering signed webhook events |
| **Outbound** | `443` | TCP (HTTPS) | Identity Provider *(if SSO or OAuth2 enabled)* | OIDC token/userinfo/JWKS & OAuth2 JWKS fetches |
| **Outbound** | `443` | TCP (HTTPS) | Package registries *(install/build time only)* | Docker Hub, PyPI, GitHub, Ubuntu repos |

**Important network rules:**
- **Never expose port `8000` publicly.** Bind `HERALD_PORT=127.0.0.1:8000` in `.env` so Docker publishes only on localhost; Docker bypasses `ufw` rules for `0.0.0.0`-bound ports.
- **PostgreSQL (`5432`) is never published** to the host network — it is reachable only on Docker's internal bridge network.
- **Zero internet access required in users' browsers.** Unlike Herald 1, Herald 2 serves Bootstrap, Bootstrap Icons, and htmx locally via WhiteNoise. Users on completely air-gapped internal networks see full styling, icons, and interactivity.
- **Restricted/offline server builds:** If the Herald host itself cannot reach the internet at install/upgrade time, follow [Installing on a restricted network](installation.md#10-installing-on-a-restricted-network).

---

## 4. DNS and TLS certificate

| Item | Example | Provided by |
|---|---|---|
| DNS hostname | `herald.company.com` | DNS / Network team |
| TLS certificate (full chain) | `/etc/nginx/ssl/herald.crt` | Internal PKI or ACME/Let's Encrypt |
| Private key | `/etc/nginx/ssl/herald.key` (`chmod 600`) | Generated with CSR |

The certificate must include the exact hostname in its **Subject Alternative Name (SAN)** extension.

---

## 5. Email (SMTP relay)

Collect these details from your messaging team before installation:

| Setting | Example | Notes |
|---|---|---|
| SMTP hostname | `smtp.company.com` | Must allow relaying from the Herald server's IP |
| Port | `587` (STARTTLS), `465` (SSL/TLS), or `25` (None/STARTTLS) | Configured in **Settings > Email** |
| Authentication | Username & password (optional) | Stored Fernet-encrypted in PostgreSQL |
| Sender address | `herald@company.com` | Must pass internal SPF/DKIM/relay policy |
| Max message size | e.g. 15–25 MB | Set Herald's **Largest attachment (MB)** (default `10`) below the relay's limit (accounting for ~33% Base64 overhead) |
| Relay rate limit | e.g. 30 messages/minute | Set Herald's **Emails per minute** (default `20`) safely below the relay's cap |

---

## 6. Identity Provider (optional: SSO & OAuth2)

Both integrations are optional and disabled by default:

- **OpenID Connect SSO (human sign-in):** Requires registering an OIDC confidential client (Authorization Code flow with **PKCE**) with redirect URI `https://<HERALD_HOST>/oidc/callback/` and scopes `openid email profile`. You will need the client ID, client secret, and the 4 endpoints from `/.well-known/openid-configuration` (authorization, token, userinfo, JWKS).
- **OAuth2 Client Credentials (API service accounts):** Requires the IdP's issuer URL (`iss`), JWKS URI, and (except for Cognito) audience (`aud`). Each calling system's client ID (`azp`, `client_id`, or `appid`) is linked to a Herald service account.

---

## 7. Accounts, governance, and browsers

- **Host access:** A Linux user with `sudo` privileges on the server.
- **Git access:** Read access (or a read-only deploy key) to the Herald repository.
- **First Superadmin:** A named individual's email address for the initial Superadmin account.
- **At least two Administrators (or Superadmin + Administrator):** Required by Herald's four-eyes rule — nobody can approve their own false-positive or risk-acceptance request.
- **Supported browsers:** Current Chrome, Edge, Firefox, or Safari with JavaScript enabled (required for htmx live filtering, bulk selection bars, modals, copy buttons, and theme switching).

---

## 8. Data report requirements

All three import types accept **CSV** (`.csv`, `.txt` — UTF-8 or Windows-1252, comma/semicolon/tab delimited) or **Excel** (`.xlsx`, `.xlsm` — first worksheet only), up to **200 MB** per file (`HERALD_MAX_UPLOAD_MB`). Headers are automatically located within the first **50 rows**.

| Report | Required columns | Notes |
|---|---|---|
| **CMDB Servers** | `name` (or `Asset Name`, `hostname`) | Strongly recommended: `u_id` (App ID), `u_ci_global_id`, `ip_address`, `fqdn`, `os`, `os_version`, `u_environment`, `operational_status`, `install_status` |
| **Salus (Cloud)** | `Alert ID`, `Account ID` (or `Subscription ID`), `Asset ID`, `Severity`, `CVE ID` (or `CVE`, `Vulnerability ID`), `Last Scan` (or `Last Seen`) | Recommended: `App ID`, `SLO Date`, `Alert Opened`, `CSP`, `Asset Type`, `Package`, `Current Version`, `Recommended Version`, `OS`, `End of Life`, OMNI contacts |
| **Qualys (Servers)** | `QID`, `Severity`, `Last Detected`, `Asset Id` (or `Host ID`) | Standard **Asset Vuln Datalist** export (preamble rows above the header are skipped automatically). Recommended: `Title`, `Status`, `Type Detected`, `Asset Name`, `Asset IPV4`, `First Detected`, `Port`, `Protocol`, `Solution`, `QDS`, `TruRisk Score`, `RTI`, `Results` |

See [Technical reference — Import columns](reference.md#4-import-columns-and-date-formats) for the full alias list and accepted date formats.

---

## 9. Pre-installation checklist

- [ ] Linux server provisioned (Ubuntu 24.04 LTS, 2+ vCPU, 4+ GB RAM, 100+ GB SSD)
- [ ] DNS record (`<HERALD_HOST>`) resolves to the server
- [ ] TLS certificate chain and private key available on the host
- [ ] Firewall allows inbound `443` (and `80` for redirect) from users/API clients, and outbound SMTP to mail relay
- [ ] SMTP relay details confirmed (host, port, TLS mode, credentials, sender address, size & rate limits)
- [ ] Off-host backup target prepared (NFS, object storage, or backup server)
- [ ] Initial Superadmin email and at least one additional Administrator identified
- [ ] *(Optional)* OIDC SSO app registration and/or OAuth2 JWKS details ready
- [ ] Sample or live CMDB, Salus, and Qualys exports ready for initial load
