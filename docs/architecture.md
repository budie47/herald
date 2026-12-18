# Architecture

This document explains how **Herald 2** is designed, how its components interact, and why each engineering decision was made. Every section starts with the plain-language idea, then provides the exact technical mechanics.

---

## 1. System topology

Herald 2 runs as a single self-contained stack on one host: **Nginx** terminates TLS in front of three Docker containers (**`web`**, **`worker`**, **`db`**). There is no external Redis broker, no Node.js build chain, and no external browser CDN.

```mermaid
flowchart TB
    Browser["Users in Browser<br/>(Bootstrap 5.3 + htmx served locally)"] -->|HTTPS 443| Nginx
    ApiClient["API Consumers<br/>(e.g. EoL Application)"] -->|HTTPS 443 /api/v1/| Nginx

    subgraph Host["Herald Server"]
        Nginx["Nginx Reverse Proxy<br/>(TLS, 210M upload cap, X-Real-IP)"] -->|127.0.0.1:8000| Web

        subgraph Compose["Docker Compose Stack"]
            Web["web container<br/>Gunicorn (2w × 4t) + Django 5.2<br/>UI, REST API v1, WhiteNoise"]
            Worker["worker container<br/>Procrastinate Worker<br/>6 queues + 4 UTC cron schedules"]
            DB[("db container<br/>PostgreSQL 16 Alpine<br/>App Data + Job Queue")]
            Uploads[/"uploads volume<br/>/data/uploads"/]
            PGData[/"db-data volume"/]

            Web <-->|psycopg 3| DB
            Worker <-->|psycopg 3 + LISTEN/NOTIFY| DB
            Web -->|Saves report| Uploads
            Worker -->|Streams report| Uploads
            DB --- PGData
        end
    end

    Web -.->|OIDC Auth / OAuth2 JWKS| IdP["Company Identity Provider<br/>(Entra ID / Cognito / Okta)"]
    Worker -->|SMTP / TLS| Mail["Company SMTP Relay"]
    Worker -->|HTTPS POST + HMAC-SHA256| Hooks["Webhook Receivers"]
```

---

## 2. Containers and startup sequence

| Container | Image | Role | Memory limit | Published port |
|---|---|---|---|---|
| `db` | `postgres:16-alpine` | Primary PostgreSQL database + Procrastinate queue | `DB_MEMORY` (1 GB, `shm_size: 256m`) | None (internal only) |
| `web` | Built from `Dockerfile` (`python:3.12-slim`) | Runs migrations & `bootstrap`, serves Gunicorn (`2` workers × `4` `gthread` threads, 120s timeout) | `WEB_MEMORY` (512 MB) | `HERALD_PORT` → `8000` (`127.0.0.1:8000` in prod) |
| `worker` | Same image (`pull_policy: never`) | Runs `python manage.py procrastinate worker` with `HERALD_RUN_MIGRATIONS=0` | `WORKER_MEMORY` (512 MB) | None |
| `mailpit` | `axllent/mailpit:v1.21` | **Dev profile only** (`COMPOSE_PROFILES=dev`). Captures all SMTP traffic | Uncapped | `MAILPIT_UI_PORT` → `8025` |

### Zero-race startup sequence

Only `web` runs schema migrations and bootstrap (`docker/entrypoint.sh`). `worker` declares `depends_on: web: condition: service_healthy`, so `worker` never touches the database until all migrations are applied and `/healthz` returns HTTP 200.

```mermaid
sequenceDiagram
    participant C as Docker Compose
    participant DB as db (PostgreSQL 16)
    participant W as web (Gunicorn)
    participant K as worker (Procrastinate)

    C->>DB: Start container
    DB-->>C: pg_isready healthy
    C->>W: Start container (HERALD_RUN_MIGRATIONS=1)
    W->>DB: python manage.py migrate --noinput
    W->>DB: python manage.py bootstrap (SiteSettings + first Superadmin)
    W->>W: exec gunicorn herald.wsgi:application
    W-->>C: docker/healthcheck.py -> GET /healthz == 200
    C->>K: Start container (HERALD_RUN_MIGRATIONS=0)
    K->>DB: python manage.py procrastinate worker
    K->>K: Poll/listen on all 6 queues + run periodic crons
```

---

## 3. Modular Django architecture

Herald 2 is organized into **12 focused Django apps** under `apps/`, with project configuration split cleanly across `herald/settings/{base,dev,prod,test}.py`.

```mermaid
flowchart LR
    Core["core<br/>SiteSettings, AuditEvent,<br/>Fernet crypto, CSV-safe, email"]
    Accounts["accounts<br/>User, 4 Roles, 15 Capabilities,<br/>OIDC SSO, Axes lockout"]
    Apps["applications<br/>Application, Contact,<br/>CloudAccount"]
    Inv["inventory<br/>CMDB Server + cmdb adapter"]
    Ingest["ingest<br/>ImportRun, StagedRow,<br/>StagedRecord, streaming reader"]
    Findings["findings<br/>Vulnerability, CloudFinding,<br/>QualysHost, ServerFinding,<br/>Salus & Qualys adapters, SLO policy"]
    Teams["teams<br/>ResolverTeam, RoutingRule,<br/>TeamChange, set-based engine"]
    Disp["dispositions<br/>Disposition, Evidence, Event,<br/>four-eyes & expiry sync"]
    Notif["notifications<br/>SendBatch, Notification,<br/>FollowUp, FollowUpEvent"]
    Dash["dashboard<br/>FindingTotal, WeeklyFlow, Refresh"]
    Hooks["webhooks<br/>Webhook, Delivery, HMAC signing"]
    API["api<br/>Django Ninja /api/v1/,<br/>ServiceAccount, ApiToken, OAuth2"]

    Apps --> Core & Accounts
    Inv --> Apps & Ingest
    Findings --> Apps & Inv & Ingest
    Teams --> Findings
    Disp --> Findings & Teams
    Notif --> Apps & Findings & Teams & Disp
    Dash --> Findings & Apps
    API --> Apps & Inv & Findings & Dash & Teams & Disp
    Hooks --> Core
```

### The core layering rule: `services.py` and `selectors.py`

Every domain app enforces a strict separation of responsibilities:

| Layer | File | Responsibility |
|---|---|---|
| **Writes & mutations** | `services.py` | Accepts `actor=` and `request=`, validates business rules, executes atomic DB transactions, writes `AuditEvent` entries, and schedules downstream work (`transaction.on_commit(...)`) for dashboard refresh, routing rules, disposition sync, and webhooks. |
| **Reads & visibility** | `selectors.py` | Enforces row-level visibility (`visible_applications`, `visible_cloud_findings`, `visible_server_findings`, `visible_teams`) and shared filter querysets used identically by HTML pages, CSV exports, and REST API endpoints. |
| **Thin interfaces** | `views.py`, `apps/api/*.py`, `tasks.py` | Parse HTTP/task input, check capabilities/scopes, invoke `services.py` or `selectors.py`, and render HTML/JSON/CSV. Zero duplicated business logic. |

---

## 4. Request lifecycle & middleware stack

Every HTTP request passes through Django's middleware stack in exact order (`herald/settings/base.py`):

1. `SecurityMiddleware` — HTTPS redirect (when enabled), HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`.
2. `WhiteNoiseMiddleware` — Serves compressed, content-hashed static files directly (`CompressedManifestStaticFilesStorage`) without hitting Django views.
3. `SessionMiddleware` & `CommonMiddleware` & `CsrfViewMiddleware` — 8-hour HttpOnly SameSite=Lax sessions and CSRF verification.
4. `AuthenticationMiddleware` & `MessageMiddleware`.
5. `XFrameOptionsMiddleware` — Enforces `X-Frame-Options: DENY`.
6. `CSPMiddleware` (`django-csp`) — Emits strict Content Security Policy headers blocking inline scripts/styles and framing.
7. `LoginRequiredMiddleware` (`apps.accounts.middleware`) — Denies unauthenticated access to **every** page by default unless decorated with `@login_not_required` or under public prefixes (`/api/`, `/healthz`, `/static/`, `/oidc/`).
8. `ForcePasswordChangeMiddleware` — Traps users with `must_change_password=True` onto `/accounts/password/change/` (allowing only logout and public prefixes).
9. `AxesMiddleware` (must be last) — Tracks failed sign-ins per `(username, ip_address)` and renders `accounts/locked_out.html` when locked.

---

## 5. Data model & indexing strategy

### Entity-Relationship overview

```mermaid
erDiagram
    Application ||--o{ Contact : "has roles"
    Application ||--o{ CloudAccount : "owns"
    Application ||--o{ Server : "owns"
    Application ||--o{ CloudFinding : "owns"
    Application ||--o{ FollowUp : "tracked by"

    CloudAccount ||--o{ CloudFinding : "hosts"
    Server ||--o{ QualysHost : "matched to"
    QualysHost ||--o{ ServerFinding : "detected on"

    Vulnerability ||--o{ CloudFinding : "describes (CVE)"
    Vulnerability ||--o{ ServerFinding : "describes (QID)"

    ResolverTeam ||--o{ RoutingRule : "receives via"
    ResolverTeam ||--o{ CloudFinding : "fixes"
    ResolverTeam ||--o{ ServerFinding : "fixes"
    ResolverTeam ||--o{ FollowUp : "tracked by"

    Disposition ||--o{ CloudFinding : "excludes"
    Disposition ||--o{ ServerFinding : "excludes"
    Disposition ||--o{ Evidence : "backed by"
    Disposition ||--o{ Event : "audited by"

    ImportRun ||--o{ StagedRow : "stages"
    ImportRun ||--o{ StagedRecord : "dedupes ref data"

    SendBatch ||--o{ Notification : "contains"
    FollowUp ||--o{ FollowUpEvent : "timeline"
    FollowUp ||--o{ Notification : "linked emails"

    ServiceAccount ||--o{ ApiToken : "issues"
    ServiceAccount ||--|| RateWindow : "throttled by"
    Webhook ||--o{ Delivery : "delivers"
```

### Why the schema stays fast at 6 million+ rows

1. **Normalized `Vulnerability` catalogue (`apps.findings.Vulnerability`):**
   - Stores CVE descriptions, Qualys titles, solutions, threat indicators (RTI), CISA KEV flags, patch dates, and MITRE ATT&CK JSON **once** per unique `key` (`CVE-...` or `QID-<number>`), instead of repeating kilobytes of text across millions of finding rows.
2. **Multi-port collapsing on `ServerFinding`:**
   - Unique constraint on `(host, vulnerability)`. When Qualys reports the same QID across 10 ports on one server, Herald collapses them into a single row with `ports="80/TCP, 443/TCP, ..."`, cutting row count and noise dramatically.
3. **Purpose-built PostgreSQL indexes:**
   - **Composite filter indexes:** `(status, severity)`, `(application, status, severity)`, `(account, asset_id, status)`, `(status, slo_date)`, `(host, status)`.
   - **API incremental sync indexes:** `(updated_at, id)` on `Application`, `CloudAccount`, `Server`, `CloudFinding`, `ServerFinding`, and `Disposition` — enabling true index-only keyset scans using PostgreSQL tuple comparison `(updated_at, id) > (%s, %s)`.
   - **Partial indexes** (only index non-null rows, keeping index footprint tiny): `resolver_team`, `routing_rule`, and `disposition` on both finding tables.
   - **GIN index** (`server_ips_gin`) on `Server.ip_addresses` (`ArrayField`) for fast IPv4 lookup during Qualys host matching and API `?ip=` queries.
   - **Case-insensitive unique constraints:** `UniqueConstraint(Lower("email"))` on `User` and `UniqueConstraint(Upper("app_id"))` on `Application`.
   - **Single open follow-up invariants:** Partial unique constraints `followup_one_open_per_app_source` and `followup_one_open_per_team_source` where `status != 'closed'`, plus a check constraint guaranteeing a follow-up belongs to either an application or a team, never both.

---

## 6. Ownership resolution

Every finding resolves ownership deterministically:

### Cloud findings (Salus)
1. **Alert's own App ID** (`salus_app_id`, `app_source = "finding"`), if non-empty.
2. **Cloud account's App ID** (`account.application`, `app_source = "account"`), if assigned in Herald.
3. **Unassigned** (`application = None`, `app_source = ""`) — surfaced in **Cloud > Accounts that need an App ID** and counted under "Reaching nobody".

When staff assign an App ID to a `CloudAccount`, all of its `CloudFinding` rows with `app_source != "finding"` immediately move to that application, `updated_at` is bumped for API sync consumers, `ownership.changed` is emitted, and routing rules + dashboard refresh are queued.

### Server findings (Qualys → CMDB)
1. **Host-to-Server matching** (`QualysHost.server`):
   - **Manual match first** (`match_method = "manual"`): always preserved across all future CMDB and Qualys imports until explicitly cleared.
   - **Hostname match** (`match_method = "name"`): normalized lowercase name ignoring domain suffix (short hostname / FQDN match).
   - **Unique IPv4 match** (`match_method = "ip"`): matches if and only if **exactly one** CMDB `Server` holds that IPv4 address. If two servers share the IP, the host stays unmatched with a descriptive `match_note` explaining the ambiguity.
2. **Server-to-Application ownership** (`Server.application`):
   - CMDB's `u_id` (`app_source = "cmdb"`) always wins when present.
   - If CMDB provides no `u_id`, staff can assign an App ID manually (`app_source = "manual"`), which is preserved until CMDB later populates `u_id`.
3. **Gaps:** Unmatched hosts appear under **Servers > Unmatched Qualys hosts**; matched servers without an App ID appear under **Servers > Servers without an App ID**.

---

## 7. Import pipeline internals

All three report types share a single staging engine (`apps/ingest/`) with pluggable adapters (`apps/inventory/cmdb.py`, `apps/findings/salus.py`, `apps/findings/qualys.py`).

```mermaid
stateDiagram-v2
    [*] --> QUEUED : Upload (advisory lock per kind)
    QUEUED --> READING : Worker claims read_import
    READING --> PREVIEW : StagedRow & StagedRecord saved
    READING --> FAILED : FileProblem or exception
    PREVIEW --> APPLYING : Admin clicks Apply (stale check)
    PREVIEW --> DISCARDED : Admin clicks Discard (file deleted)
    FAILED --> DISCARDED : Admin clicks Discard
    APPLYING --> APPLIED : Single atomic transaction succeeds
    APPLYING --> PREVIEW : Error -> full rollback, nothing changed
```

### Technical safeguards built into every import

1. **Per-kind concurrency lock:** `SELECT pg_advisory_xact_lock(hashtext('herald-import-<kind>'))` serializes uploads and applies per source (`cmdb`, `salus`, `qualys`) across all Gunicorn workers and Procrastinate workers. Only one open import per kind can exist at a time.
2. **Stale-preview guard:** `ImportRun.based_on` stores the latest `APPLIED` import ID when the preview was generated. If another import of the same kind was applied meanwhile, Apply is refused and the file must be re-uploaded.
3. **Flexible streaming file reader (`apps/ingest/reader.py`):**
   - Supports `.csv`, `.txt` (UTF-8-SIG or Windows-1252, auto-sniffing `,`, `;`, or `\t` delimiter while keeping standard Excel quoting so embedded quotes in descriptions never shift columns) and `.xlsx`/`.xlsm` via `openpyxl(..., read_only=True, data_only=True)` (first worksheet).
   - Scans the first **50 rows** to locate the header row (automatically skipping Qualys's preamble lines).
   - Normalizes headers by stripping everything except `[a-z0-9]` lowercase and matches against each adapter's alias table.
   - Normalizes report placeholder tokens (`""`, `"-"`, `"'-"`, `"none"`, `"n/a"`, `"null"`) to empty strings and supports 11 date/datetime formats (`apps/ingest/values.py`).
4. **D1 filtered-upload protection:**
   - **Salus:** Only closes open findings on an `(account, asset_id)` that received a **newer** `Last Scan` in the file **and** whose `severity` appeared in the file. A High-only export can never close Critical findings.
   - **Qualys:** Respects Qualys's `Status` (`FIXED` closes; `NEW`/`ACTIVE`/`REOPENED` keep/reopen). Implicit remediation (host rescanned without a QID) only closes findings matching both a `severity` **and** a `detection_type` present in the file.
   - **Rejected rows never prove a fix:** Any rejected row shields its alert/QID (or entire asset if the alert ID was unreadable) from implicit remediation.
   - **Older rows are skipped:** Rows with `last_seen` older than what Herald already recorded are marked `skipped` ("Older than Herald's").
5. **All-or-nothing atomic Apply:**
   - Applies all changes in bulk (`BATCH = 2000`) inside a single `transaction.atomic()`.
   - Deletes `UNCHANGED` `StagedRow` records and all `StagedRecord` rows on completion to keep the database lean, while retaining meaningful preview rows (`new`, `updated`, `reopened`, `remediated`, `rejected`, `skipped`) for audit history.
   - On commit, queues `refresh_dashboard`, `apply_routing_rules`, `sync_dispositions`, and emits the `import.applied` webhook.

---

## 8. Finding lifecycle & SLO policy

```mermaid
stateDiagram-v2
    [*] --> Open : First seen in import
    Open --> Open : Seen again (last_seen updated)
    Open --> Remediated : Newer scan omits alert/QID (same sev/type)<br/>or Qualys Status = FIXED
    Remediated --> Open : Seen again in newer scan<br/>(reopened_on set; disposition cleared!)
```

- **Never deleted:** Findings remain permanently for trend reporting (`WeeklyFlow` 13-week flow, `fixed_30d`) and auditability.
- **SLO calculation (`apps/findings/policy.py`):**
  - **Cloud:** Uses Salus's `slo_date` directly (`slo_date < today`).
  - **Server:** Computed dynamically via `first_seen + timedelta(days=SiteSettings.slo_<sev>_days)` (default: Critical 15d, High 30d, Medium 90d, Low 180d; Info has no SLO). Because it is evaluated against `SiteSettings`, changing SLO policy days in Settings takes effect immediately across pages, API, and dashboards after a recount.
- **Not seen:** `status = 'open'` and `last_seen < today - SiteSettings.not_seen_days` (default 90 days).
- **Counted vs excluded:** An open finding with `disposition_id IS NOT NULL` remains `Open` and visible in lists, but is excluded from counted KPI totals, SLO overdue figures, API summaries, and team emails. If a remediated finding later **reopens**, imports automatically clear its `disposition` so it counts again.

---

## 9. Prepared totals & keyset pagination

### Prepared totals (`apps/dashboard/`)
Querying millions of finding rows on every dashboard load would overwhelm a 1 GB PostgreSQL instance. Instead:
- `dashboard.services.refresh()` acquires PostgreSQL advisory lock `72431` (preventing overlapping refreshes), computes grouped aggregates in two SQL queries (`CloudFinding` and `ServerFinding`), and atomically replaces `FindingTotal` (by `source`, `application`, `owner`, `handed_over`, `severity`) and `WeeklyFlow` (13-week Monday-aligned `found`/`fixed` counts), recording runtime in `Refresh (pk=1)`.
- Dashboard pages and the Applications list sum only a few hundred rows from `FindingTotal`, filtered to the current user's visible applications.
- Triggered automatically (`transaction.on_commit`) after imports, ownership changes, routing changes, disposition decisions, and policy edits, plus every 15 minutes via cron when the local calendar date rolls over (since `Past SLO` and `Not seen` depend on today's date).

### Keyset cursor pagination (`apps/api/common.py`)
API list endpoints never use `OFFSET`:
- Without `updated_since`: ordered by `id`, continuing via `WHERE id > <last_id>`.
- With `updated_since`: ordered by `(updated_at, id)`, continuing via PostgreSQL row-value comparison `WHERE (table.updated_at, table.id) > (%s, %s)`, which hits the composite `(updated_at, id)` B-tree index in O(log N) regardless of page depth.
- Cursors are compact URL-safe base64 JSON payloads (`{"u": bool, "id": int, "t": iso_timestamp}`) validated against the query mode so mismatched cursors return HTTP 400 `invalid_cursor`.

---

## 10. Background jobs (Procrastinate)

Herald 2 uses **Procrastinate 3.12** backed directly by PostgreSQL (no Redis/RabbitMQ). Jobs are enqueued inside `transaction.on_commit(...)` callbacks so rolled-back transactions never trigger ghost jobs.

- **6 dedicated queues:** `imports`, `email`, `dashboard`, `routing`, `dispositions`, `webhooks`.
- **Idempotent locking:** Dashboard, routing, and disposition jobs use Procrastinate's `queueing_lock` (collapses duplicate queued jobs into one) and `lock` (ensures at most one concurrent execution).
- **Email serialization:** `send_batch` uses `lock="email-sender"` so only one SMTP sender runs at a time, respecting `SiteSettings.emails_per_minute` globally across all batches. Long batches run in **60-second time slices** (`SLICE_SECONDS = 60`), then re-enqueue themselves so they never starve other email jobs (like password resets).
- **4 built-in UTC periodic tasks:**
  - `*/15 * * * *` — `dashboard_new_day` (recounts only if local date changed)
  - `30 2 * * *` — `apply_routing_rules_daily`
  - `15 3 * * *` — `dispositions_daily` (expiry, wider-scope sync, 14-day review reminders)
  - `17 3 * * *` — `prune_webhook_deliveries` (deletes deliveries older than 30 days)

---

## 11. Notifications, resolver teams & dispositions

### Notifications & follow-ups (`apps/notifications/`)
- Every email — whether triggered from an application page, a resolver team page, or **Notifications > Send** — creates a `SendBatch` with one or more `Notification` items.
- **Crash-safe sending:** Before talking to SMTP, the item's status becomes `SENDING` inside a committed transaction (and no DB lock is held during network I/O). If the worker crashes mid-SMTP, the next worker run detects any `SENDING` row and marks it **`CHECK`** instead of blindly re-sending a duplicate email.
- **Recipients & copy list:**
  - Application team email: **To** `Support team` contacts (Salus fills these from its OMNI Technical contact when Herald has none); **Cc** `Also notify` contacts.
  - Escalation (and reminders while escalated): **To** `Application owner`; **Cc** the team contacts.
  - Resolver team email: **To** the team email (`emails`); **Cc** Also notify (`extra_emails`). Escalations (and reminders while escalated) go **To** the escalation contact email (`escalation_email`), **Cc** the team email and Also notify.
  - **Global copy list (`SiteSettings.copy_emails`):** Automatically appended to every notification, reminder, and escalation as **Bcc** (default) or **Cc** (`SiteSettings.copy_as`), deduplicated against existing `To`/`Cc`.
- **Attachments:** Every open finding is formatted into a formula-safe CSV. If it exceeds `SiteSettings.max_attachment_mb` (default 10 MB), Herald compresses it as `.csv.zip`. If the zip still exceeds the limit, the email omits the attachment and links directly to Herald.

### Resolver teams & set-based routing rules (`apps/teams/routing.py`)
- Rules are evaluated per source (`cloud` or `server`) in ascending `(position, id)` order; **first match wins**.
- All conditions inside a rule are ANDed; multiple values inside one condition are ORed (`in` = case-insensitive exact match, or whole-port regex for `port`; `contains` = case-insensitive substring).
- **Human override (`team_locked`):** Findings manually handed over (or returned to the application team) have `team_locked = True` and are skipped by rules until someone clicks **Let the routing rules decide**.
- **Scale:** Rule execution updates findings in bulk SQL and writes `TeamChange` audit history using set-based `INSERT ... SELECT`, handling hundreds of thousands of findings in seconds.

### Bulk imports of reference data (`apps/core/bulk_import.py`)
- Applications (`apps/applications/importer.py`) and resolver teams (`apps/teams/importer.py`) are imported from CSV or Excel on their own pages, without the worker and the staged `ImportRun` pipeline, because the files are small (at most 5,000 rows, 10 MB).
- Each importer only describes its columns and plans or applies one row: every row is validated by the same form as the Add page and written by the same services, so audit events and webhooks match a change made by hand.
- `bulk_import` holds the shared parts: reading the file with `apps.ingest.reader`, the plan (`New`, `Update`, `No change`, `Skipped`, `Error`), the upload-check-import pages (`ImportPages`, with `templates/_import.html`), and the CSV and Excel templates.
- The check is stored in the session under a one-time token. **Import** plans the rows again and refuses (showing the new check) if anything changed since, and applies the whole file in one transaction, so nothing is imported if any row has an error.

### False positives & risk acceptances (`apps/dispositions/`)
- Supports two kinds (`false_positive` requiring evidence/link; `risk_accepted` requiring exception RITM) and three scopes (`findings`, `app`, `everywhere`).
- **Four-eyes enforcement:** `requested_by_id == actor.id` is strictly rejected in `services.py` for approve/reject actions.
- **Sync:** After every import and daily at 03:15 UTC, `sync_all()` expires past-`review_by` approvals, extends active `app`/`everywhere` dispositions to newly discovered matching findings, clears `findings`-scoped requests whose findings all came back after remediation, and emails 14-day advance reminders to requesters.

### Purge all data (`apps/core/purge.py`)
- **Settings > Purge all data** (`settings:purge`, capability `data.purge`, Superadmin only) wipes Herald back to a fresh install while keeping users, `SiteSettings`, service accounts and API tokens, and webhooks.
- `PURGED` and `KEPT` list every Herald model in named groups; the page shows both lists with live row counts, and `tests/test_purge.py` fails if a new model is in neither, so every new model needs a decision.
- `purge_all()` runs in one transaction: `SET CONSTRAINTS ALL IMMEDIATE`, a 15-second `lock_timeout`, then a single `TRUNCATE <purged tables and their auto-created many-to-many tables> RESTART IDENTITY` **without `CASCADE`**, so PostgreSQL refuses (and nothing is deleted) if a kept table ever references a purged one. In the same transaction it cancels queued Procrastinate jobs that carry a purged row's ID (`read_import`, `apply_import`, `send_batch`, `email_requester`, `deliver_webhook`; IDs restart at 1, so a stale job could otherwise act on a new row), writes the one `data.purged` audit entry, and queues a dashboard recount. After commit it removes `MEDIA_ROOT/imports/`, where import uploads are stored.
- The form needs the phrase `PURGE ALL DATA`, the user's current password (unless the account only signs in through SSO) and a backup acknowledgement; the view is CSRF protected, never cached, and only a valid `POST` deletes anything.

---

## 12. API v1, SSO, and Webhooks

### REST API v1 (`apps/api/`)
- Built with **Django Ninja** at `/api/v1/`, exposing auto-generated Swagger UI (`/api/v1/docs`) and OpenAPI 3.1 schema (`/api/v1/openapi.json`, mirrored in `docs/api/openapi.json` and enforced by `tests/test_api.py`).
- **Dual authentication (`apps/api/auth.py`):**
  1. **Herald Service Account Tokens (`hrd_<8-hex-lookup>_<random>`):** Looked up by prefix, verified in constant time (`hmac.compare_digest`) against a stored SHA-256 hash. Raw key is shown once and never stored. `last_used_at` is throttled to at most one DB write every 5 minutes.
  2. **OAuth2 Client Credentials JWT (`apps/api/oauth.py`):** Verified against `HERALD_OAUTH_JWKS_URL` (JWKS cached 1 hour via PyJWT), checking signature algorithm, `iss`, `exp` (60s leeway), and optional `aud`. Maps `azp`/`client_id`/`appid` to `ServiceAccount.oauth_client_id`, applying Herald's own `oauth_scopes`.
  3. **Browser Session Auth (`UserSessionAuth`):** Signed-in Herald users can explore `/api/v1/` with their own role visibility and no rate limit.
- **Database-backed rate limiting (`RateWindow`):** Fixed 1-minute window per `ServiceAccount`, shared across all Gunicorn processes; returns HTTP 429 with `Retry-After` and writes an audit event.

### Single Sign-On (`apps/accounts/sso.py`)
- Uses `mozilla-django-oidc` with **Authorization Code + PKCE** (`OIDC_USE_PKCE = True`, 10s timeout) and scopes `openid email profile`.
- Matches email from `email`, `preferred_username`, or `upn` (rejecting claims where `email_verified` is explicitly `False`).
- Optional just-in-time provisioning (`HERALD_OIDC_CREATE_USERS=1`) creates accounts with the lowest role (`User`) and an unusable password; roles are always governed inside Herald.

### Outbound Webhooks (`apps/webhooks/`)
- Thin events (`import.applied`, `application.changed`, `ownership.changed`, `disposition.changed`, `ping`) containing only IDs and summary metadata — receivers pull authoritative state from API v1.
- Signed with `X-Herald-Signature: sha256=<HMAC-SHA256(secret, "<timestamp>.<body>")>` using a Fernet-encrypted `whsec_...` secret.
- Delivered over HTTPS only (`HERALD_WEBHOOK_ALLOW_HTTP=0` in production), **no HTTP redirects followed** (`_NoRedirects`), 10-second timeout.
- Retried up to **5 times** after delays of **1m, 5m, 30m, 2h, and 12h** (6 total attempts over ~14.5 hours). Deliveries stuck in `SENDING` for >5 minutes are safely reclaimed; history is pruned after 30 days.

---

## 13. Security design

### Protections in place

| Layer | Control | Implementation |
|---|---|---|
| **Authentication** | Password strength & forced rotation | 12-char minimum, similarity/common/numeric validators; temporary passwords trapped by `ForcePasswordChangeMiddleware` |
| **Brute-force defence** | Sign-in lockout | `django-axes`: 5 failed attempts per `(email, client_ip)` → 15-minute lockout (`HERALD_TRUST_X_REAL_IP` aware) |
| **Session hardening** | Cookie flags & lifetime | 8-hour timeout, `HttpOnly`, `SameSite=Lax`, `Secure` behind HTTPS; 1-hour password reset token expiry |
| **XSS & framing** | Strict CSP + security headers | `default-src 'self'`, `script-src 'self'`, `style-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `nosniff`. Zero inline `<script>` or `style=` anywhere |
| **Authorisation** | Capability RBAC + row scoping | 16 explicit capabilities in `apps/accounts/roles.py` checked via `@capability_required` / `user.has_capability()`; `User` role strictly scoped to applications & resolver teams where their email is listed |
| **Exception governance** | Four-eyes approval | Requesters cannot approve/reject their own dispositions |
| **Secrets at rest** | Fernet encryption + SHA-256 hashing | SMTP passwords and webhook secrets encrypted via `HERALD_ENCRYPTION_KEY` (or HKDF-SHA256 derived from `DJANGO_SECRET_KEY`). API tokens stored only as SHA-256 hashes; passwords hashed via Django PBKDF2 |
| **CSV injection** | Formula escaping | `apps/core/csvsafe.py` prefixes cells beginning with `=`, `+`, `-`, `@`, `\t`, `\r` with `'` and emits UTF-8 BOM |
| **Upload safety** | Non-served media + size/type caps | Uploads stored in `/data/uploads` (`0640`), never served by Nginx or Django; strict extension allowlist and 200 MB cap; evidence files validated by extension & 10 MB cap and stored in DB |
| **Webhook SSRF/leakage** | HTTPS-only, no redirects, no URL creds | `check_url()` rejects embedded credentials and plain HTTP (in prod); `_NoRedirects` prevents redirect leakage of signed payloads |
| **Accountability** | Append-only audit log | `AuditEvent` records actor, IP, target, action, and structured JSON details; never edited, and deleted only by the Superadmin-only **Purge all data**, which leaves one `data.purged` entry naming who purged and when. Procrastinate logger set to `WARNING` to prevent sensitive job args entering logs |

### Trust boundaries

1. **Public/Corporate Network → Nginx:** TLS terminated at Nginx; Nginx is the sole ingress and must overwrite `X-Real-IP` and `X-Forwarded-Proto` from client requests.
2. **Nginx → `web` container (`127.0.0.1:8000`):** Trusted localhost loopback; `web` trusts `X-Real-IP` and `X-Forwarded-Proto` only when `HERALD_TRUST_X_REAL_IP=1` and `DJANGO_SECURE_PROXY_SSL_HEADER=1`.
3. **Browser / API Client → `web`:** All input untrusted; Django ORM parameterization prevents SQL injection; strict CSP and Django template auto-escaping prevent XSS; API validates all parameters with Pydantic (Django Ninja).
4. **Uploaded Scanner/CMDB Files → `worker`:** Treated as untrusted data — parsed strictly as text values, length-bounded, staged for human preview before any live write, and formula-escaped on export.
5. **Container privilege:** Application runs as non-root Linux user `herald` inside `web` and `worker`.
