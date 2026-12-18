# Technical Reference

Complete lookup tables for **Herald 2** — verified directly against the codebase. Use this page as a checklist whenever adding settings, columns, pages, roles, jobs, or webhooks.

---

## 1. Environment variables

All runtime configuration comes from `.env` via `docker-compose.yml` and `herald/settings/base.py`.

### Required

| Variable | Default | Meaning |
|---|---|---|
| `DJANGO_SECRET_KEY` | *(required, ≥ 32 chars)* | Signs sessions, CSRF tokens, password reset links, and derives the fallback encryption key. Refuses insecure placeholders (`""`, `change-me`, `changeme`, `build`). Changing it signs everyone out. |
| `POSTGRES_PASSWORD` | *(required)* | PostgreSQL password for `POSTGRES_USER` (initialized on first `db` volume creation). |

### Initial bootstrap & first-run email defaults

| Variable | Default | Meaning |
|---|---|---|
| `SUPERADMIN_EMAIL` | `admin@herald.local` | First Superadmin account email (used only while zero Superadmins exist). |
| `SUPERADMIN_PASSWORD` | *(empty)* | Temporary password for the first Superadmin (`must_change_password=True`). |
| `HERALD_SMTP_HOST` | *(empty)* | Pre-fills **Settings > Email** only when `SiteSettings (pk=1)` is first created. |
| `HERALD_SMTP_PORT` | `25` | Initial SMTP port. |
| `HERALD_SMTP_SECURITY` | `none` | Initial SMTP TLS mode: `none`, `starttls`, or `ssl`. |
| `HERALD_SMTP_SENDER` | *(empty)* | Initial From address. |

### Address, HTTPS, and security

| Variable | Default | Meaning |
|---|---|---|
| `HERALD_SITE_URL` | `http://localhost:8000` | External base URL used in emails and OIDC redirect URI (never derived from `Host`). |
| `HERALD_PORT` | `8000` | Host port mapping for `web`. Set `127.0.0.1:8000` behind Nginx. |
| `DJANGO_ALLOWED_HOSTS` | `localhost,127.0.0.1` | Comma-separated hostnames Herald accepts. |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | `http://localhost:8000,http://127.0.0.1:8000` | Comma-separated origins allowed to submit forms (include `https://`). |
| `HERALD_ENCRYPTION_KEY` | *(derived via HKDF-SHA256 from `DJANGO_SECRET_KEY`)* | Fernet key encrypting SMTP password and webhook signing secrets. Set explicitly in production and back up with DB dumps. |
| `HERALD_TRUST_X_REAL_IP` | `0` | `1` trusts `X-Real-IP` for `django-axes` lockouts and audit logs. Enable only behind a reverse proxy that overwrites it. |
| `DJANGO_SECURE_PROXY_SSL_HEADER` | `0` | `1` trusts `X-Forwarded-Proto: https` from the reverse proxy. |
| `DJANGO_SESSION_COOKIE_SECURE` | `0` | `1` sends session cookies over HTTPS only. |
| `DJANGO_CSRF_COOKIE_SECURE` | `0` | `1` sends CSRF cookies over HTTPS only. |
| `DJANGO_SECURE_SSL_REDIRECT` | `0` | `1` redirects HTTP requests to HTTPS. |
| `DJANGO_SECURE_HSTS_SECONDS` | `0` | HSTS max-age in seconds (start with `3600`, then raise to `31536000`). |

### Behaviour, storage, and container resources

| Variable | Default | Meaning |
|---|---|---|
| `HERALD_TIME_ZONE` | `Asia/Kuala_Lumpur` | Local time zone for web display, SLO date boundaries, and Qualys report timestamps. |
| `HERALD_MAX_UPLOAD_MB` | `200` | Maximum import upload size in MB. |
| `HERALD_UPLOAD_DIR` | `/data/uploads` (in Compose) | Directory where uploaded import files are saved (never served over HTTP). |
| `HERALD_WEBHOOK_ALLOW_HTTP` | `0` | `1` allows `http://` webhook URLs (development only; keep `0` in production). |
| `POSTGRES_DB` | `herald` | PostgreSQL database name. |
| `POSTGRES_USER` | `herald` | PostgreSQL user. |
| `POSTGRES_HOST` / `POSTGRES_PORT` | `db` / `5432` | Database host and port inside Docker (or `localhost` locally). |
| `DB_MEMORY` / `WEB_MEMORY` / `WORKER_MEMORY` | `1g` / `512m` / `512m` | Docker container memory limits. |
| `COMPOSE_PROJECT_NAME` | `herald` | Prefix for containers, volumes, and app image (`<name>-app`). |
| `HERALD_RUN_MIGRATIONS` | `1` (`web`), `0` (`worker`) | Controls whether `docker/entrypoint.sh` executes `migrate` and `bootstrap`. |

### Single Sign-On (OpenID Connect)

Disabled while `HERALD_OIDC_CLIENT_ID` is empty. When enabled, all four provider endpoints and the client secret are required (Herald raises `ImproperlyConfigured` if any is missing).

| Variable | Default | Meaning |
|---|---|---|
| `HERALD_OIDC_CLIENT_ID` | *(empty)* | OIDC relying party client ID. |
| `HERALD_OIDC_CLIENT_SECRET` | *(empty)* | OIDC client secret. |
| `HERALD_OIDC_AUTHORIZATION_ENDPOINT` | *(empty)* | Provider authorization endpoint. |
| `HERALD_OIDC_TOKEN_ENDPOINT` | *(empty)* | Provider token endpoint. |
| `HERALD_OIDC_USERINFO_ENDPOINT` | *(empty)* | Provider userinfo endpoint. |
| `HERALD_OIDC_JWKS_ENDPOINT` | *(empty)* | Provider JWKS URI. |
| `HERALD_OIDC_SIGN_ALGO` | `RS256` | ID token signing algorithm. |
| `HERALD_OIDC_PROVIDER_NAME` | `company sign-in` | Label on the sign-in button (`Sign in with <name>`). |
| `HERALD_OIDC_CREATE_USERS` | `0` | `1` auto-creates missing users with the `User` role; `0` permits only existing Herald users. |

### API OAuth2 Client Credentials

Disabled while `HERALD_OAUTH_ISSUER` or `HERALD_OAUTH_JWKS_URL` is empty.

| Variable | Default | Meaning |
|---|---|---|
| `HERALD_OAUTH_ISSUER` | *(empty)* | Comma-separated accepted `iss` values. |
| `HERALD_OAUTH_JWKS_URL` | *(empty)* | Provider JWKS URL (cached 1 hour). |
| `HERALD_OAUTH_AUDIENCE` | *(empty)* | Required `aud` claim (leave empty for Cognito). |
| `HERALD_OAUTH_ALGORITHMS` | `RS256` | Comma-separated accepted JWT signature algorithms. |
| `HERALD_OAUTH_CLIENT_ID_CLAIMS` | `azp,client_id,appid` | Comma-separated claims checked in order to map to `ServiceAccount.oauth_client_id`. |

### Development & unmapped advanced variables

| Variable | Default | Passed by `docker-compose.yml`? | Meaning |
|---|---|---|---|
| `COMPOSE_PROFILES` | `dev` in `.env.example` | Compose native | `dev` starts Mailpit. **Remove in production.** |
| `MAILPIT_UI_PORT` | `8025` | Yes | Local Mailpit UI port. |
| `HERALD_DEV_IMAGE` | `0` | Yes (build arg `DEV`) | `1` installs `requirements-dev.txt` in the image. |
| `HERALD_LOGIN_FAILURE_LIMIT` | `5` | **No** *(add to `x-app-env`)* | Failed login attempts per `(email, IP)` before lockout. |
| `HERALD_LOGIN_LOCKOUT_MINUTES` | `15` | **No** *(add to `x-app-env`)* | Lockout duration in minutes. |
| `HERALD_LOG_LEVEL` | `INFO` | **No** *(add to `x-app-env`)* | Root Python log level. |
| `DJANGO_SECURE_HSTS_INCLUDE_SUBDOMAINS` | `0` | **No** *(add to `x-app-env`)* | Adds `includeSubDomains` to HSTS header. |
| `DJANGO_SECURE_HSTS_PRELOAD` | `0` | **No** *(add to `x-app-env`)* | Adds `preload` to HSTS header. |

---

## 2. Database settings & hardcoded limits

### `SiteSettings` (singleton row `pk=1`, edited in **Settings**)

| Field | Default | Purpose |
|---|---|---|
| `smtp_host`, `smtp_port`, `smtp_security` | `""`, `25`, `none` | SMTP relay settings (`none`, `starttls`, `ssl`). |
| `smtp_username`, `smtp_password_encrypted` | `""`, `""` | Optional SMTP auth (password Fernet-encrypted). |
| `smtp_sender`, `smtp_timeout` | `""`, `20` s | Sender email address and SMTP socket timeout. |
| `emails_per_minute` | `20` (`1`–`600`) | Global send rate cap enforced by the worker across all batches. |
| `max_attachment_mb` | `10` (`1`–`50` MB) | Max CSV attachment size (MB); larger CSVs are zipped, then replaced by a link. |
| `copy_emails`, `copy_as` | `""` (max `20` emails), `bcc` | Global addresses copied on every team notification/reminder/escalation (`bcc` or `cc`). |
| `follow_up_overdue_days` | `7` | Days without response before an open follow-up is marked **Overdue**. |
| `slo_critical_days` / `high` / `medium` / `low` | `15` / `30` / `90` / `180` | Server finding SLO days added to Qualys `first_seen` (Info has no SLO). |
| `not_seen_days` | `90` | Days since `last_seen` before an open finding counts as **Not seen**. |
| `show_handed_over` | `True` | Whether `User`-role accounts see findings handed to resolver teams. |

### Fixed limits & constants in code

| Constant | Value | Location |
|---|---|---|
| Session lifetime | `8 hours` (`28,800` s) | `herald/settings/base.py` |
| Password minimum length | `12` characters | `herald/settings/base.py` |
| Password reset link lifetime | `1 hour` (`3,600` s) | `herald/settings/base.py` |
| Header scan window | First `50` rows | `apps/ingest/reader.py` |
| Application and resolver team import limits | `5,000` rows, `10 MB` per file | `apps/core/bulk_import.py` |
| Import bulk batch size | `2,000` rows | `cmdb.py`, `salus.py`, `qualys.py` |
| Qualys `Results` truncation | `4,000` characters | `apps/findings/qualys.py` |
| Dashboard weekly flow window | `13` weeks (Monday-aligned) | `apps/dashboard/services.py` |
| Email worker time slice | `60` seconds per re-queue | `apps/notifications/services.py` |
| Bulk hand-over / disposition selection max | `500` findings per action | `apps/dispositions/services.py`, `apps/teams/` |
| Routing rule limits | Max `10` conditions, `200` values/condition, `300` chars/value | `apps/teams/routing.py` |
| Disposition review date | Default `90` days, max `180` days, reminder `14` days before | `apps/dispositions/services.py` |
| Disposition evidence limits | Max `5` files, `10 MB` each; extensions: `.png .jpg .jpeg .gif .pdf .txt .log .csv .json .xml .docx .xlsx .msg .eml .zip` | `apps/dispositions/services.py` |
| API pagination limits | Default `100`, max `1,000` rows per page | `apps/api/common.py` |
| Service account rate limit range | Default `600`/min (`1` to `100,000`) | `apps/api/models.py` |
| OAuth2 JWKS cache & clock leeway | `3,600` s cache, `60` s leeway, `10` s HTTP timeout | `apps/api/oauth.py` |
| Webhook delivery timeout & retries | `10` s timeout; retries at `1m, 5m, 30m, 2h, 12h` (6 attempts); stuck reclaim `5m`; retention `30d` | `apps/webhooks/services.py` |

---

## 3. Roles and capabilities

Defined once in `apps/accounts/roles.py` and displayed live at **Settings > Roles**.

| Capability | Description | Superadmin | Administrator | Operation | User |
|---|---|:---:|:---:|:---:|:---:|
| `users.manage` | Create users, assign roles, and reset passwords | ✓ | | | |
| `data.purge` | Purge all data, leaving Herald like a new install (**Settings > Purge all data**) | ✓ | | | |
| `service_accounts.manage` | Manage service accounts and API tokens | ✓ | ✓ | | |
| `webhooks.manage` | Manage outbound webhooks | ✓ | ✓ | | |
| `teams.manage` | Add and edit resolver teams and routing rules | ✓ | ✓ | | |
| `dispositions.decide` | Approve, reject, renew, revoke false positives (not own) | ✓ | ✓ | | |
| `settings.manage` | Change email and findings policy settings | ✓ | ✓ | | |
| `audit.view` | View the append-only audit log (only **Purge all data** deletes it) | ✓ | ✓ | | |
| `applications.manage` | Add, edit, delete applications and contacts | ✓ | ✓ | | |
| `imports.manage` | Upload, apply, and discard data imports | ✓ | ✓ | | |
| `notifications.send` | Email teams, record responses, escalate, close follow-ups | ✓ | ✓ | | |
| `applications.view_all` | View all applications (Users see only their contact apps) | ✓ | ✓ | ✓ | |
| `cloud_accounts.assign` | Add cloud accounts and assign them to App IDs | ✓ | ✓ | ✓ | |
| `servers.assign` | Assign servers without CMDB App ID; match Qualys hosts | ✓ | ✓ | ✓ | |
| `findings.hand_over` | Hand findings to a resolver team or back | ✓ | ✓ | ✓ | |
| `notifications.view` | View follow-ups, sent emails, and send batches | ✓ | ✓ | ✓ | |
| *(All signed-in users)* | View own scoped apps/teams/findings; request false positives | ✓ | ✓ | ✓ | ✓ |

---

## 4. Import columns and date formats

Header names are matched ignoring case, spaces, underscores, and punctuation (`re.sub(r"[^a-z0-9]", "", h.lower())`). Placeholder values treated as empty: `""`, `"-"`, `"'-"`, `"none"`, `"n/a"`, `"null"`.

### Accepted date / datetime formats (`apps/ingest/values.py`)

| Format | Example | Typical source |
|---|---|---|
| `%d %B %Y` | `15 December 2026` | Salus |
| `%d %b %Y` | `15 Dec 2026` | Salus / CSV |
| `%Y-%m-%d` | `2026-12-15` | ISO / Excel |
| `%Y-%m-%d %H:%M:%S` | `2026-12-15 12:51:00` | Excel datetime cell |
| `%Y-%m-%dT%H:%M:%S` | `2026-12-15T12:51:00` | ISO 8601 |
| `%b %d, %Y %I:%M %p` | `Dec 16, 2026 12:51 PM` | Qualys |
| `%b %d, %Y %I:%M:%S %p` | `Dec 16, 2026 12:51:30 PM` | Qualys |
| `%b %d, %Y` / `%B %d, %Y` | `Dec 16, 2026` / `December 16, 2026` | Exports |
| `%d/%m/%Y` / `%d-%b-%Y` | `16/12/2026` / `16-Dec-2026` | Regional exports |

### CMDB Servers (`apps/inventory/cmdb.py`)

| Field | Required | Accepted column headers |
|---|:---:|---|
| `name` | **Yes** | `name`, `Asset Name`, `hostname` |
| `app_id` | | `u_id`, `AppID`, `App ID` |
| `fqdn` | | `fqdn` |
| `ci_id` | | `u_ci_global_id`, `ci_id` |
| `ip_address` | | `ip_address`, `IP Address` (comma/semicolon/space separated; validated IPv4/IPv6) |
| `environment` | | `u_environment`, `Environment` |
| `sys_class` | | `sys_class_name`, `class` |
| `os`, `os_version` | | `os`, `os_version` |
| `operational_status`, `install_status` | | `operational_status`, `install_status` (`retired` or `non-operational` flags retired) |
| `hosting_model`, `location`, `assignment_group`, `owned_by`, `managed_by`, `company` | | `u_hosting_model`/`hosting_model`, `location`, `assignment_group`/`support_group`, `owned_by`, `managed_by`, `company` |
| *(All other columns)* | | Preserved verbatim in `Server.attributes` JSONB |

### Salus Cloud Findings (`apps/findings/salus.py`)

| Field | Required | Accepted column headers |
|---|:---:|---|
| `alert_id` | **Yes** | `Alert ID` |
| `account_id` | **Yes** | `Account ID`, `Subscription ID` |
| `asset_id` | **Yes** | `Asset ID` |
| `severity` | **Yes** | `Severity` (`Critical`, `High`, `Medium`/`Moderate`, `Low`, `Info`/`Informational`/`Negligible`) |
| `cve` | **Yes** | `CVE ID`, `CVE`, `Vulnerability ID` |
| `last_scan` | **Yes** | `Last Scan`, `Last Seen` |
| `account_name`, `csp` | | `Account Name`/`Subscription Name`; `CSP`/`Cloud Provider`/`Provider` (12-digit numeric ID defaults to `aws`) |
| `asset_type`, `alert_opened`, `slo_date` | | `Asset Type`; `Alert Opened`/`First Seen`; `SLO Date` |
| `cve_description`, `cve_link` | | `CVE Description`/`Description`; `CVE Link`/`Link` |
| `cluster`, `instance`, `repository`, `registry`, `image` | | `Cluster`, `Instance`, `Repository`, `Registry`, `Image`/`Image Tag` |
| `package`, `current_version`, `fixed_version`, `package_path` | | `Package`, `Current Version`/`Installed Version`, `Recommended Version`/`Fixed Version`, `Package Path` |
| `layer_id`, `layer_instruction` | | `Layer ID`, `Layer Instruction` (stored in `CloudFinding.details`) |
| `os`, `os_version`, `os_end_of_life`, `environment` | | `OS`, `OS Version`, `End of Life`/`OS End of Life`, `Environment` |
| `app_id`, `app_service`, `portfolio`, `service_area`, `data_classification` | | `App ID`/`AppID`, `App Service`/`Application Name`, `Service Portfolio`, `Service Area`, `Data Classification` |
| Org fields (`CloudAccount.attributes`) | | `CSB ID`, `CMS`, `Function`, `Participating Firm`, `Country` |
| OMNI contacts | | `OMNI Technical Contact`/`Technical Contact` (fills the Support team when Herald has none), `OMNI Group Contact`/`Group Contact` (Group contact). OMNI Business, CMS and Financial contacts are ignored |

### Applications and contacts (`apps/applications/importer.py`)

Uploaded on **Applications > Import**, not on the Imports page: it is checked and applied straight away, without the
worker. The columns match the Add application form, and the page offers an empty CSV and Excel template.

| Field | Required | Accepted column headers |
|---|:---:|---|
| `app_id` | **Yes** | `App ID`, `AppID`, `Application ID` |
| `name`, `service`, `department` | | `Name`/`Application name`; `Business service`/`Service`; `Department` |
| `support_name`, `support_emails` | | `Support team name`/`Support team`; `Support team email`/`Support team emails`/`Support email` |
| `owner_name`, `owner_emails` | | `Application owner`/`Owner`; `Application owner email`/`Application owner emails`/`Owner email` |
| `extra_emails` | | `Additional emails`/`Also notify`/`Additional email` (the form's Also notify) |
| `notes` | | `Notes` |

Several emails in one cell are separated by commas, semicolons, spaces or new lines. Each row is validated with the
Add application form (App ID characters, lengths, email addresses of at most 254 characters, a contact name only with
an email); an App ID used on two rows (ignoring capitals) is an error. If any row has an error nothing is imported. App
IDs already in Herald are updated (the default: filled cells replace the current value, empty cells keep it, and an
email cell with only separators counts as empty) or skipped, as chosen on upload. Emails are compared as sets and text
ignoring line endings (`\r\n` or `\n`), so neither alone makes a row an **Update**. Changes go through
`create_application`, `update_application` and `set_contacts`, so the audit log, webhooks and "contacts managed in
Herald" behave as for a change made by hand.

### Resolver teams (`apps/teams/importer.py`)

Uploaded on **Resolver teams > Import** and checked and applied the same way as the application import (both use
`apps/core/bulk_import.py`: the file reader, the check, the preview and confirm pages, the templates and the limits).
The columns match the Add team form.

| Field | Required | Accepted column headers |
|---|:---:|---|
| `name` | **Yes** | `Team name`, `Team`, `Name`, `Resolver team` |
| `description` | | `Description`, `What they handle`, `Handles` |
| `emails` | | `Team email`, `Team emails`, `Email` |
| `escalation_name` | | `Escalation contact name`, `Escalation contact`, `Escalation name` |
| `escalation_email` | | `Escalation contact email`, `Escalation email` (one address) |
| `extra_emails` | | `Also notify`, `Additional emails`, `Additional email` |

A row matches an existing team by name, ignoring capitals; the same name on two rows is an error. Each row is
validated with the Add team form. Teams already in Herald are updated (filled cells replace the current value, empty
cells keep it; the name is never changed) or skipped. Changes go through `create_team` and `update_team`, and the file
is recorded as one `teams.imported` audit event.

Shared by both (`apps/core/bulk_import.py`): files are `.csv` (UTF-8, Windows-1252, or UTF-16 with a byte order mark;
a file with a NUL character is refused), `.xlsx` or `.xlsm`. The check is kept in the session with a fingerprint of
every row's plan and of the records it touches; **Import** takes a PostgreSQL advisory lock per kind of import, plans
again and imports only if the fingerprint still matches, else shows the check again. **Cancel** drops the check.

### Qualys Server Findings (`apps/findings/qualys.py`)

| Field | Required | Accepted column headers |
|---|:---:|---|
| `qid` | **Yes** | `QID` (numeric; stored as `QID-<n>`) |
| `severity` | **Yes** | `Severity` (`5`=Critical, `4`=High, `3`=Medium, `2`=Low, `1`=Info) |
| `last_detected` | **Yes** | `Last Detected` |
| `asset_id` | **Yes** | `Asset Id`, `Host ID` |
| `title`, `detection_type`, `status` | | `Title`; `Type Detected`/`Type` (`Confirmed`, `Potential`, `Information Gathered`/`Info`/`IG`); `Status`/`Vuln Status` (`NEW`, `ACTIVE`, `REOPENED`, `FIXED`) |
| `first_detected`, `last_fixed`, `last_reopened`, `times_detected` | | `First Detected`, `Last Fixed`, `Last Reopened`, `Times Detected` |
| `protocol`, `port` | | `Protocol`, `Port` (combined across rows as `443/TCP, 3389/TCP`) |
| `asset_name`, `ipv4`, `ipv6`, `os`, `tags`, `critical_score` | | `Asset Name`/`DNS`/`NetBIOS`, `Asset IPV4`/`IP`, `Asset IPV6`, `Operating System`/`OS`, `Asset Tags`, `Asset Critical Score` |
| `solution`, `threat`, `results`, `category`, `rti` | | `Solution`, `Threat`, `Results` (max 4,000 chars), `Category`, `RTI` (sets `kev=True` if CISA KEV present) |
| `qds`, `trurisk`, `patchable`, `published`, `patch_released`, `disabled`, `ignored` | | `QDS`, `TruRisk Score`, `Vuln Patchable`, `Published Date`, `Patch Released`, `Disabled`, `Ignored` |
| MITRE ATT&CK (`Vulnerability.attributes`) | | `MITRE ATT&CK TACTIC ID`, `MITRE ATT&CK TACTIC NAME`, `MITRE ATT&CK TECHNIQUE ID`, `MITRE ATT&CK TECHNIQUE NAME` |

---

## 5. Database tables and status enums

### Domain tables

| Table | Model | Key / Uniqueness | Purpose |
|---|---|---|---|
| `accounts_user` | `User` | `Lower(email)` unique | Herald users, roles, password policy flags |
| `core_sitesettings` | `SiteSettings` | Singleton `pk=1` | SMTP, rate/attachment caps, copy list, SLO/Not-seen/overdue policy |
| `core_auditevent` | `AuditEvent` | Append-only | Immutable audit trail of all actions & refusals |
| `applications_application` | `Application` | `Upper(app_id)` unique | Application registry |
| `applications_contact` | `Contact` | `(application, role, email)` unique | Application contacts (8 roles) |
| `applications_cloudaccount` | `CloudAccount` | `(provider, account_id)` unique | Cloud accounts & fallback App ID |
| `inventory_server` | `Server` | `name_key` unique | CMDB servers, `ip_addresses` GIN array, raw JSONB |
| `findings_vulnerability` | `Vulnerability` | `key` (`CVE-...` / `QID-<n>`) unique | Normalized CVE/QID catalogue |
| `findings_cloudfinding` | `CloudFinding` | `alert_id` unique | Salus cloud findings |
| `findings_qualyshost` | `QualysHost` | `qualys_id` unique | Qualys assets matched to CMDB `Server` |
| `findings_serverfinding` | `ServerFinding` | `(host, vulnerability)` unique | Qualys server findings (multi-port collapsed) |
| `ingest_importrun` | `ImportRun` | `pk` | Uploaded report metadata, status, summary |
| `ingest_stagedrow` | `StagedRow` | `(run, row_number)` | Per-row preview & apply staging |
| `ingest_stagedrecord` | `StagedRecord` | `(run, kind, key)` unique | Deduplicated reference records during import |
| `dashboard_findingtotal` | `FindingTotal` | `(source, app, owner, handed_over, severity)` | Prepared KPI totals |
| `dashboard_weeklyflow` | `WeeklyFlow` | `(source, app, owner, week)` | Prepared 13-week found/remediated trend |
| `dashboard_refresh` | `Refresh` | Singleton `pk=1` | Last dashboard recount timestamp & duration |
| `notifications_followup` | `FollowUp` | 1 open per `(app\|team, source)` | Follow-up conversations |
| `notifications_followupevent` | `FollowUpEvent` | `pk` | Follow-up timeline entries |
| `notifications_sendbatch` | `SendBatch` | `pk` | Single & bulk email batches |
| `notifications_notification` | `Notification` | `(batch, position)` unique | Individual email delivery records |
| `teams_resolverteam` | `ResolverTeam` | `UPPER(name)` unique (`resolverteam_name_unique_ci`) | Resolver teams: name, description, team email, escalation contact name and email, also notify |
| `teams_routingrule` | `RoutingRule` | Ordered by `(position, id)` | Automated routing rules (JSON conditions) |
| `teams_teamchange` | `TeamChange` | Indexed `(source, finding_id)` | Full hand-over history per finding |
| `dispositions_disposition` | `Disposition` | `pk` (+ M2M to cloud/server findings) | False positive & risk acceptance requests |
| `dispositions_evidence` | `Evidence` | `pk` | Binary evidence files stored in PostgreSQL |
| `dispositions_event` | `Event` | `pk` | Disposition lifecycle history |
| `api_serviceaccount` | `ServiceAccount` | `name` & non-empty `oauth_client_id` unique | API consumer accounts & rate limits |
| `api_apitoken` | `ApiToken` | `lookup` unique | SHA-256 hashed `hrd_` tokens |
| `api_ratewindow` | `RateWindow` | `service_account` PK | Shared 1-minute API rate limit counter |
| `webhooks_webhook` | `Webhook` | `pk` | Webhook endpoints & encrypted `whsec_` secrets |
| `webhooks_delivery` | `Delivery` | `pk` (`event_id` UUID) | Webhook delivery log & retry state (30d retention) |

System tables managed by packages: `procrastinate_*` (job queue), `axes_*` (login lockouts), `django_session`, `django_migrations`, `django_content_type`.

### Key status enums

- **`FindingStatus`:** `open`, `remediated`
- **`Severity`:** `5` (Critical), `4` (High), `3` (Medium), `2` (Low), `1` (Info)
- **`DetectionType`:** `confirmed`, `potential`, `information`
- **`MatchMethod`:** `name`, `ip`, `manual`, `""` (not matched)
- **`ImportStatus`:** `queued`, `reading`, `preview`, `applying`, `applied`, `discarded`, `failed`
- **`RowAction`:** `new`, `updated`, `reopened`, `remediated`, `unchanged`, `skipped`, `rejected`
- **`FollowUpStatus`:** `waiting`, `responded`, `escalated`, `closed`
- **`BatchStatus`:** `queued`, `running`, `paused`, `done`, `cancelled`
- **`NotificationStatus`:** `waiting`, `sending`, `sent`, `failed`, `skipped`, `check`
- **`Disposition.Status`:** `pending`, `approved`, `rejected`, `withdrawn`, `revoked`, `expired`, `cleared`
- **`DeliveryStatus`:** `pending`, `sending`, `delivered`, `failed`

---

## 6. URL routes

| Prefix | Key paths | Purpose |
|---|---|---|
| `/` | `/`, `/healthz`, `/dashboard/refresh/` | Dashboard home, container health check, manual recount |
| `/accounts/` | `login/`, `logout/`, `password/change/`, `password/reset/…` | Local sign-in, password change & reset |
| `/oidc/` | `authenticate/`, `callback/` | OpenID Connect SSO (404 when disabled) |
| `/applications/` | `""`, `new/`, `lookup/`, `import/`, `import/apply/`, `import/template.csv`, `import/template.xlsx`, `<app_id>/`, `<app_id>/edit/`, `<app_id>/delete/` | Applications & contacts (contacts are edited on the application's form) |
| `/cloud-accounts/` | `""`, `new/`, `<pk>/`, `<pk>/assign/` | Cloud accounts & App ID assignment |
| `/servers/` | `""`, `lookup/`, `<pk>/`, `<pk>/assign/` | CMDB servers & manual App ID assignment |
| `/cloud-findings/` | `""`, `export.csv`, `<alert_id>/` | Cloud findings list, CSV export, detail |
| `/server-findings/` | `""`, `export.csv`, `hosts/`, `hosts/<pk>/match/`, `<pk>/` | Server findings list, CSV export, Qualys host matching, detail |
| `/imports/` | `""`, `<pk>/`, `<pk>/status/`, `<pk>/apply/`, `<pk>/discard/`, `<pk>/rejected.csv` | Upload, live status polling, preview, apply/discard, rejected CSV |
| `/notifications/` | `""`, `follow-ups/<pk>/…`, `send/`, `notify/<app_id>/`, `batches/…`, `emails/` | Follow-ups, bulk/single send, live batches, sent email log |
| `/teams/` | `""`, `new/`, `import/`, `import/apply/`, `import/template.csv`, `import/template.xlsx`, `hand-over/`, `rules/…`, `<pk>/`, `<pk>/edit/`, `<pk>/delete/`, `<pk>/notify/` | Resolver teams, manual hand-over, routing rules |
| `/false-positives/` | `""`, `new/`, `export.csv`, `evidence/<pk>/`, `<pk>/`, `<pk>/<action>/` | Dispositions, evidence downloads, scanner CSV export |
| `/settings/` | `policy/`, `email/`, `email/test/`, `users/…`, `roles/`, `service-accounts/…`, `api-tokens/<pk>/revoke/`, `webhooks/…`, `audit/`, `purge/` | All settings & administration (`purge/` is Superadmin only) |
| `/api/v1/` | `docs`, `openapi.json`, `health`, `me`, `lookup`, `applications/…`, `servers/…`, `cloud-accounts/…`, `cloud-findings/…`, `server-findings/…`, `dashboard`, `dispositions/…`, `resolver-teams` | REST API v1 (see [API guide](api/README.md)) |

---

## 7. Management commands & background jobs

### Management commands

| Command | Purpose |
|---|---|
| `python manage.py bootstrap` | Idempotently creates `SiteSettings (pk=1)` (with `HERALD_SMTP_*` defaults on first creation) and the initial Superadmin if none exists. Run automatically by `web` on startup. |
| `python manage.py export_openapi [--output PATH] [--check]` | Writes (or checks) `docs/api/openapi.json` from Django Ninja's schema. |
| `python manage.py procrastinate worker` | Runs the background job worker across all queues and periodic schedules. |
| `python manage.py axes_reset_username <email>` | Unlocks a user locked out after failed sign-in attempts. |
| `python manage.py changepassword <email>` | Resets a user's password from the CLI. |

### Procrastinate queues, tasks, and UTC cron schedules

| Queue | Task | Lock / Retry | Schedule (UTC) |
|---|---|---|---|
| `imports` | `read_import(run_id)`, `apply_import(run_id)` | Advisory lock per import kind | On upload / Apply |
| `email` | `send_batch(batch_id)` | `lock="email-sender"` (60s slices) | On notify / remind / escalate |
| `email` | `send_password_reset_email(user_id)`, `email_requester(disposition_id, ...)` | `retry=3` | On reset / disposition event |
| `dashboard` | `refresh_dashboard()` | `queueing_lock` & `lock="dashboard-refresh"` | After data/policy changes |
| `dashboard` | `dashboard_new_day()` | `queueing_lock="dashboard-rollover"`, `lock="dashboard-refresh"` | `*/15 * * * *` (every 15 min) |
| `routing` | `apply_routing_rules()` | `queueing_lock` & `lock="routing-apply"` | After imports / rule / owner changes |
| `routing` | `apply_routing_rules_daily()` | `queueing_lock="routing-daily"`, `lock="routing-apply"` | `30 2 * * *` (02:30 UTC daily) |
| `dispositions` | `sync_dispositions()` | `queueing_lock` & `lock="dispositions-sync"` | After imports / approvals |
| `dispositions` | `dispositions_daily()` | `queueing_lock="dispositions-daily"`, `lock="dispositions-sync"` | `15 3 * * *` (03:15 UTC daily) |
| `webhooks` | `deliver_webhook(delivery_id)` | Exponential retry (`1m, 5m, 30m, 2h, 12h`) | On `webhooks.emit(...)` |
| `webhooks` | `prune_webhook_deliveries()` | `queueing_lock="webhooks-prune"` | `17 3 * * *` (03:17 UTC daily) |

---

## 8. Webhook events & Audit log actions

### Outbound webhook events (`apps/webhooks/models.py`)

| Event | Trigger |
|---|---|
| `import.applied` | CMDB, Salus, or Qualys import applied (`import_id`, `kind`, `applied_at`, `counts`) |
| `application.changed` | Application created, edited, deleted, or contacts modified (`app_id`, `change`) |
| `ownership.changed` | Manual App ID assignment on cloud account/server, Qualys host match, or manual finding hand-over |
| `disposition.changed` | Disposition approved, rejected, renewed, revoked, or expired |
| `ping` | Manual test triggered from **Settings > Webhooks** |

### Audit log actions (`core_auditevent.action`)

- **Authentication:** `auth.login`, `auth.login_failed`, `auth.logout`, `auth.locked_out`, `auth.sso_failed`, `auth.password_changed`, `auth.password_reset_link_sent`, `auth.password_reset_completed`
- **Users:** `user.created`, `user.updated`, `user.temporary_password_set`, `user.reset_link_requested`
- **Settings:** `settings.email_updated`, `settings.policy_updated`, `settings.test_email_sent`
- **Purge all data:** `data.purged` (the only entry left after a purge: who, when, from where, and the rows deleted per group, uploaded files removed and queued jobs cancelled), `data.purge_refused` (wrong password on the purge form)
- **Applications & ownership:** `application.created`, `application.updated`, `application.deleted`, `contact.added`, `contact.updated`, `contact.removed`, `applications.imported` (one per import file, with its counts; each application change is also recorded on its own), `cloud_account.created`, `cloud_account.assigned`, `server.assigned`, `qualys_host.matched`
- **Imports:** `import.uploaded`, `import.apply_requested`, `import.applied`, `import.discarded`, `import.failed`
- **Notifications & follow-ups:** `notifications.queued`, `notifications.batch_paused`, `notifications.batch_resumed`, `notifications.batch_cancelled`, `follow_up.response`, `follow_up.remark`, `follow_up.closed`
- **Resolver teams & routing:** `team.created`, `team.updated`, `team.deleted`, `teams.imported` (one per import file, with its counts; each team change is also recorded on its own), `findings.handed_over`, `findings.follow_rules` *(plus routing rule actions)*
- **Dispositions:** `disposition.requested`, `disposition.withdrawn`, `disposition.approved`, `disposition.rejected`, `disposition.renewed`, `disposition.revoked`, `disposition.expired`
- **API & Webhooks:** `service_account.created`, `service_account.updated`, `service_account.enabled`, `service_account.disabled`, `api_token.created`, `api_token.revoked`, `api_token.refused`, `api_oauth.refused`, `api.rate_limited`, `webhook.created`, `webhook.updated`, `webhook.deleted`, `webhook.secret_rotated`, `webhook.test_sent`, `webhook.redelivered`, `webhook.delivery_failed`

---

## 9. Pinned dependencies

### Runtime (`requirements.txt`)
`Django==5.2.20`, `psycopg[binary]==3.3.10`, `gunicorn==27.0.1`, `django-ninja==1.8.0`, `procrastinate[django]==3.12.0`, `django-axes==9.1.0`, `django-csp==4.0`, `cryptography==51.0.1`, `whitenoise==6.12.0`, `openpyxl==3.1.5`, `mozilla-django-oidc==5.0.2`, `pyjwt[crypto]==2.15.1`

### Development (`requirements-dev.txt`)
`pytest==9.2.0`, `pytest-django==4.14.0`, `factory-boy==3.3.3`, `ruff==0.17.7`

### Vendored frontend assets (`static/vendor/`)
Bootstrap `5.3.9`, Bootstrap Icons `1.13.2`, htmx `2.0.11`.
