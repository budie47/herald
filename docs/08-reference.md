# 8. Reference

Look-up tables for developers, support staff, and administrators.

## 8.1 Configuration settings

Set these in `/opt/herald/.env`. After changing one, run:

```bash
sudo docker compose up -d db web worker
```

### Application

| Setting | Default | Required in production | Purpose |
|---|---|---|---|
| `DJANGO_SECRET_KEY` | **None** | **Always** | Signing key, also used to derive the SMTP password encryption key. Published placeholders are refused |
| `DJANGO_DEBUG` | `0` | Keep `0` | `1` shows detailed errors. **Never use in production** |
| `DJANGO_ALLOWED_HOSTS` | `localhost,127.0.0.1` | **Yes** | Comma-separated server names |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | Localhost addresses | **Yes** | Full origins, such as `https://herald.company.com` |
| `HERALD_SITE_URL` | `http://localhost:8000` | **Yes** | Base address for links in emails |
| `HERALD_PORT` | `8000` | **Yes** | Published address. Use `127.0.0.1:8000` behind Nginx, or `8000` for [testing without Nginx](03-installation.md#317-testing-without-nginx) |

### HTTPS

All are off by default. Turn them on when Herald is behind an HTTPS proxy.

| Setting | Recommended | Purpose |
|---|---|---|
| `DJANGO_SECURE_PROXY_SSL_HEADER` | `1` | Trusts `X-Forwarded-Proto`. **Only safe when Herald is reachable solely through the proxy** |
| `DJANGO_SESSION_COOKIE_SECURE` | `1` | HTTPS-only session cookie |
| `DJANGO_CSRF_COOKIE_SECURE` | `1` | HTTPS-only CSRF cookie |
| `DJANGO_SECURE_SSL_REDIRECT` | `1` | Redirects HTTP to HTTPS. Requires the proxy setting |
| `DJANGO_SECURE_HSTS_SECONDS` | `3600`, then `31536000` | Tells browsers to keep using HTTPS |
| `DJANGO_SECURE_HSTS_INCLUDE_SUBDOMAINS` | `0` | Applies HSTS to **every** subdomain |
| `DJANGO_SECURE_HSTS_PRELOAD` | `0` | Requests browser preload-list eligibility |

### Database

| Setting | Default | Purpose |
|---|---|---|
| `POSTGRES_DB` | `herald` | Database name |
| `POSTGRES_USER` | `herald` | Database user |
| `POSTGRES_PASSWORD` | **None, required** | Applied only when the database is first created |

### First run

| Setting | Default | Purpose |
|---|---|---|
| `SUPERADMIN_EMAIL` | `admin@herald.local` | First account's email |
| `SUPERADMIN_PASSWORD` | Empty | First account's temporary password. Needed only until a Superadmin exists |
| `HERALD_SMTP_HOST` | `mailpit` | Initial SMTP host |
| `HERALD_SMTP_PORT` | `1025` | Initial SMTP port |
| `HERALD_SMTP_SECURITY` | `none` | `starttls`, `ssl`, or `none` |
| `HERALD_SMTP_SENDER` | `herald@herald.local` | Initial sender |

### Resources

| Setting | Default | Purpose |
|---|---|---|
| `DB_MEMORY` | `1g` | Database memory limit |
| `WEB_MEMORY` | `384m` | Web memory limit |
| `WORKER_MEMORY` | `384m` | Worker memory limit |
| `PG_SHARED_BUFFERS` | `256MB` | PostgreSQL cache |
| `PG_CACHE_SIZE` | `768MB` | PostgreSQL's estimate of available cache |
| `PG_WORK_MEM` | `16MB` | Memory per sort or join |
| `PG_MAINTENANCE_MEM` | `128MB` | Memory for index builds and vacuum |
| `MAILPIT_UI_PORT` | `8025` | Development mail viewer port |

### Internal

| Setting | Set by | Purpose |
|---|---|---|
| `POSTGRES_HOST`, `POSTGRES_PORT` | Compose | Database location. Herald requires PostgreSQL |
| `HERALD_UPLOAD_DIR` | Compose | Temporary upload folder |
| `HERALD_RUN_MIGRATIONS` | Compose | `1` for web, `0` for worker |
| `HERALD_ENCRYPTION_KEY` | **Not passed by Compose** | See [finding O1](07-code-review.md#finding-o1) |

## 8.2 Scan import columns

Headers are matched ignoring **case, spaces, and underscores**. Order doesn't matter. Unknown columns are ignored and
listed on the import page.

| # | Column | Type | Notes |
|---|---|---|---|
| 1 | CSB ID | Text | Up to 100 characters |
| 2 | **Alert ID** | Text | **Required.** Unique across all accounts. Up to 200 |
| 3 | Last Scan | Date | Needed for lifecycle decisions |
| 4 | Severity | Text | Critical, High, Medium, Low |
| 5 | Alert Opened | Date | Becomes First Seen |
| 6 | Days Open | Number | Read, then recalculated by Herald |
| 7 | SLO Date | Date | If blank, calculated from Settings |
| 8 | Exception | Yes/No | See [finding D4](07-code-review.md#finding-d4) |
| 9 | Exception RITM | Text | Up to 100 |
| 10 | **Account ID** | Text | **Required.** AWS account or Azure subscription. **Rows containing `/` are rejected** |
| 11 | **Account Name** | Text | **Required.** Up to 255 |
| 12 | Provider | Text | Recognized automatically if blank |
| 13 | Enviroment | Text | **Spelled this way in the real export.** `Environment` also works |
| 14 | Asset ID | Text | Needed for automatic remediation. Up to 500 |
| 15 | Asset Type | Text | |
| 16 | CVE ID | Text | Up to 100 |
| 17 | CVE Description | Text | |
| 18 | CVE Link | Text | Up to 500 |
| 19 | Cluster | Text | |
| 20 | Namespace | Text | |
| 21 | Instance | Text | |
| 22 | Repository | Text | |
| 23 | Registry | Text | |
| 24 | Image | Text | |
| 25 | Image Tag | Text | |
| 26 | Image Created | Date | |
| 27 | Package | Text | |
| 28 | Current Version | Text | |
| 29 | Recommended Version | Text | |
| 30 | Package Path | Text | |
| 31 | Layer ID | Text | |
| 32 | Layer Instruction | Text | |
| 33 | OS | Text | |
| 34 | OS Version | Text | |
| 35 | OS End of Life | Date | |
| 36 | Participating Firm | Text | |
| 37 | Country | Text | |
| 38 | CMS | Text | |
| 39 | Function | Text | |
| 40 | App ID | Text | Optional. Converted to uppercase. Up to 100. **Rows containing `/` are rejected** |
| 41 | App Service | Text | Used as the application name |
| 42 | Business Service | Text | |
| 43 | Department | Text | |
| 44 | Service Line | Text | |
| 45 | Data Classification | Text | |
| 46 | Data Qualification | Text | |

**Accepted alternative headers:** `Environment`, `CVE`, `RITM`, `RITM Number`, `Subscription ID` (Account ID),
`Subscription Name` (Account Name), `Cloud Provider` (Provider).

**Treated as blank:** an empty cell, `-`, `n/a`, `na`, `none`, `null`, `nan`, `unknown`.

### Date formats

| Format | Example | Safe? |
|---|---|---|
| Excel date cell | | **Yes** |
| ISO | `2026-11-05`, `2026-11-05T08:30:00Z` | **Yes** |
| Compact | `20261105` | Yes |
| Month name | `5 Nov 2026`, `Nov 5, 2026` | Yes |
| Dotted day first | `05.11.2026` | Yes |
| All-number, year last | `25/05/2026`, `05/25/2026`, `11/05/2026` | **Order comes from the file** |

For all-number dates, the first value that can only be read one way sets the order for that file, and rows contradicting
it are rejected. If nothing settles it, the file fails until you choose **Date order** at upload. Dates with no year are
rejected.

Dates without a time zone are treated as **UTC**.

## 8.3 Contact template columns

| Column | Stored in | Rules |
|---|---|---|
| **APP ID** | `app_id` | **Required.** Uppercased. No `/`. Up to 100 |
| Name | `name` | Up to 200 |
| Team Name | `support_team` | Up to 200 |
| Team Email | `support_emails` | One or more, separated by `;`, comma, or space |
| Owner Name | `owner_name` | Up to 200 |
| Owner Email | `owner_email` | **One address only** |
| Additional Emails List | `extra_emails` | One or more |
| Business Service | `business_service` | Up to 200 |
| Department | `department` | Up to 200 |
| Notes | `notes` | Up to 5,000. Internal only |

- All 10 columns must be present. `Additional Emails` is accepted too.
- A **blank** cell keeps the existing value. **`CLEAR`** removes it.
- Files can be up to **10 MB** and **20,000 rows**.

## 8.4 Pages

| Address | Page | Access |
|---|---|---|
| `/` | Dashboard | Signed in, scoped by role |
| `/login/`, `/logout/` | Sign in and out | Everyone |
| `/password/change/` | Change password | Signed in |
| `/password/forgot/` | Forgot password | Everyone |
| `/applications/` | Applications, Containers tab | Signed in, scoped |
| `/applications/?tab=servers` | Applications, Servers tab | Signed in, scoped |
| `/applications/new/` | Add application | Administrator |
| `/applications/contacts/` | Bulk contact import | Administrator |
| `/applications/contacts/<id>/` | Contact preview and result | Administrator |
| `/applications/<app_id>/` | Application detail. Its cloud account list uses `acct_q`, `acct_page` and `acct_per_page` | Contacts of that app, or Operation and above |
| `/applications/<app_id>/edit/` | Edit application | Administrator |
| `/applications/<app_id>/delete/` | Delete application | Administrator |
| `/applications/<app_id>/export.csv` | Export alerts | Contacts of that app, or Operation and above |
| `/applications/<app_id>/sends/` | The **Emails sent from this page** card, refreshed by the page. `?module=servers` for the Servers tab | Contacts of that app, or Operation and above |
| `/cloud-accounts/` | Cloud Accounts | Operation and above |
| `/cloud-accounts/<account_id>/` | Account detail | Operation and above |
| `/imports/` | Upload Data (in the **Cloud Accounts** menu) | Administrator |
| `/imports/<id>/` | Import detail | Administrator |
| `/applications/<app_id>/servers/` | Application, Servers tab. Its server list uses `srv_q`, `srv_page` and `srv_per_page` | Contacts of that app, or Operation and above |
| `/applications/<app_id>/servers/export.csv` | Export server vulnerabilities | Contacts of that app, or Operation and above |
| `/dashboard/servers/` | Server dashboard | Signed in, scoped by role |
| `/servers/` | Servers, and **Unassigned servers** (`?state=unassigned`) | Signed in, scoped. Assigning needs Operation and above |
| `/servers/<id>/` | Server page | Contacts of its app, or Operation and above |
| `/servers/imports/` | Upload MFS12 / Qualys | Administrator |
| `/servers/imports/<id>/` | Server import detail | Administrator |
| `/servers/cmdb/` | CMDB inventory | Administrator |
| `/servers/cmdb/<id>/` | CMDB preview and result | Administrator |
| `/notifications/` | Notification log, Emails tab | Signed in, scoped |
| `/notifications/batches/` | Notification log, Batches tab. `?source=single`, `escalation` or `all` (the default is bulk sends) | Operation and above |
| `/notifications/batches/<id>/` | One batch and its checklist. `?show=failed` (or `waiting`, `sent`, `skipped`, `check`, `cancelled`) filters it | Operation and above |
| `/notifications/batches/<id>/pause/`, `resume/`, `cancel/`, `retry/` | Batch buttons (POST only) | Administrator |
| `/notifications/batches/<id>/items/<item>/send-again/` | **Send again** on a **Check** row (POST only) | Administrator |
| `/applications/notify/check/` | The check page before a bulk send (POST only) | Administrator |
| `/settings/general/` | General settings | Administrator |
| `/settings/email/` | Email settings | Administrator |
| `/settings/users/` | Users list | Administrator |
| `/settings/users/new/` | Add user | **Superadmin** |
| `/settings/users/<id>/` | Edit user | **Superadmin** |
| `/settings/roles/` | Roles | Administrator |
| `/teams/` | Resolver teams. `?module=containers` or `servers` | Signed in. Users see the teams that list their email |
| `/teams/new/`, `/teams/<id>/edit/`, `/teams/<id>/delete/` | Add, edit, delete a team | Administrator |
| `/teams/<id>/` | A team's page: what it handles, its follow-up and emails. `?module=` as above | Members of that team, or Operation and above |
| `/teams/<id>/export.csv` | Export what the team handles | Members of that team, or Operation and above |
| `/teams/<id>/notify/` | **Send to team** (POST only) | Administrator |
| `/teams/<id>/sends/` | The team page's sending card, refreshed by the page | Members of that team, or Operation and above |
| `/reassign/` | Hand ticked vulnerabilities to a team, back to the application team, or to the rules (POST only) | Operation and above |
| `/history/<module>/<id>/` | **Handled by** history of one finding | Anyone who can see the finding |
| `/settings/routing/` | Routing rules (the **Routing rules** tab of Resolver teams). `?module=` as above | Administrator |
| `/settings/routing/new/`, `/settings/routing/<id>/` | Add or edit a rule, with its preview | Administrator |
| `/settings/routing/<id>/toggle/`, `move/`, `delete/` | Turn on or off, move up or down, delete (POST only) | Administrator |
| `/false-positives/` | False positives. `?tab=pending`, `approved`, `expiring` or `closed` | Signed in, scoped |
| `/false-positives/new/` | Ask for a false positive or risk acceptance, from ticked findings | Anyone who can see those findings |
| `/false-positives/<id>/` | One request: findings, evidence, history and decisions | The requester, its applications' or team's members, or Operation and above |
| `/false-positives/<id>/approve/`, `reject/`, `renew/`, `revoke/` | Decisions (POST only) | Administrator, not the requester |
| `/false-positives/<id>/withdraw/` | Withdraw a waiting request (POST only) | The requester |
| `/false-positives/evidence/<id>/` | Download an evidence file | As for the request |
| `/false-positives/export.csv` | Every finding covered by an approval now | Signed in, scoped |

## 8.5 Default business values

| Setting | Default | Where to change |
|---|---|---|
| Not seen after | 90 days | Settings > General |
| Follow-up overdue after | 5 calendar days | Settings > General |
| Keep full remediated details | 90 days | Settings > General |
| Automatic archiving | Off | Settings > General |
| SLO: Critical | 15 days | Settings > General |
| SLO: High | 30 days | Settings > General |
| SLO: Medium | 90 days | Settings > General |
| SLO: Low | 180 days | Settings > General |
| Show handed-over vulnerabilities to application teams | On | Settings > General |
| Largest email attachment | 10 MB | Settings > Email Setting |
| Emails per minute | 20 | Settings > Email Setting |
| False positive review date | 90 days from the request | Chosen on each request, up to 180 days |

### Fixed values in code

| Value | Number | Where |
|---|---|---|
| Alerts listed in an email | 10 | `vulns/notify.py`, `EMAIL_TABLE_LIMIT` |
| Longest a bulk send runs before letting other jobs go first | 60 seconds | `vulns/batches.py`, `SLICE_SECONDS` |
| Largest lists shown on the check page | 5 | `vulns/batches.py`, `LARGEST_SHOWN` |
| How long a finished single send stays on its application's page | 5 minutes | `vulns/batches.py`, `RECENT_SINGLE_MINUTES` |
| Largest scan upload | 512 MB | `herald/settings.py`, `UPLOAD_MAX_BYTES` |
| Read batch size | 5,000 rows | `vulns/lifecycle.py`, `BATCH_SIZE` |
| Large remediation warning | 20% | `vulns/lifecycle.py`, `LARGE_REMEDIATION_SHARE` |
| Confirmation word | `REMEDIATE` | `vulns/lifecycle.py`, `CONFIRM_WORD` |
| Search timeout | 10 seconds | `vulns/queries.py`, `SEARCH_TIMEOUT_MS` |
| "All rows" page option | Up to 500 rows | `vulns/queries.py`, `ALL_ROWS_LIMIT` |
| Inline assignment limit | 20,000 alerts | `vulns/assignment.py`, `INLINE_ALERT_LIMIT` |
| App ID picker results | 20 | `vulns/assignment.py`, `SEARCH_LIMIT` |
| Job attempts | 2 | `vulns/jobs.py`, `MAX_ATTEMPTS` |
| Contact file limits | 10 MB, 20,000 rows | `vulns/contacts.py` |
| Password reset link | 24 hours | `herald/settings.py` |
| Vulnerabilities handed over in one action | 500 | `vulns/teams.py`, `MAX_REASSIGN` |
| Vulnerabilities listed in a team email | 10 | `vulns/teams.py`, `EMAIL_TABLE_LIMIT` |
| Conditions per routing rule, values per condition | 10, 200 | `vulns/routing.py`, `MAX_CONDITIONS`, `MAX_VALUES` |
| Sample findings in a rule's preview | 10 | `vulns/routing.py`, `SAMPLE_SIZE` |
| Findings in one false positive request | 500 | `vulns/dispositions.py`, `MAX_FINDINGS` |
| Longest review date | 180 days | `vulns/dispositions.py`, `REVIEW_MAX_DAYS` |
| Review-date reminder | 14 days before | `vulns/dispositions.py`, `REMINDER_DAYS` |
| Evidence files | 5 per request, 10 MB each | `vulns/dispositions.py`, `EVIDENCE_MAX_FILES`, `EVIDENCE_MAX_BYTES` |
| CMDB file | 100 MB | `servers/inventory.py`, `MAX_FILE_BYTES` |

## 8.6 Commands

Run with `sudo docker compose exec web python manage.py <command>`.

| Command | Purpose |
|---|---|
| `migrate` | Apply database changes. Runs automatically at startup |
| `migrate --check` | Report whether migrations are pending |
| `bootstrap` | Create default roles, settings, and the first Superadmin. Safe to rerun |
| `run_worker` | Start the background worker. Already run by the `worker` service |
| `sample_data --out <folder>` | Write three fake scan files |
| `sample_data --load` | Load fake data, **only into an empty database** |
| `changepassword <email>` | Set a user's password |
| `test` | Run the automated tests |
| `check --deploy` | List production security warnings |
| `shell` | Open a Python console. **Use with care on live data** |

## 8.7 Database tables

### Live data

| Table | Stores |
|---|---|
| `vulns_vulnerability` | One row per alert |
| `vulns_application` | App ID catalog and contacts |
| `vulns_cloudaccount` | AWS accounts and Azure subscriptions, with counters |
| `vulns_asset` | Assets and their newest scan |
| `vulns_cverecord` | Shared CVE details |
| `vulns_packagerecord` | Shared package details |
| `vulns_alertcontext` | Shared image, runtime, and business details |
| `vulns_alertsummary` | Prepared dashboard totals |
| `servers_server` | Servers from CMDB and scans, with their App ID and open counts |
| `servers_serverfinding` | One row per server + QID |
| `servers_serversummary` | Prepared server totals |
| `vulns_resolverteam` | Resolver teams and their contacts |
| `vulns_routingrule` | Routing rules, their conditions and order |
| `vulns_disposition` | False positive and risk acceptance requests, with the findings they cover (`vulns_disposition_vulns`, `vulns_disposition_server_findings`) |
| `vulns_dispositionevidence` | Evidence files, stored as bytes |

### Workflow and history

| Table | Stores |
|---|---|
| `vulns_followup` | Notification cycles |
| `vulns_followupevent` | Timeline entries |
| `vulns_notification` | Every email attempt, including what was attached |
| `vulns_sendbatch` | Bulk sends |
| `vulns_senditem` | One row per application in a bulk send, with its result |
| `vulns_accountassignment` | Assignment history |
| `vulns_teamassignment` | Every change of who handles a finding, by person or rule |
| `vulns_dispositionevent` | Each step of a false positive request |
| `vulns_importrun` | Each import |
| `vulns_importfile` | Files in an import |
| `vulns_rejectedrow` | Rows that couldn't be read |
| `vulns_contactimport` | Contact file uploads |
| `vulns_contactimportrow` | Row-level contact changes |
| `vulns_legacyupload` | History from before import runs existed |
| `servers_serverassignment` | Manual server App ID history |
| `servers_serverimport`, `servers_serverimportfile`, `servers_serverrejectedrow` | Server imports, their files and unreadable rows |
| `servers_inventoryimport`, `servers_inventoryrow` | CMDB uploads and their preview rows |

### Temporary and system

| Table | Stores |
|---|---|
| `vulns_stagedalert` | Draft rows. **Unlogged**, so cleared after a database crash |
| `vulns_plannedremediation` | The preview of what will be remediated |
| `servers_stagedserverfinding`, `servers_stagedqualysrow`, `servers_serverplannedremediation` | Server draft rows and their preview |
| `vulns_job` | Background job queue |
| `core_appsettings`, `core_emailsettings` | System settings |
| `accounts_user`, `accounts_role` | Users and roles |
| `django_*`, `auth_*` | Django's internal tables |

### Status values

| Field | Values |
|---|---|
| Alert `status` | `open`, `remediated` |
| Summary `status` | `open`, `remediated`, `false_positive`, `risk_accepted` (approved findings, not counted) |
| Disposition `kind` | `false_positive`, `risk_accepted` |
| Disposition `status` | `pending`, `approved`, `rejected`, `withdrawn`, `revoked`, `expired`, `cleared` |
| Disposition `scope` | `findings`, `app`, `everywhere` |
| Disposition `reason` | `not_installed`, `backported`, `wrong_version`, `unreachable`, `other` |
| Disposition event `action` | `requested`, `approved`, `rejected`, `withdrawn`, `renewed`, `revoked`, `expired`, `cleared`, `came_back`, `reminded` |
| Routing rule `module` | `containers`, `servers` |
| Import `status` | `draft`, `finalized`, `discarded` |
| Import file `status` | `queued`, `processing`, `done`, `failed` |
| Job `status` | `queued`, `running`, `done`, `failed` |
| Follow-up `status` | `waiting`, `responded`, `escalated`, `closed` |
| Notification `kind` | `direct`, `support`, `reminder`, `escalation` |
| Notification `status` | `sent`, `failed` |
| Send batch `status` | `queued`, `running`, `paused`, `done` |
| Send batch `source` | `bulk`, `single`, `escalation` |
| Send item `status` | `waiting`, `sending`, `sent`, `failed`, `skipped`, `check`, `cancelled` |
| Contact import `status` | `preview`, `applied` |
| Contact row `action` | `new`, `updated`, `unchanged`, `rejected` |

## 8.8 Python dependencies

| Package | Version | Why Herald uses it |
|---|---|---|
| Django | 5.2.19 (LTS) | Web framework |
| psycopg[binary] | 3.2.3 | PostgreSQL driver, including bulk `COPY` |
| gunicorn | 23.0.0 | Production web server |
| openpyxl | 3.1.5 | Reads and writes Excel files |
| python-dateutil | 2.9.0.post0 | Parses unusual date formats |
| cryptography | 50.0.2 | Encrypts the SMTP password |
| whitenoise | 6.8.2 | Serves static files |

## 8.9 Rebuilding the PDF

The PDF is generated from these Markdown files, with the Mermaid diagrams drawn as pictures. If your team changes
them, ask a developer to convert them with any Markdown-to-PDF tool that supports Mermaid diagrams, or read the
Markdown in an editor that renders Mermaid.
