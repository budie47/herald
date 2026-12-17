# Development Guide

How Herald 2 is structured, local setup, engineering conventions, the UI kit, testing, and CI. Read [How Herald works](concepts.md) for the domain and [Architecture](architecture.md) for system internals.

---

## 1. Stack

- **Backend:** Python 3.12, Django 5.2 LTS, PostgreSQL 16 (`psycopg[binary]` 3.3), Django Ninja 1.8 (`/api/v1/`), Procrastinate 3.12 (PostgreSQL job queue), `django-axes`, `django-csp`, `mozilla-django-oidc`, `PyJWT`, `cryptography`, `openpyxl`.
- **Frontend:** Django templates + Bootstrap 5.3.9 + Bootstrap Icons 1.13.2 + htmx 2.0.11 served locally via WhiteNoise — **no Node.js build step, no external CDN**.
- **Quality & CI:** `pytest`, `pytest-django`, `factory-boy`, `ruff`, GitHub Actions (`.github/workflows/ci.yml`).

---

## 2. Repository layout

```text
herald/                 Django project: settings (base, dev, prod, test), urls.py, wsgi.py
apps/
  accounts/             User model, 4 roles & 15 capabilities (roles.py), sign-in, OIDC SSO (sso.py), Axes, users UI
  core/                 SiteSettings, AuditEvent, Fernet crypto, CSV-safe streaming, SMTP, nav badges, templatetags/herald.py
  applications/         Application, Contact, CloudAccount
  inventory/            CMDB Server model & CMDB import adapter (cmdb.py)
  ingest/               ImportRun, StagedRow, StagedRecord, streaming CSV/Excel reader (reader.py), values.py, pipeline
  findings/             Vulnerability, CloudFinding, QualysHost, ServerFinding, Salus & Qualys adapters, SLO policy (policy.py)
  dashboard/            FindingTotal, WeeklyFlow, Refresh prepared totals & dashboard views
  notifications/        SendBatch, Notification, FollowUp, FollowUpEvent, rate-limited email builder & worker
  teams/                ResolverTeam, RoutingRule, TeamChange, set-based routing engine (routing.py)
  dispositions/         Disposition, Evidence, Event, four-eyes workflow & daily expiry/reminder sync
  api/                  Django Ninja API v1 (api.py, directory.py, findings.py, dashboard.py, dispositions.py), ServiceAccount, ApiToken, OAuth2
  webhooks/             Webhook, Delivery, HMAC-SHA256 signing & exponential retries
templates/              Django HTML templates and plain-text/HTML emails
static/                 herald.css, herald.js, theme.js, charts.js, vendor/{bootstrap,bootstrap-icons,htmx}
tests/                  Pytest suite + factories.py + anonymized sample fixtures
docker/                 entrypoint.sh, healthcheck.py
docs/                   Documentation suite + docs/api/openapi.json
```

---

## 3. Coding conventions

1. **All writes live in `services.py`.** Views, API endpoints, and tasks stay thin. Every service function takes `actor=` (and optional `request=` for IP auditing), validates business rules inside `transaction.atomic()`, writes an `AuditEvent`, and queues background work (`request_refresh()`, `request_routing()`, `request_sync()`, `webhooks.emit(...)`) inside `transaction.on_commit(...)`.
2. **All reads & scoping live in `selectors.py`.** Visibility (`visible_*`) and shared filter querysets live in one place so HTML views, CSV exports, and API v1 always return identical results.
3. **Always check capabilities, never role names.** Define capabilities once in `apps/accounts/roles.py`. Use `user.has_capability("...")` in Python, `@capability_required("...")` on views, and `can.<capability_with_underscores>` in templates.
4. **Audit every meaningful mutation** via `apps.core.audit.record(...)`. Never modify or delete `AuditEvent` rows.
5. **Emit webhooks on commit** via `apps.webhooks.services.emit(event, data)`. Keep payloads thin (IDs and summary metadata only).
6. **Design for millions of rows:**
   - Keyset cursor pagination in API v1 (`apps/api/common.py`).
   - Prepared totals (`FindingTotal`, `WeeklyFlow`) for dashboard & applications list.
   - Set-based SQL (`UPDATE` / `INSERT ... SELECT`) for routing rules and dispositions; never loop over findings in Python.
   - Add targeted B-tree / partial / GIN indexes for every new filter path.
7. **Background jobs:** Place Procrastinate tasks in the app's `tasks.py` on the matching queue (`imports`, `email`, `dashboard`, `routing`, `dispositions`, `webhooks`). Use `queueing_lock` and `lock` so repeated requests collapse safely.
8. **Copy & formatting:** Plain, concise British English in UI copy ("remediated", "finalise"/or consistent house phrasing — match existing templates). Ruff enforces 110-character lines: run `ruff check .` and `ruff format .` before committing.

---

## 4. UI kit and strict CSP rules

Herald's Content Security Policy (`herald/settings/base.py`) forbids **all inline `<script>` tags and all inline `style="..."` attributes**.
- Put all styling in `static/css/herald.css` (using CSS custom properties so Light and Dark themes stay consistent).
- Put all JS interactivity in `static/js/herald.js` (or `charts.js`). Dynamic widths (such as severity bars) use `data-width="40"`, applied by `herald.js`.
- `theme.js` loads synchronously in `<head>` to set `data-bs-theme` from `localStorage` before first paint (zero flash of wrong theme).

### Core CSS classes

| Class | Purpose |
|---|---|
| `page-back`, `page-head`, `page-title`, `page-sub`, `page-actions` | Standard page header with back link, subtitle, and right-aligned actions |
| `status-row`, `h-chip` (`chip-open`, `chip-ok`, `chip-warn`, `chip-danger`) | Status badges below page title |
| `nav nav-underline section-tabs`, `tab-count` (`warn`) | Grouped section tabs with counts |
| `stat-strip`, `card stat-card`, `stat-label`, `stat` (`is-bad`, `is-good`, `is-warn`), `stat-note` | Top KPI tiles |
| `card facts`, `fact`, `fact-label`, `fact-value`, `fact-note` | Detail page fact strip |
| `kv`, `kv-group`, `kv-heading` | Definition list (`<dl>`) metadata blocks |
| `timeline`, `timeline-item` (`is-bad`, `is-warn`, `is-muted`, `is-future`) | Lifecycle & audit timelines |
| `callout` (`callout-warn`, `callout-info`, `callout-danger`), `callout-title` | Contextual banners |
| `sev sev-critical` … `sev-info` (`sev-lg`), `sevbar`, `seg` | Severity pills and stacked bars |
| `table h-table`, `table-stack` (with `data-label` on `<td>`), `cell-sub`, `cell-trunc`, `row-link`, `num` | Responsive tables (collapse to labelled cards on phones) |
| `filter-bar`, `more-filters`, `filter-chips`, `filter-chip`, `bulk-bar` | htmx live filter bar and multi-select bulk bar |
| `side-sticky` | Sticky right-hand sidebar on detail pages |

> **Modal pitfall:** Never place a Bootstrap modal inside a `position: sticky` container (like `side-sticky`) — it renders behind the modal backdrop and freezes the page. Include modals at the end of the page template. `tests/test_layout.py` enforces this automatically.

### Shared partials & template tags

- **Partials:** `findings/_cloud_table.html`, `findings/_server_table.html`, `findings/_bulk.html`, `findings/_severity.html`, `_slo.html`, `_slo_chip.html`, `_open_counts.html`, `_filter_chips.html`, `_cloud_tabs.html`, `_server_tabs.html`, `notifications/_app_notify.html`, `notifications/_app_follow_up.html`, `notifications/_app_follow_up_modals.html`, `notifications/_source_tabs.html`, `_sevbar.html`, `_timeline_history.html`, `_pagination.html`, `_page_size.html`.
- **Template tags (`{% load herald %}`):** `sev_class`, `days_until`, `percent`, `first_url`, `short_url`, `initials`, `where_label`, `split_commas`, `page_range`, `{% page_query request n %}`.
- **Global context processors:** `can` (capabilities), `open_imports`, `dispositions_pending`, and staff menu badges (`nav_cloud_need_app`, `nav_unmatched_hosts`, `nav_servers_need_app`, `nav_servers_attention`).

### `herald.js` declarative attributes

| Attribute | Behaviour |
|---|---|
| `<form data-confirm="…">` | Shows confirmation prompt before submit |
| `data-copy-target="#id"` | Copies target element text to clipboard |
| `data-tip="…"` | Hover/focus tooltip (used on dashboard charts) |
| `data-width="40"` | Sets element width to `40%` (CSP-safe) |
| `data-check-all="ids"` | Toggles all `ids` checkboxes in the form and updates the bulk bar |
| `data-theme-choice="light\|dark\|auto"` | Persists theme choice in `localStorage` |

---

## 5. Extending the API

- The Django Ninja `NinjaAPI` instance lives in `apps/api/api.py`, mounting routers from `directory.py`, `findings.py`, `dashboard.py`, and `dispositions.py`.
- Decorate every endpoint with `@requires(Scope.<NAME>)` on a `ScopedRouter` so scope checks and OpenAPI `x-required-scope` metadata stay in sync.
- **Backward compatibility:** Within v1, you may add new optional fields, but never rename or remove existing fields.
- **Schema sync:** After any API signature or schema change, regenerate and commit the published OpenAPI file:
  ```bash
  python manage.py export_openapi
  ```
  `tests/test_api.py` runs an automated check and fails CI if `docs/api/openapi.json` is stale.

---

## 6. Local development loop

Docker Compose runs with `herald.settings.prod`. For a fast edit-reload loop, keep PostgreSQL (and Mailpit) in Docker and run Django + Procrastinate locally using `herald.settings.dev` (the default for `manage.py`, which enables `DEBUG=True` and switches CSP to report-only):

```bash
# Start db and mailpit in Docker (expose Postgres locally or use a local Postgres)
python3.12 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt

export POSTGRES_HOST=localhost POSTGRES_PASSWORD=<password>
.venv/bin/python manage.py migrate
.venv/bin/python manage.py bootstrap
.venv/bin/python manage.py runserver
# In a second terminal:
.venv/bin/python manage.py procrastinate worker
```

When testing inside Docker containers, rebuild after code changes because source is copied into the image at build time:

```bash
docker compose up -d --build web worker
```

---

## 7. Testing and CI

Tests use `herald.settings.test` and run against PostgreSQL 16.

### Run tests via Docker (requires `HERALD_DEV_IMAGE=1` in `.env` during build)

```bash
docker compose run --rm -T --entrypoint "" -v "$PWD":/app \
  -e DJANGO_SETTINGS_MODULE=herald.settings.test web pytest
```

### Run tests and linters locally

```bash
POSTGRES_HOST=localhost POSTGRES_PASSWORD=<password> .venv/bin/pytest
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/python manage.py makemigrations --check --dry-run --settings=herald.settings.test
```

Use `tests/factories.py` for model and import-file fixtures. Write tests around user-visible behaviour and service contracts rather than brittle HTML structure.

### CI pipeline (`.github/workflows/ci.yml`)

Runs automatically on every push (`main`, `rebuild`) and pull request:
1. `ruff check .` and `ruff format --check .`
2. `manage.py makemigrations --check --dry-run`
3. Full `pytest` suite against a PostgreSQL 16 service container (including OpenAPI schema freshness and CSP/layout checks)
4. `docker build --tag herald:ci .` verification
