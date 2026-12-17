# Development

How Herald is built, where things are, and the conventions to keep. Read [How Herald works](concepts.md) first for
the domain.

## Stack

Python 3.12, Django 5.2 LTS, PostgreSQL 16, Django Ninja for the REST API, Procrastinate for background jobs (in
PostgreSQL), Bootstrap 5.3, Bootstrap Icons and htmx served by Herald itself (no CDN, no build step), Gunicorn and
WhiteNoise, Docker Compose. Linting and formatting with Ruff; tests with pytest.

## Layout

```
apps/
  accounts/       users, roles and capabilities (roles.py), sign-in, single sign-on (sso.py), password reset, users pages
  core/           settings pages, email, encryption, audit log, health check, menu counts, page tags (templatetags/herald.py)
  applications/   applications, contacts, cloud accounts
  inventory/      CMDB servers and the CMDB import (cmdb.py)
  ingest/         imports: upload, reading files (reader.py), preview, apply, the adapter for each kind
  findings/       vulnerabilities, cloud and server findings, Qualys hosts, the Salus and Qualys imports, SLO rules (policy.py)
  dashboard/      prepared totals (FindingTotal, WeeklyFlow) and the dashboard
  notifications/  emails, follow-ups, send batches, rate limiting
  teams/          resolver teams, routing rules (routing.py), handing findings over
  dispositions/   false positives and risk acceptances
  api/            REST API v1, service accounts, tokens, scopes, rate limits, OAuth2 client credentials
  webhooks/       outbound webhooks: events, signing, delivery and retries
herald/           settings (base, dev, prod, test), URLs, WSGI
templates/        every page and email
static/           herald.css, herald.js, theme.js, charts.js, and vendor/ (Bootstrap, Bootstrap Icons, htmx)
tests/            pytest suite and factories
docker/           entrypoint and health check
docs/             this documentation, and api/ (API guide and the published OpenAPI schema)
```

## Conventions

- **Business logic lives in `services.py`.** Views, API endpoints and tasks stay thin and call it. Services take the
  acting user (`actor=`), check what they must, write the audit log, and queue follow-on work (dashboard, routing,
  dispositions, webhooks) on commit.
- **Reading lives in `selectors.py`**: who may see what (`visible_*`), and the filters shared by pages, CSV exports and
  the API, so they always agree.
- **Permissions** are capabilities, never role checks: `user.has_capability("findings.hand_over")`,
  `@capability_required(...)` on views, and `can.findings_hand_over` in templates. They are defined once in
  `apps/accounts/roles.py`; **Settings > Roles** shows the same table.
- **Audit** every change that matters with `apps.core.audit.record(...)`. The audit log is append-only.
- **Webhooks**: emit events with `apps.webhooks.services.emit(...)`; they are sent on commit from the worker.
- **Big tables stay fast**: keyset paging in the API, prepared totals for the dashboard, set-based SQL for routing
  rules and false positives, indexes for every list filter. Assume millions of findings.
- **Background work** goes in a Procrastinate task in the app's `tasks.py`, on the right queue (see
  [Background jobs](operations.md#background-jobs)). Use `queueing_lock` and `lock` so a job queued twice runs once.
- **Text**: plain, short, British spelling; say what happens and what to do next.
- Ruff with a 110-character line length. `ruff check .` and `ruff format .` before committing.

## Pages and the UI kit

Pages are Django templates on `templates/base.html`, with htmx for live filtering. The security policy allows **no
inline `<script>` and no `style=` attributes**, so behaviour lives in `static/js/herald.js` and appearance in classes
in `static/css/herald.css`. Widths that depend on data use `data-width="40"`, which `herald.js` turns into a width.

**Page structure**

| Class | Use |
|---|---|
| `page-back` | "← Section" link above the title |
| `page-head`, `page-title`, `page-sub`, `page-actions` | Title row: title, a metadata line, buttons on the right |
| `status-row` with `h-chip` (`chip-open`, `chip-ok`, `chip-warn`, `chip-danger`) | Status chips under a title |
| `nav nav-underline section-tabs`, `tab-count` (`warn`) | Tabs with counts |
| `stat-strip` with `card stat-card`, `stat-label`, `stat` (`is-bad`, `is-good`, `is-warn`), `stat-note` | Number tiles |
| `card facts` with `fact`, `fact-label`, `fact-value`, `fact-note` | The fact strip on detail pages |
| `card` with `card-header` and `card-title-sm` | Every card |
| `kv` (a `<dl>`), `kv-group`, `kv-heading` | Label and value lists |
| `timeline` with `timeline-item` (`is-bad`, `is-warn`, `is-muted`, `is-future`), `timeline-when`, `timeline-what` | Histories and dates |
| `callout` (`callout-warn`, `callout-info`, `callout-danger`), `callout-title` | Warnings and explanations |
| `empty` | Empty states |
| `side-sticky` | The side column on detail pages that stays in view |

**Findings and tables**

| Class | Use |
|---|---|
| `sev sev-critical` … `sev-info` (`sev-lg`) | Severity pills; colours in `--sev-*` variables |
| `sevbar`, `seg` (`sevbar-sm`) | Stacked severity bar |
| `sev-count`, `dot` | Clickable count chips |
| `table h-table`, `cell-sub`, `cell-trunc`, `row-link`, `num`, `col-check` | Tables |
| `table-stack` with `data-label` on each `<td>` | Tables that become labelled cards on phones |
| `filter-bar`, `more-filters`, `filter-chips`, `filter-chip` | Filters |
| `bulk-bar` with `data-bulk-bar` and `data-bulk-count` | The bar that appears when rows are ticked |
| `text-overdue`, `text-due-soon`, `ver-from`, `ver-to` | Past SLO, due soon, versions |

**Shared partials**: `findings/_cloud_table.html` and `findings/_server_table.html` (finding rows, used by the lists,
application and account pages), `findings/_bulk.html` (bulk actions and the hand-over modal), `findings/_severity.html`,
`_slo.html`, `_slo_chip.html`, `_open_counts.html`, `_filter_chips.html`, `_cloud_tabs.html`, `_server_tabs.html`, and
`_sevbar.html`, `_timeline_history.html`, `_pagination.html`, `_page_size.html` at the top level.

**Template tags** (`{% load herald %}`): `sev_class`, `days_until`, `percent`, `first_url`, `short_url`, `initials`,
`where_label`, `split_commas`, `page_range` and `{% page_query request n %}`.

**Context in every template**: `can` (capabilities), `open_imports`, `dispositions_pending`, and the menu badges
`nav_cloud_need_app`, `nav_unmatched_hosts`, `nav_servers_need_app`, `nav_servers_attention` (staff only).

**`herald.js` behaviours**

| Attribute | Does |
|---|---|
| `<form data-confirm="…">` | Asks before submitting |
| `data-copy-target="#id"` | Copies that element's text |
| `data-tip="…"` | Tooltip on hover and focus (dashboard charts) |
| `data-width="40"` | Sets the width to 40% |
| `data-check-all="ids"` | Ticks every `ids` checkbox in its form, and shows its form's bulk bar |
| `data-theme-choice="light\|dark\|auto"` | Theme choice, stored in `localStorage` |

`theme.js` is loaded in `<head>` without `defer` so the page never flashes the wrong theme. Dark mode uses Bootstrap's
`data-bs-theme`; Herald's own colours are CSS variables with dark values.

**Modals** must not be inside a `position: sticky` element (such as `side-sticky`): the modal would sit under
Bootstrap's backdrop and freeze the page. Include them at the end of the page, as `teams/_who_fixes_modal.html` is.
`tests/test_layout.py` checks this.

## The API

The API object is in `apps/api/api.py`; endpoints are in `directory.py` (applications, contacts, servers, cloud
accounts, look-ups, resolver teams), `findings.py`, `dashboard.py` and `dispositions.py`. Paging and scopes are in
`common.py`, error shapes in `errors.py`, authentication in `auth.py`, tokens, service accounts and the rate limit in
`models.py` and `services.py`, identity provider tokens in `oauth.py`, and the service account pages in `views.py`.

After changing an endpoint, run `python manage.py export_openapi` and commit `docs/api/openapi.json`; a test fails
while it is out of date. New fields may be added within v1; never rename or remove one.

## Running locally

With Docker (see [Install](operations.md#install)), the app runs with production settings. `manage.py` defaults to
`herald.settings.dev` (debug pages, and the security policy reports instead of blocking), so for a quick loop:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
POSTGRES_HOST=localhost POSTGRES_PASSWORD=... .venv/bin/python manage.py migrate
POSTGRES_HOST=localhost POSTGRES_PASSWORD=... .venv/bin/python manage.py runserver
POSTGRES_HOST=localhost POSTGRES_PASSWORD=... .venv/bin/python manage.py procrastinate worker
```

The Docker image contains the code at build time, so rebuild (`docker compose up -d --build web worker`) to see
changes in the containers.

## Tests

The suite uses `herald.settings.test` and needs PostgreSQL. Run it against the working tree in a throwaway container
(needs an image built with `HERALD_DEV_IMAGE=1`):

```bash
docker compose run --rm -T --entrypoint "" -v "$PWD":/app -e DJANGO_SETTINGS_MODULE=herald.settings.test web pytest
```

Or locally:

```bash
POSTGRES_HOST=localhost POSTGRES_PASSWORD=... .venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

`tests/factories.py` has helpers for every model and for building import files. Tests read like the behaviour they
check; when a page changes, test what a person sees, not the markup.

CI (`.github/workflows/ci.yml`) runs Ruff, a missing-migrations check (`makemigrations --check`), the tests and a Docker
build on every push and pull request.
