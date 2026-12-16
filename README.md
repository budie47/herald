# Herald

Application ownership and vulnerability notifications: Herald collects cloud findings (Salus) and server findings
(Qualys, matched to applications through CMDB), works out which application owns each one, and helps the team notify
and follow up with the right people.

This is **Herald 2**, a rebuild from scratch. It is built in phases; this branch contains **Phases 0 to 9**.

| Phase | Status |
|---|---|
| 0. Foundation: sign-in, roles, users, email settings, audit log, API tokens, CI | Done |
| 1. Applications, contacts, cloud accounts, CMDB import, read API | Done |
| 2. Cloud findings (Salus): import, lifecycle, pages, CSV export, API | Done |
| 3. Server findings (Qualys): import, CMDB matching, unmatched queue, pages, CSV export, API | Done |
| 4. Dashboards: prepared totals, cloud and server dashboards, SLO policy, Not seen, top applications, API | Done |
| 5. Notifications and follow-ups: per-app and bulk emails, follow-ups, reminders, escalation, rate-limited batches | Done |
| 6. API v1 for the End of Life application: service accounts, scoped tokens, rate limits, look-ups by any ID, keyset paging, incremental sync, OpenAPI file | Done |
| 7. Integration extras: webhooks, single sign-on (OIDC), OAuth2 client credentials for the API. Write endpoints wait for the EoL team | Done |
| 8. Resolver teams and routing rules: hand findings to other teams by hand or by rule, team emails and follow-ups | Done |
| 9. False positives and risk acceptances: request with evidence or RITM, approval by another Administrator, review dates, reminders, not counted anywhere | Done |
| 10. Cut-over: deploy to the test host, compare with the old app, retire `legacy-final` | Next |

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
| (volume) `uploads` | Uploaded import files, shared by `web` and `worker` |
| `web` | Gunicorn on port 8000. Runs migrations and `bootstrap` at start. Health check: `/healthz` |
| `worker` | Background jobs (`manage.py procrastinate worker`): emails, imports, dashboard totals, webhooks, routing rules, false positives |
| `mailpit` | Development only (`COMPOSE_PROFILES=dev`) |

## Roles

| Role | Can do |
|---|---|
| Superadmin | Everything: users and roles, and all an Administrator can do |
| Administrator | Register and edit applications and contacts, upload imports, email settings, service accounts and API tokens, webhooks, resolver teams and routing rules, approve false positives and risk acceptances (not their own), audit log, and all Operation can do |
| Operation | See all applications, servers and cloud accounts; set the App ID of cloud accounts and of servers CMDB gives none; hand findings to resolver teams |
| User | See only applications where their email is a contact, with their servers and cloud accounts, and the resolver teams their email is on |

All permission checks go through [`apps/accounts/roles.py`](apps/accounts/roles.py). **Settings > Roles** shows the
same table.

## Imports

**Imports** (Administrators) takes a CSV, .xlsx or .xlsm file. The worker reads it and shows a preview: new, updated
(with each change), unchanged and rejected rows, with a CSV of rejected rows and their reasons. Nothing changes until
you click **Apply**; **Discard** removes the file. One import of each kind can be open at a time, and a preview made
before another import was applied must be uploaded again.

**CMDB servers** (Phase 1): one row per server, matched by `name` (capitals ignored). `u_id` is the App ID.
- CMDB's App ID always wins. A server CMDB gives no App ID can be assigned one in Herald, and keeps it until CMDB
  gives it one.
- App IDs not yet in Herald are registered, without contacts. Add their support team on the application page.
- A row with more than one App ID (`/`, `,`, `;` or a space) is rejected. Rows with the same name are counted once if
  identical and rejected if they differ.
- Servers missing from a file are left as they are; CMDB's operational status marks retired ones.

**Salus cloud findings** (Phase 2): one row per Salus alert, matched by `Alert ID`.
- App ID: the alert's own App ID, else the App ID given to its cloud account in Herald, else **Unassigned**. Giving
  an account an App ID later moves its unassigned findings to it.
- App IDs and cloud accounts new to Herald are registered. Salus contacts (OMNI Technical, Business, CMS, Group,
  Financial) fill an application's contacts until someone edits them in Herald; after that the preview only lists
  the differences.
- A finding is **Remediated** when a newer scan of the same account and asset no longer lists it, and **Reopened**
  when it comes back. Only severities present in the file can be closed, so a High-only export never closes
  Critical findings. A rejected row never counts as a fix. Rows older than what Herald has are skipped.
- **Cloud findings** lists them with filters (status, severity, asset type, unassigned, past SLO) and downloads
  the filtered list as CSV.

**Qualys server findings** (Phase 3): the "Asset Vuln Datalist" report (its header row is found below the report
lines). One finding per Qualys host and QID; rows for the same QID on other ports are combined ("443/TCP, 3389/TCP").
- Each Qualys host is matched to a CMDB server by name (ignoring any domain), else by IPv4 when exactly one CMDB
  server has it. The finding's App ID is that server's. **Server findings > Unmatched hosts** lists the rest; a match
  made there by hand is kept. A CMDB import re-matches hosts that aren't matched by hand.
- Qualys's own Status is used: FIXED closes, REOPENED reopens. A host scanned again without a QID also closes it,
  only for severities and detection types present in the file. Rejected rows never count as a fix; older rows are
  skipped. Report times are read in `HERALD_TIME_ZONE`.

## Dashboard

The home page shows cloud or server findings: open, Critical and High, past SLO, Not seen, remediated in the last 30
days, open findings by severity, findings found and remediated per week (13 weeks), and the 10 applications with the
most Critical, then High findings. Users see only their applications. Every number links to the matching findings.

- **SLO**: cloud findings use Salus's own SLO date. Qualys gives none, so a server finding is due a number of days
  after Qualys first detected it (Settings > Findings policy; default Critical 15, High 30, Medium 90, Low 180; Info has
  no SLO).
- **Not seen**: an open finding the scanner hasn't reported for 90 days (configurable): its asset may be gone or no
  longer scanned.
- **Prepared totals**: the numbers are counted in the background into small tables after every import, assignment or
  policy change, and again when the day changes, so the dashboard stays fast at millions of findings. The time of the
  last count is shown; administrators can **Recount**.

## Notifications and follow-ups

Staff see **Notifications** (follow-ups, send batches and sent emails) and a follow-ups summary on the dashboard;
administrators send emails and update follow-ups.

- **Email content**: one email per application (cloud or server findings) in HTML and plain text, listing the counts,
  the 10 most severe open findings, and every open finding in a formula-safe CSV attachment (zipped if larger than
  **Settings > Email > largest attachment**, or a link to Herald if still too big). Server findings on servers CMDB
  marks retired or non-operational are excluded.
- **Recipients**: sent to **Support team** contacts, falling back to **Technical** contacts, copying **Also notify**.
  Escalations and later reminders on escalated follow-ups go to the **Application owner**, copying the team.
- **Follow-ups**: the first email for an application and source opens a follow-up (`Waiting`). Further emails become
  reminders; staff can record team responses, add internal remarks, escalate to the application owner (a reason is
  required if the team already responded) or close the follow-up. Follow-ups waiting longer than **Settings > Findings
  policy > follow-up overdue after** (default 7 days) are flagged **Overdue**.
- **Bulk sending and rate limits**: **Notifications > Send** reviews candidate applications (not yet notified, overdue,
  or all with open findings, with a minimum severity filter) and queues a batch. Every send — single or bulk — runs in
  the background worker at most **Settings > Email > emails per minute** (default 20), in time slices so long batches
  don't block imports, with live progress and pause, resume and cancel controls.

## Resolver teams and routing rules

Some findings on an application are fixed by another team: security agents, network, a cloud platform team.
Administrators add these **resolver teams** under **Teams** (team email, escalation contact, also notify, what they
fix). A finding handed to a team stays on its application, but the application team's email only counts it ("Handled
by other teams") and the team's own email lists it.

- **By hand** (Administrator and Operation): tick findings on the cloud or server findings list, or open one, choose a
  team (or back to the application team), give a reason. At most 500 at a time. Every change is kept in the finding's
  **Who fixes it** history. Imports never undo it, and routing rules never move a finding a person placed; **Let the
  routing rules decide** gives it back to them. **and make a routing rule** opens the rule editor filled in with the
  ticked QIDs or CVEs.
- **Routing rules** (**Teams > Routing rules**, Administrators) hand matching open findings over automatically. A rule
  is for server or cloud findings, has up to 10 conditions (all must match; any value in a condition may match; "is
  one of" or "contains any of"; capitals ignored) and a team. Server fields: QID, title, port, solution, server (CMDB
  or Qualys name), environment, operating system, App ID. Cloud fields: provider, cloud account (ID or name),
  environment, asset type, cluster, registry, repository, image, package, CVE, App ID. Rules are checked top to
  bottom; the first match wins; what matches none stays with the application team. **Preview** shows how many open
  findings would move, and from where, before anything changes.
- Rules run in the worker (`routing` queue) after every import, every night at 02:30, and whenever a rule, an App ID,
  a server match or a team changes. Turning a rule off or deleting it sends what it handed over back, unless a later
  rule takes it. Every move is in the history with the rule's name.
- **Team emails** (**Teams > team > Email the team**, Administrators): the team's open findings from every
  application, by application, with a CSV that includes the App ID; their own follow-up, reminders and escalation to
  the escalation contact, on the same Notifications pages as applications.
- **Who sees what**: people whose email is on a team see its page and its findings. **Settings > Findings policy >
  application teams see findings handed to resolver teams** (on by default) decides whether Users still see them on
  their own pages (marked with the team) or only what their team must fix (lists, pages, counts, exports, API,
  dashboard). Administrators and Operation always see everything; the dashboard tells them how many are handed over.
- **Deleting a team** sends its findings back to their application teams (with history), closes and keeps its
  follow-ups, and deletes its rules; the remaining rules then run again.

## False positives and risk acceptances

When the scanner is wrong, or the business accepts a risk for now, anyone who can see the findings (their own
application's or resolver team's for Users) ticks them on a findings list, or opens one, and chooses **Mark as false
positive or risk accepted…**.

- **False positive** needs a reason and evidence: up to 5 files of 10 MB each (screenshots, PDF, text, Office, email,
  zip; kept in the database) or a link. **Risk accepted** needs the approved exception RITM.
- **Applies to**: only the ticked findings, or the same QID / CVE on every server or asset of that application (and
  any found later). Only Administrators can choose "everywhere".
- An Administrator who didn't ask approves or rejects it on **False positives** (the menu shows how many wait).
  Rejecting needs a comment. The requester gets an email for approve, reject, revoke and expiry. Until approved, the
  findings still count, and emails say how many wait for approval.
- Approved ones stop counting in emails, SLO figures, dashboards, application and team pages and the API summaries.
  Pages, lists and CSV exports tag them; the lists filter by **Counted or not**.
- Every approval has a **review date**: 90 days by default, at most 180. The requester gets one reminder 14 days
  before (**Expiring in 30 days** tab). On that date it expires and the findings count again, unless an
  Administrator renews it. An Administrator can revoke it at any time, with a comment.
- A finding that is fixed and later found again counts again (imports clear it). When every finding of an "only
  these findings" request has come back, the request is **cleared**. Wider scopes keep covering matching findings.
- Nothing is deleted: every request, decision and expiry stays in its history and the audit log; webhook event
  `disposition.changed`. **Export approved for the scanner team** downloads what is approved, finding by finding.
- The worker (`dispositions` queue) keeps findings in line after every import and daily at 03:15 (expiry, new
  matches of wider scopes, reminders).

## Sign-in and passwords

**Single sign-on** (optional): set the `HERALD_OIDC_*` variables (see `.env.example`) to add "Sign in with <name>" to
the sign-in page. It works with any OpenID Connect provider (Entra ID, Cognito, Okta, Keycloak); register Herald
with redirect URI `<HERALD_SITE_URL>/oidc/callback/` and copy the endpoints from the provider's
`/.well-known/openid-configuration`. Herald uses the authorization code flow with PKCE and matches people to Herald
users by email (`email`, else an email-shaped `preferred_username` or `upn`; refused if `email_verified` is false).
Roles are still given in Herald. With `HERALD_OIDC_CREATE_USERS=1`, people without a Herald user get one with the
User role and no password. Inactive users are refused. Sign-ins are audited with `method: sso`, refusals as
`auth.sso_failed`. Password sign-in keeps working.

- Email and password. Five failed attempts for one email from one address lock that pair for 15 minutes
  (`HERALD_LOGIN_FAILURE_LIMIT`, `HERALD_LOGIN_LOCKOUT_MINUTES`).
- Superadmins add users with a temporary password, which must be changed at first sign-in.
- **Forgot password?** emails a one-hour link to existing, active accounts only. The page looks the same whether or
  not the account exists. The link is created by the worker at send time, so it is never stored in the job table or
  the logs.

## API

Herald's REST API (v1) is how other systems, first the End of Life (EoL) application, read who owns what.
**[docs/api/README.md](docs/api/README.md)** is the guide for the EoL team: getting a token, example calls, paging,
incremental sync, errors, and the assumptions made until the EoL team answers our open questions.

- Interactive documentation: `/api/v1/docs`. Schema: `/api/v1/openapi.json` (signed-in users or a valid token), and
  the committed copy [docs/api/openapi.json](docs/api/openapi.json) (`manage.py export_openapi` rewrites it; a test
  fails while it is out of date).
- **Service accounts** (**Settings > Service accounts**, Superadmin and Administrator): another system, not a person.
  Each has a rate limit in requests per minute shared by its tokens (429 with `Retry-After` beyond it) and can be
  disabled. Its **tokens** have read-only scopes (`applications:read`, `contacts:read`, `servers:read`,
  `findings:read`), are shown once and stored as a SHA-256 hash, can expire and be revoked, and record their last
  use. Changes, refused calls with dead tokens and rate-limit hits go to the audit log.
- **OAuth2 client credentials** (optional): set `HERALD_OAUTH_ISSUER` and `HERALD_OAUTH_JWKS_URL` (and
  `HERALD_OAUTH_AUDIENCE` where the provider sets one). A service account with an **identity provider client ID**
  may then send the provider's access token instead of an `hrd_` key. Herald checks the signature (RS256 by
  default, keys cached an hour), issuer, expiry and audience; the client ID is the token's `azp`, `client_id` or
  `appid` claim. Its scopes are the account's **scopes for identity provider tokens**, set in Herald. The account's
  rate limit and disabling apply; refusals for a disabled account are audited once an hour.
- Signed-in users can call the API from the browser and see the same as on the pages; they have no rate limit.

```bash
curl -H "Authorization: Bearer hrd_..." "http://localhost:8000/api/v1/lookup?hostname=web01.corp.example.com"
```

| Endpoint | Scope | Returns |
|---|---|---|
| `GET /api/v1/me` | any | The calling account, token, scopes and rate limit |
| `GET /api/v1/lookup?app_id=\|hostname=\|ci_id=\|account_id=` | applications (+ servers for hostname, CI ID) | Who owns it: the application with contacts, and the server or cloud account |
| `GET /api/v1/applications?q=&contact=` | applications | Applications with their contacts |
| `GET /api/v1/applications/{app_id}` | applications | One application, its cloud accounts and server count |
| `GET /api/v1/applications/{app_id}/contacts` | contacts | Its contacts |
| `GET /api/v1/servers?q=&app_id=&hostname=&ci_id=&ip=&os=&os_version=&environment=&status=&assigned=` | servers | Servers from CMDB, with OS, version and matched Qualys hosts |
| `GET /api/v1/servers/{hostname}` | servers | One server by CMDB name, FQDN, name without domain or Qualys name, with every CMDB column |
| `GET /api/v1/servers/by-ci-id/{ci_id}` | servers | One server by CMDB CI ID |
| `GET /api/v1/cloud-accounts?app_id=&provider=&assigned=` | applications | Cloud accounts |
| `GET /api/v1/cloud-accounts/{account_id}?provider=` | applications | One AWS account or Azure subscription |
| `GET /api/v1/cloud-findings?status=&severity=&app_id=&account=&provider=&asset_type=&asset_id=&os=&eol_before=&owner=&slo=&seen=&q=` | findings | Cloud findings (open by default), with the asset's OS and end-of-life date |
| `GET /api/v1/cloud-findings/summary?app_id=&account=&asset_id=` | findings | Open cloud findings by severity, and how many are past SLO |
| `GET /api/v1/cloud-findings/{alert_id}` | findings | One cloud finding with the vulnerability's description |
| `GET /api/v1/server-findings?status=&severity=&detection_type=&app_id=&server=&hostname=&ci_id=&os=&owner=&kev=&slo=&seen=&q=` | findings | Server findings (open by default) |
| `GET /api/v1/server-findings/summary?app_id=&server=&hostname=&ci_id=` | findings | Open server findings by severity, and how many are past SLO |
| `GET /api/v1/server-findings/{id}` | findings | One server finding with threat, solution, results and SLO due date |
| `GET /api/v1/dashboard?source=cloud\|server&app_id=` | findings | Dashboard totals: open, past SLO, Not seen, by severity, top applications, weekly flow |
| `GET /api/v1/dispositions?status=&kind=&source=&updated_since=`, `/dispositions/{id}` | findings | False positives and risk acceptances. Findings carry `disposition` ({id, kind, review_by}, null when counted) and filter by `disposition=counted\|excluded\|false_positive\|risk_accepted\|pending\|<id>` |
| `GET /api/v1/resolver-teams` | applications (+ contacts for emails) | Resolver teams and their open findings. Findings carry `resolver_team` and `team_placed_by`; filter them with `team=app\|any\|<id>` |

- **Paging**: lists return `{"items", "next_cursor", "has_more"}`; pass `next_cursor` as `cursor`. `limit` 100 by
  default, 1000 at most. Keyset paging (by `id`, or by `updated_at, id`), so every page costs the same at millions of
  rows; no total count.
- **Incremental sync**: `updated_since=<ISO time>` on every list returns rows changed since then, oldest first.
  Ownership changes a row only inherits (account or server assignment, host matching, contacts, a deleted
  application) also give it a new `updated_at`. Deletions are not reported.
- **Errors**: `{"error": {"code", "message", "details"}}` with codes `unauthorized`, `insufficient_scope`,
  `not_found`, `ambiguous`, `invalid_request`, `invalid_cursor`, `bad_request`, `rate_limited`.
- Before Phase 6, lists used `?page=&page_size=` and returned `count`; tokens had no service account. Existing tokens
  were moved to a service account of their own, with every scope.

## Webhooks

**Settings > Webhooks** (Superadmin and Administrator) tells other systems when something changes, so they don't
have to poll. Herald POSTs a small JSON event; it carries IDs, and the receiver reads details from the API.

| Event | When |
|---|---|
| `import.applied` | A CMDB, Salus or Qualys import is applied (with its counts). Sync with `updated_since` afterwards |
| `application.changed` | An application is created, edited (`fields`), deleted, or its contacts change in Herald |
| `ownership.changed` | Someone gives a cloud account or server an App ID, matches a Qualys host to a server, or hands findings to a resolver team (`object: findings`). Rules moving findings don't send it: follow `import.applied` |
| `disposition.changed` | A false positive or risk acceptance is approved, rejected, renewed, revoked or expires (`id`, `kind`, `status`, `action`, `source`, `scope`, `key`, `app_ids`, `review_by`, `active_count`) |
| `ping` | **Send test event** on the webhook's page |

- Each request has `X-Herald-Event`, `X-Herald-Delivery` (the event ID, the same on every retry: dedupe on it),
  `X-Herald-Timestamp` and `X-Herald-Signature: sha256=<HMAC-SHA256 of "<timestamp>.<body>" with the secret>`. The
  secret is shown once when the webhook is made or rotated and stored encrypted.
- A 2xx within 10 seconds counts as delivered. Anything else, redirects included (never followed), is retried after
  1 and 5 minutes, 30 minutes, 2 and 12 hours, then marked **Failed** (audited). Every delivery can be sent again.
  Deliveries are kept 30 days. URLs must be `https://` (`HERALD_WEBHOOK_ALLOW_HTTP=1` allows `http://` in
  development). Events are sent only once the change is committed, from the worker's `webhooks` queue.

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
  accounts/   users, roles, sign-in, single sign-on (sso.py), password reset, user management
  core/       settings, email, audit log, health check
  api/        Django Ninja API v1, service accounts, tokens, scopes, rate limits, OAuth2 client credentials
  webhooks/   outbound webhooks: events, signed delivery, retries
  teams/      resolver teams, routing rules (routing.py), handing findings over
  dispositions/  false positives and risk acceptances
herald/settings/  base, dev, prod, test
docs/api/   API guide for other teams and the published OpenAPI schema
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
