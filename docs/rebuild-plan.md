# Herald rebuild plan (draft for approval)

Status, 16 December 2026: **Phases 0 to 9 committed** (78d9bbe, bd83770, 8c91386, e618e97, 2c78c72, d8e3a28,
d9ac5f2, QA fixes bb21b0b, Phase 7 afc7283, QA fixes 9251a6e, Phase 8 5395ccc, Phase 9 102ce83, QA fix 0cd1aec) on branch `rebuild`
(worktree `.claude/worktrees/rebuild`). 413 tests pass. Phase 9 rebuilt false positives and risk acceptances on the
new services. Phase 10 (cut-over) is next. Phases 6/7 follow default answers to the EoL questions in 7.1, listed in
`docs/api/README.md` on `rebuild`, to change once the EoL team answers. The old code is tagged `legacy-final` (local
tag, not pushed).

## 1. Goals

1. A clean, small codebase that is easy to read, test and extend.
2. Two vulnerability sources from the start:
   - **Cloud (Salus)**: deployed images, hosts and serverless functions in AWS / Azure accounts.
   - **Servers (Qualys)**: the "Asset Vuln Datalist" report, matched to App IDs through **CMDB**.
3. **Ready to integrate** with the End of Life (EoL) services application: a documented, versioned REST API from day one.
4. Keep what worked in the old Herald (preview before finalize, safe lifecycle rules, scale design) and fix its known
   weaknesses from the start (sign-in limits, CSP, CSV formula injection, audit log, CI, filtered-upload problem D1).

## 2. Recommended stack: API-first Django

| Layer | Choice | Why |
|---|---|---|
| Language / framework | Python 3.12, **Django 5.2 LTS** | Same as today, supported to April 2028, you already deploy it |
| API | **Django Ninja** at `/api/v1/`, OpenAPI (Swagger) docs generated | Any app, in any language, can call it. Typed and documented automatically |
| Database | **PostgreSQL 16** | JSONB for raw scanner/CMDB columns, proven at 6M rows |
| UI | Django templates + **Bootstrap 5 + HTMX**, assets served locally | No JS build step. HTMX gives live tables/filters without a SPA |
| Background jobs | **Procrastinate** (Postgres-backed queue) | Replaces the hand-written worker. No Redis needed |
| Packaging | Docker Compose: `db`, `web`, `worker`, `mailpit` (dev) | Same as today |
| Tests / quality | pytest-django, factory-boy, ruff, GitHub Actions CI | Tests run on every PR |

**The design rule:** all business logic lives in `services.py` (writes) and `selectors.py` (reads) per module. The HTML
views and the API endpoints are thin and call the same functions. So anything the UI can do, the API can do too,
with the same permission checks.

### Why this is the easiest to integrate with the EoL application

- Integration goes through the **API**, not the frontend. A React frontend wouldn't make integration easier. It would
  only double the code (two apps, two builds, two sets of tests).
- **Shared identifiers** are kept first-class: App ID, server name / CMDB `u_ci_global_id`, cloud account ID, OS +
  OS version. These are what the EoL app will join on.
- EoL data is already in our feeds (Salus `End of Life`, `OS`, `OS Version`; CMDB `os`, `os_version`). Herald stores
  it normalized, so the EoL app can ask "which servers/images run an EoL OS, and who owns them?".
- **Machine-to-machine auth**: service accounts with API tokens (scoped, revocable). Later **OIDC single sign-on**
  with the company identity provider, so users have one login for both apps.
- **Webhooks** (phase 7): Herald can notify the EoL app when an import is finalized or ownership changes.
- If the EoL app is also Django, Herald's modules could later be installed as apps inside it. Worth checking.

## 3. Repository approach

- Build on a new branch `rebuild` in this repository. The old code is tagged `legacy-final` and stays on `main`
  until the rebuild is accepted, so the test host keeps running.
- **Fresh database.** The test host only holds test data, so no data migration from the old schema.
- New layout:

```
herald/                 Django project (settings split: base / dev / prod)
apps/
  accounts/             users, roles, sign-in, password reset, API tokens
  core/                 settings (SLO, SMTP), email sending, audit log, jobs, health check
  applications/         App ID registry, contacts, cloud accounts
  inventory/            servers (from CMDB), cloud assets
  ingest/               shared import pipeline + adapters: salus.py, qualys.py, cmdb.py
  findings/             cloud findings, server findings, lifecycle, CVE/QID catalogue
  notifications/        emails, follow-ups, reminders, escalation, bulk sending
  dashboard/            prepared totals and dashboard pages
  api/                  Django Ninja router, schemas, token auth
templates/  static/  tests/fixtures/ (the three anonymized sample files)
```

## 4. Data model (core)

| Model | Key | Notes |
|---|---|---|
| `Application` | `app_id` | Name, service, portfolio, service area, data classification (all in Salus) |
| `Contact` | app + role + email | Roles: technical, business, CMS, group, financial, support, owner, extra. `source` = salus/cmdb/manual |
| `CloudAccount` | provider + account ID | Name, environment, assigned App ID (fallback for untagged findings) |
| `Server` | normalized name | From CMDB: App ID (`u_id`), CI ID, IPs, FQDN, class, environment, OS + version, status, raw columns in JSONB |
| `Vulnerability` | CVE ID or QID | Title, description, link, solution, stored **once**, not on every finding (big saving at millions of rows) |
| `CloudFinding` | Salus `Alert ID` | Account, asset type/ID, image, package, current → fixed version, cluster, instance, SLO date, App ID |
| `ServerFinding` | Qualys `Asset Id` + `QID` (ports/protocols listed on the finding) | Server, severity, QDS, TruRisk, type (Confirmed/Potential), results, first/last detected |
| `ImportRun` / `ImportFile` / staging rows | | Draft → preview → finalize / discard |
| `FollowUp`, `FollowUpEvent`, `EmailLog` | | Notification timeline |
| `AuditEvent` | | Who did what and when, for every change |

Common lifecycle fields on both finding tables: `status` (Open / Remediated), `first_seen`, `last_seen`,
`remediated_at` + import, `reopened_at`, `slo_date`, normalized `severity` (Critical/High/Medium/Low/Info).

## 5. Import rules per source

All imports: CSV / .xlsx / .xlsm, header row found automatically, columns matched ignoring case/spaces/underscores,
bad rows listed with row number and reason, draft → preview (new / updated / reopened / remediated / skipped) →
finalize or discard. A rejected row never counts as evidence of a fix.

### Salus (cloud)

- Required: `Alert ID`, `Account ID`. Dates like `15 December 2026`.
- App ID: the row's own App ID → else the App ID assigned to its cloud account → else **Unassigned** queue.
- Remediated when the same Account + Asset ID has a newer `Last Scan` without the alert. Older files are skipped.
- **Fix for D1 (filtered uploads):** an import only closes findings whose severity appears in that import. A
  High-only export can't close Critical findings.
- Contacts (OMNI Technical / Business / CMS / Group / Financial): pre-fill new App IDs. Once edited in Herald,
  imports no longer overwrite them; differences are shown for review. *(Confirmed.)*

### Qualys (servers)

- The header is on row 4 (3 report preamble rows). `'-` means empty. Dates like `Dec 16, 2026 12:51 PM`.
- Severity 5 → Critical, 4 → High, 3 → Medium, 2 → Low, 1 → Info (configurable).
- Uses Qualys's own `Status`: `FIXED` → Remediated, `REOPENED` → Reopened, `NEW`/`ACTIVE` → Open. Also, a server
  rescanned without a QID closes it (same rule as Salus).
- Keeps QDS, TruRisk, RTI, CISA KEV (from RTI), patchable, MITRE fields, results (trimmed).
- **Server matching to CMDB:** by name (ignoring case and domain suffix), then by IPv4 if exactly one CMDB server has
  that IP. In the sample, Qualys names (`DEMO-SERVER-001`) don't match CMDB names (`DEMO-HOST-0001`), but IPs do, and
  `192.0.2.44` belongs to two CMDB servers, so it's ambiguous and goes to the unmatched queue.
- One finding per server + QID. When Qualys reports the same QID on several ports, they are combined into one
  finding with all ports listed (for example `443/TCP, 3389/TCP`).
- MFS12 is **dropped**. *(Confirmed.)*

### CMDB (inventory)

- Key: `name`. `u_id` = App ID. Every column kept in JSONB and shown on the server page.
- Servers missing from the file are left alone. Retired / Non-Operational servers are flagged and excluded from
  emails. Comma-separated IPs are split.

## 6. Phases (each ends with a PR, tests and a demo)

| # | Phase | Delivers |
|---|---|---|
| 0 | Foundation | Skeleton, Docker Compose, settings split, sign-in (email + password), forgot password, forced change at first sign-in, superadmin bootstrap, roles (Superadmin / Administrator / Operation / User), sign-in rate limit, CSP, audit log, health endpoint, SMTP settings + test email, CI |
| 1 | Applications & inventory | App registry with search/filters, contacts, cloud accounts + assignment, CMDB import, server list/detail |
| 2 | Cloud findings | Salus import pipeline, lifecycle, app detail tables, filters, CSV export (formula-safe) |
| 3 | Server findings | Qualys import, CMDB matching, unmatched queue, server vulnerability pages |
| 4 | Dashboard | Prepared totals, cloud and server dashboards, SLO, not-seen, top apps |
| 5 | Notifications | Per-app email (HTML + text + CSV), follow-ups, reminders, responses, escalation, bulk sending at a set rate |
| 6 | API v1 | Read API for applications, contacts, servers (with OS/EoL), cloud accounts, findings, summaries. Service-account tokens, OpenAPI docs |
| 7 | Integration extras | Webhooks, write endpoints if the EoL app needs them, OIDC SSO |
| 8 | Resolver teams & routing rules | As in the old app, rebuilt on the new services |
| 9 | False positives & risk acceptance | As in the old app |
| 10 | Cut-over | Deploy to the test host, compare with the old app, retire `legacy-final` |

Phases 0–5 give a usable Herald for both cloud and server vulnerabilities. Phase 6 can move earlier if the EoL
integration is urgent.

## 7. Decisions

| # | Question | Answer (16 Dec 2026) |
|---|---|---|
| 1 | Stack | **Open.** Recommended: API-first Django (see 7.1) |
| 2 | EoL application | Built by a **different team**, hosted in **AWS**. Stack unknown |
| 3 | Scope | **Core first** (phases 0–5), then resolver teams, routing rules, false positives |
| 4 | Server data | **Qualys only**, MFS12 dropped |
| 5 | Salus contacts | **Pre-fill new App IDs**; edits made in Herald win over later imports |
| 6 | Qualys finding key | **Server + QID**; all ports/protocols from the report are listed on the one finding |
| 7 | Scale target | **6 million findings on a ~2 GB server** |

### 7.1 What the EoL answer means

- Because another team owns the EoL app, the two apps stay **separate codebases**. Matching their stack gives
  nothing. A **REST/JSON API with OpenAPI docs** is the one interface every stack (Node, .NET, Java, Python, Go,
  Lambda) can use, and the other team can generate a client from the OpenAPI file.
- **Network:** the EoL app in AWS must be able to reach Herald, or Herald must push to AWS. Options, to agree with
  that team: (a) Herald's API reachable over the company VPN / Direct Connect, (b) Herald itself hosted in AWS (the
  Docker setup runs on EC2 unchanged, or ECS + RDS later), (c) Herald pushes to AWS (webhook, or files to S3/SQS).
- **Questions for the EoL team:**
  1. Pull (they call our API) or push (we send them events)?
  2. Which identifiers do they hold: App ID, hostname, CMDB CI ID, AWS account ID?
  3. How do their services authenticate: API keys, OAuth2 client credentials, Cognito, Entra ID?
  4. Can their AWS network reach our internal network, or should Herald move to AWS?
- None of this blocks phases 0–5. The API layer is built into every phase anyway, so phase 6 only adds endpoints
  and service accounts once the EoL team answers.
