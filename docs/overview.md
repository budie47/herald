# Overview

## What Herald is

**Herald is an application ownership, vulnerability routing, and notification platform.** It brings together two vulnerability streams — **Cloud** (Salus) and **Servers** (Qualys) — and joins them to a single **Application registry** backed by **CMDB**.

A vulnerability scanner can tell you that a container image or server has a critical CVE or QID. On its own, it rarely knows which application team owns that workload, who actually fixes platform-level issues, whether anyone has been emailed, or whether a finding is an approved exception. Herald closes that gap:

1. **Ingests** three report types — **CMDB** (servers and App IDs), **Salus** (cloud findings), and **Qualys** (server findings) — with a safe preview before anything goes live.
2. **Resolves ownership** so every finding maps to one **App ID** (or is explicitly surfaced as reaching nobody).
3. **Tracks the full lifecycle** of every finding: Open, Remediated, Reopened, Past SLO, and Not seen — without deleting history.
4. **Routes platform findings** to **resolver teams** (such as network, database, OS patching, or security agent teams) manually or via automated routing rules.
5. **Notifies** application and resolver teams at a controlled rate with summary emails and formula-safe CSV attachments, then **tracks follow-ups**, reminders, responses, remarks, and escalations to application owners.
6. **Governs exceptions** (false positives and risk acceptances) with mandatory evidence or exception RITMs, four-eyes approval by a second Administrator, automatic expiry, and renewal reminders.
7. **Reports** the organisation's position on a fast dashboard built from prepared totals.
8. **Integrates** cleanly with downstream systems — starting with the **End of Life (EoL)** application — via a versioned **REST API v1** (with OpenAPI 3.1 schema) and **HMAC-signed webhooks**.

> **Plain-language analogy:** Think of Herald as an **air-traffic dispatcher for vulnerabilities**. Scanners are the radar feeds spotting issues. Herald matches every blip to the airline (application) that owns it, hands runway-level issues to ground ops (resolver teams), radios the right crew, tracks whether they acknowledged, logs any approved waivers, and shares its radar picture with other control towers through its API.

---

## The problem it solves

| Without Herald | With Herald 2 |
|---|---|
| Vulnerability exports live in giant spreadsheets that choke Excel | One searchable system designed for **6 million+ findings** on a modest server |
| Cloud alerts without an App ID tag fall through the cracks | Cloud accounts can be assigned an App ID; untagged findings inherit it immediately |
| Qualys hosts don't always share exact CMDB names | Automatic matching by hostname (ignoring case/domain) and unique IPv4, plus persistent manual overrides |
| Filtered scanner exports accidentally close real findings | **D1 protection:** an import only closes findings for severities (and Qualys detection types) actually present in the file |
| Application teams receive findings only platform teams can fix | Resolver teams and priority-ordered routing rules direct those findings to the fixing team while keeping ownership clear |
| Follow-ups and escalations get buried in Outlook threads | Every email, reminder, team response, internal remark, and escalation is recorded on one timeline |
| False positives are debated repeatedly every scan cycle | Formal requests with evidence/RITM, dual-control approval, review dates, and automatic re-opening if a fixed issue returns |
| Other internal systems (like EoL tracking) have to scrape exports or duplicate CMDB logic | Downstream systems call Herald's **REST API v1** (with incremental `updated_since` sync) and subscribe to **signed webhooks** |

---

## Who uses Herald

Herald uses **four fixed roles** backed by 16 explicit capabilities (see [Role × Capability matrix](reference.md#3-roles-and-capabilities)):

| Role | Typical person | What they can do |
|---|---|---|
| **Superadmin** | Herald system owner | Full access, including managing users, roles, and password resets, and **Settings > Purge all data** |
| **Administrator** | Vulnerability management lead | Upload/apply imports, manage applications/contacts, send notifications & manage follow-ups, configure resolver teams & routing rules, approve/reject/renew/revoke other people's false positives, manage settings, service accounts, webhooks, and view the audit log |
| **Operation** | Security operations analyst | View all applications, findings, and notifications; fix ownership gaps (assign cloud accounts & servers, match Qualys hosts); hand findings to resolver teams; request false positives |
| **User** | Application or resolver team member | View only the applications where their email is listed as a contact and the resolver teams their email is on; request false positives or risk acceptances on those findings |

---

## End-to-end workflow

```mermaid
flowchart TD
    subgraph Sources["1. Reports (CSV / .xlsx / .xlsm)"]
        CMDB["CMDB Servers<br/>(ServiceNow)"]
        Salus["Salus Cloud Findings<br/>(AWS / Azure / GCP)"]
        Qualys["Qualys Asset Vuln Datalist<br/>(Servers)"]
    end

    CMDB & Salus & Qualys --> Upload["Upload to Herald"]
    Upload --> Read["Worker reads & validates<br/>(nothing live yet)"]
    Read --> Preview{"Review Preview"}
    Preview -->|Discard| Discard["Discarded & file removed"]
    Preview -->|Apply| Live["Atomic Apply<br/>(Findings, Hosts, Accounts, Apps)"]

    Live --> Jobs["Background Jobs (Procrastinate)"]
    Jobs --> Dash["Recount Dashboard Totals"]
    Jobs --> Route["Run Routing Rules"]
    Jobs --> Disp["Sync Dispositions"]
    Jobs --> Hook["Deliver Signed Webhooks"]

    Live --> Own["Fix Ownership Gaps<br/>(Unassigned accounts, unmatched hosts,<br/>servers without App ID)"]
    Own --> Route

    Route --> Notify["Email Application & Resolver Teams<br/>(Rate-limited SendBatch)"]
    Notify --> Follow{"Team Responded?"}
    Follow -->|Yes| Close["Record Response & Close"]
    Follow -->|No| Escalate["Remind, then Escalate to Owner"]
    Escalate --> Close

    Notify -.->|False positive or<br/>accepted risk| Req["Submit Disposition Request<br/>(Evidence or RITM)"]
    Req --> Approve{"Second Administrator"}
    Approve -->|Approved| Exclude["Excluded from counts & emails<br/>until review date"]

    Live --> API["REST API v1 + Webhooks<br/>(EoL App & integrations)"]
```

### A typical operating cycle

1. **Monthly (or on CMDB change):** An Administrator uploads the **CMDB servers** export, reviews the preview, and applies it. New App IDs are registered, retired servers are flagged, and unmatched Qualys hosts are automatically re-matched.
2. **Weekly (or per scan cycle):** An Administrator uploads the latest **Salus** and **Qualys** exports. Herald previews new, updated, reopened, remediated, older/skipped, and rejected rows before anything changes.
3. **Apply:** One click commits the import atomically, refreshes prepared dashboard totals, evaluates routing rules, syncs false positives, and emits `import.applied` webhooks.
4. **Close ownership gaps:** Operation staff check the yellow menu badges on **Cloud** and **Servers** to assign untagged cloud accounts, match unmatched Qualys hosts, and assign servers missing an App ID.
5. **Notify & follow up:** Administrators send single or bulk emails (throttled to protect the SMTP relay), record team responses, add internal remarks, and escalate overdue follow-ups to application owners.
6. **Handle exceptions:** Team members or staff submit false-positive or risk-acceptance requests; a different Administrator approves or rejects them.
7. **Sync downstream systems:** Integrated apps (such as the EoL application) receive `import.applied` / `ownership.changed` / `application.changed` / `disposition.changed` webhooks and pull deltas via `/api/v1/...&updated_since=...`.

---

## Main features

| Area | Capabilities |
|---|---|
| **Application & asset registry** | Case-insensitive App IDs, 8 contact roles, CMDB server inventory (all raw columns preserved in JSONB), cloud accounts (AWS, Azure, GCP, Other), and ownership audit trails |
| **Safe multi-source imports** | CSV/TXT/XLSX/XLSM up to 200 MB, automatic header detection in the first 50 rows, fuzzy column alias matching, full staging preview, downloadable rejected-rows CSV, stale-preview protection, and D1 filtered-upload protection |
| **Cloud findings (Salus)** | Alert-level lifecycle, App ID fallback to cloud account, package/version/image layer details, OS end-of-life tracking, SLO dates, and automatic contact pre-fill (until managed in Herald) |
| **Server findings (Qualys)** | Host + QID deduplication with multi-port collapsing (`443/TCP, 3389/TCP`), CMDB matching (name → unique IPv4 → persistent manual override), QDS, TruRisk, CISA KEV (from RTI), MITRE ATT&CK, and configurable severity SLO days |
| **Dashboard & fast lists** | Prepared totals (`FindingTotal`, `WeeklyFlow`) for instant dashboards at millions of rows; htmx live-filtered tables, severity bars, bulk actions, mobile card layout, light/dark theme, and formula-safe streaming CSV exports |
| **Notifications & follow-ups** | Unified rate-limited `SendBatch` queue (pause/resume/cancel, crash-safe `Check` detection), HTML + plain-text emails with auto-zipped CSV attachments, global Cc/Bcc copy list, per-application and per-team follow-up timelines, overdue tracking, and owner escalation |
| **Resolver teams & routing rules** | Cross-application fixing teams with their own emails and follow-ups; priority-ordered multi-condition rules (`is one of` / `contains any of`) with live preview and set-based SQL execution; human overrides always win (`team_locked`) |
| **False positives & risk acceptances** | Three scopes (specific findings, QID/CVE on one app, QID/CVE everywhere), up to 5 database-stored evidence files (10 MB each) or RITM, strict four-eyes approval, 14-day expiry reminders, automatic re-counting on reopen, and scanner-team CSV export |
| **REST API v1 & Webhooks** | Django Ninja API with OpenAPI 3.1 docs, scoped read-only service account tokens (`hrd_...`) + OAuth2 client credentials (JWKS), per-account rate limiting, keyset pagination + `updated_since` sync, and HMAC-SHA256 signed webhooks with exponential retry |
| **Enterprise security** | OIDC SSO with PKCE, `django-axes` login lockout, strict zero-inline CSP, Fernet encryption for stored secrets, CSV injection escaping, capability-based RBAC, and an append-only audit log |

---

## What changed from Herald 1

Herald 2 (branch `rebuild`) is a clean-slate rebuild of Herald 1 (tag `legacy-final` on `main`). It preserves every operational lesson learned from Herald 1 while fixing its architectural and security limitations:

| Area | Herald 1 (`legacy-final`) | Herald 2 (`rebuild`) |
|---|---|---|
| **Codebase structure** | 4 apps (`accounts`, `core`, `vulns`, `servers`); business logic mixed into views | **12 modular apps** with strict `services.py` (writes) and `selectors.py` (reads) shared by UI, API, CSV exports, and workers |
| **Server data sources** | Weekly MFS12 + Qualys + monthly CMDB | **Qualys + CMDB only** (MFS12 dropped); multi-port Qualys rows collapsed into one finding per host + QID |
| **Filtered uploads (D1 risk)** | Uploading a filtered export could close omitted alerts | **Fixed by design:** Salus closes only severities in the file; Qualys closes only severities + detection types in the file; rejected rows never prove remediation |
| **Vulnerability storage** | Title/description repeated on every alert row | Normalized `Vulnerability` catalogue shared by all `CloudFinding` and `ServerFinding` rows |
| **Background queue** | Hand-written `run_worker` polling loop | **Procrastinate** (PostgreSQL-backed queue) with 6 dedicated queues, job locks, and built-in UTC cron schedules |
| **API & integrations** | None | **Django Ninja REST API v1** (`/api/v1/`), OpenAPI 3.1 schema, scoped tokens, OAuth2 client credentials, keyset sync, and HMAC-signed webhooks |
| **Authentication** | Local passwords only; no sign-in rate limiting | Local passwords + **OIDC SSO (PKCE)** + **django-axes** lockout (5 failures / 15 min) + 12-char password policy |
| **Frontend & network** | Loaded Bootstrap from `cdn.jsdelivr.net` (required internet in browsers) | **100% self-hosted** (Bootstrap 5.3.9, Bootstrap Icons 1.13.2, htmx 2.0.11 via WhiteNoise), strict zero-inline **CSP**, dark mode, responsive mobile cards |
| **Security & auditing** | No CSP, no CSV injection protection, limited audit trail | Strict `django-csp`, formula-safe streaming CSVs, Fernet HKDF encryption, append-only `AuditEvent` log, and GitHub Actions CI |
| **Notifications** | Per-module notification code | Unified `SendBatch` engine for apps & resolver teams, global Cc/Bcc copy list, inline follow-up controls on application detail pages |

---

## What Herald doesn't do

Knowing the boundaries avoids surprises:

- **It isn't a vulnerability scanner.** Herald only knows what is in the CMDB, Salus, and Qualys reports you upload.
- **It doesn't pull live from Salus, Qualys, or ServiceNow.** Imports are file-based (CSV/Excel) with an explicit preview-and-apply gate.
- **It doesn't remediate vulnerabilities or open tickets.** It identifies owners, routes to resolver teams, emails them, and tracks progress.
- **It doesn't email application or resolver teams automatically.** Every notification, reminder, and escalation is triggered by a person. (Only password resets and false-positive decision/expiry emails are sent automatically.)
- **It doesn't provide write endpoints in API v1 yet.** API v1 is currently read-only.
- **It doesn't back itself up.** Operators must schedule PostgreSQL backups and retain `.env` (see [Operations — Backups](operations.md#3-backups-restore-and-disaster-recovery)).

---

## Key design choices

1. **Single source of truth for logic (`services.py` / `selectors.py`):** Web pages, CSV downloads, background jobs, and REST API endpoints all call the same functions, so counts, visibility, and permissions never drift.
2. **Preview before mutating live data:** Every import stages rows first. Nothing touches live tables until an Administrator clicks **Apply**, and Apply itself runs inside a single database transaction.
3. **Never delete history:** Findings move between Open and Remediated; users are deactivated rather than deleted; deleted resolver teams leave closed follow-up records behind; the audit log is strictly append-only.
4. **Humans beat automation:** Manual Qualys-to-CMDB host matches survive later imports; manual contact edits stop Salus from overwriting contacts; manual resolver-team hand-overs (`team_locked`) are untouched by routing rules until released.
5. **Four-eyes exception control:** No user — not even a Superadmin — can approve or reject their own false-positive or risk-acceptance request.
6. **Built for scale on small hardware:** Normalized `Vulnerability` records, prepared dashboard totals, partial PostgreSQL indexes, set-based SQL for routing/dispositions, and keyset cursor pagination allow Herald to handle millions of findings within ~2 GB of container RAM.
7. **No external runtime dependencies:** No Redis, no Celery broker, no Node.js build pipeline, and no browser CDN requests. Just Python/Django + PostgreSQL.

---

## Glossary

| Term | Meaning in Herald |
|---|---|
| **App ID** | The unique identifier for an application (for example `APP-1004`). Case-insensitive; cannot contain `/`, `,`, `;`, or spaces. |
| **Application** | A business system registered under an App ID, with contacts, servers, cloud accounts, and findings. |
| **Cloud account** | An AWS account, Azure subscription, GCP project, or other cloud account. Used as a fallback owner when a Salus alert has no App ID of its own. |
| **CMDB** | Configuration Management Database (ServiceNow server export). Authoritative source of server metadata, OS, retirement status, and server App ID (`u_id`). |
| **Counted finding** | An open finding that has **no** approved false positive or risk acceptance. Only counted findings appear in KPI totals, SLO counts, and emails. |
| **Disposition** | Internal name for a **false positive** or **risk acceptance** request and its lifecycle. |
| **False positive** | A finding where the scanner is wrong (e.g. software not installed, vendor backport, wrong version). Requires evidence files or a link. |
| **Follow-up** | One tracked notification conversation with an application team or resolver team for one source (`cloud` or `server`). States: Waiting, Team responded, Escalated, Closed. |
| **Not seen** | An open finding whose scanner `last_seen` date is older than `not_seen_days` (default 90 days), suggesting the asset is gone or no longer scanned. |
| **Past SLO** | An open, counted finding whose SLO due date has passed. |
| **Prepared totals** | Small summary tables (`FindingTotal`, `WeeklyFlow`) refreshed in the background so dashboards and the applications list load instantaneously even with millions of findings. |
| **QID** | Qualys Vulnerability Identifier (stored as `QID-<number>` in Herald's `Vulnerability` table). |
| **Qualys host** | A scanned server record from Qualys (`Asset Id`), linked to a CMDB `Server` automatically (by name or unique IPv4) or manually. |
| **Reaching nobody** | An open finding that has no owning application: an unassigned cloud finding, an unmatched Qualys host, or a CMDB server with no App ID. |
| **Resolver team** | A specialist team (network, platform, security agents, database) that fixes specific findings across many applications without changing application ownership. |
| **Risk acceptance** | A real vulnerability whose risk the business has formally accepted for a limited time, backed by an approved exception RITM. |
| **Routing rule** | An automated rule that hands matching open findings to a resolver team unless a human locked them (`team_locked`). |
| **Salus** | Cloud vulnerability scanner export covering container images, deployed images, cloud hosts, and serverless functions. |
| **SendBatch** | A queued job of one or more notification emails processed sequentially by the worker at `emails_per_minute`. |
| **Service account** | A non-human API client (such as the EoL application) with its own rate limit, API tokens (`hrd_...`), and/or OAuth2 client ID mapping. |
| **SLO** | Service Level Objective — target remediation date. Cloud findings use Salus's `SLO Date`; server findings calculate `first_seen + severity SLO days`. |
| **Unassigned** | A cloud finding with neither its own App ID nor an App ID on its cloud account. |
| **Unmatched host** | A Qualys host that could not be unambiguously matched to a CMDB server. |
