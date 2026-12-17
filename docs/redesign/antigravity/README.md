# Herald 2 — UI Redesign Proposal

Static HTML mockups built directly on Herald 2's local **Bootstrap 5.3** and **Bootstrap Icons** (`static/vendor/`), with **strict CSP compliance** (zero inline `style=` attributes, zero inline `<script>` tags), zero CDN dependencies, zero build step, full **390px phone responsiveness**, and built-in **light/dark mode** support via Bootstrap 5.3 `[data-bs-theme]`.

Open [`index.html`](./index.html) locally in a browser to browse all 17 mockup pages interactively.

---

## 1. Design Decisions

1. **Legacy Herald identity, modernized for Herald 2's scope.**
   Restores the legacy `bi-shield-check` + bold **Herald** brand mark (in a crisp emerald-tinted icon container on a deep slate `#111827` bar), high-contrast severity badges (`Critical`, `High`, `Medium`, `Low`, `Info`), tabular numerals (`font-variant-numeric: tabular-nums`), bold KPI numbers, and vertical activity timelines.
2. **Visual hierarchy before raw key-value dumps.**
   Herald 2's current detail pages render flat `<dl class="row small">` lists inside identical plain white cards, making critical actions (upgrading a package, assigning an App ID, sending a reminder, spotting CISA KEV or Past SLO) visually indistinguishable from passive metadata. Every redesigned detail page introduces a **severity/status-accented hero card**, a **top summary or remediation spotlight strip**, and a **clear 2-column split** separating technical evidence from ownership/workflow actions.
3. **Progressive disclosure for secondary forms.**
   Permanent inline forms in sidebars (such as "Add contact" on Application Detail or "Hand over" on Finding Detail) and raw `<details>` blocks (Notify team) are replaced with clean Bootstrap Collapse panels and Modals so pages stay scannable until an operator actually needs to edit.
4. **Strict CSP & zero-build maintainability.**
   - Every dynamic bar width (severity bars, stacked severity mix, QDS/TruRisk meters, progress bars) uses `data-width="<pct>"` hydrated by `herald.js` — matching the pattern already established in `static/js/herald.js`.
   - Every copy-to-clipboard button uses `data-copy-target="#id"`.
   - Dark mode toggles `data-bs-theme="dark"` on `<html>` via CSS custom properties in `herald.css` with no duplicate markup.

---

## 2. Proposed Navigation Structure

Today's navbar has **11 flat top-level links** plus the user button, which overflows standard laptop screens (`1280px`–`1440px`) and clips the user menu.

The proposal groups Cloud and Servers into Bootstrap dropdowns (mirroring legacy Herald) and separates workspace items from admin/utility items:

| Slot | Label & Icon | Dropdown / Destination | Badge |
| :--- | :--- | :--- | :--- |
| Brand | `bi-shield-check` **Herald** | `/` (Dashboard) | — |
| 1 | **Dashboard** (`bi-speedometer2`) | `/` | — |
| 2 | **Applications** (`bi-grid-1x2`) | `/applications/` | — |
| 3 | **Cloud ▾** (`bi-cloud`) | Cloud findings (`/cloud-findings/`), Cloud accounts (`/cloud-accounts/`), Unassigned accounts (`/cloud-accounts/?owner=unassigned`), divider, Upload Salus report (`/imports/`) | Warning count of unassigned cloud accounts (`16`) |
| 4 | **Servers ▾** (`bi-hdd-rack`) | Server findings (`/server-findings/`), Servers CMDB (`/servers/`), Unassigned servers (`/servers/?owner=unassigned`), Unmatched Qualys hosts (`/server-findings/hosts/`), divider, Upload Qualys / CMDB (`/imports/`) | Warning count of unassigned servers + unmatched hosts (`1`) |
| 5 | **Teams** (`bi-people`) | `/teams/` (with in-page pills for Teams, Routing rules, Handover history) | — |
| 6 | **False positives** (`bi-shield-x`) | `/false-positives/` | Warning count of pending approvals (`dispositions_pending`, existing) |
| 7 | **Notifications** (`bi-bell`) | `/notifications/` (Follow-ups, Send, Batches, Sent emails) | Optional active bulk-send pill (`Sending 12 / 19`, restored from legacy) |
| Right 1 | **Imports** (`bi-cloud-arrow-up`) | `/imports/` | Warning count of open/preview imports (`open_imports|length`, existing) |
| Right 2 | **Settings** (`bi-gear`) | `/settings/` | — |
| Right 3 | Theme toggle (`bi-moon-stars`) | Toggles light/dark mode | — |
| Right 4 | **User menu ▾** (avatar + name) | Email, Role badge, Change password, Sign out | — |

**Responsive behaviour:**
- **≥ 1400px**: Full icons + labels + badges fit with wide breathing room.
- **1200px – 1399px**: Decorative icons inside primary nav links hide automatically (legacy Herald pattern), keeping all items on a single clean row with zero wrapping or clipping.
- **< 1200px (tablet & 390px phone)**: Collapses cleanly into a structured full-width menu with indented sub-menus, visible badges, and a footer user bar.

See [`nav-states.html`](./nav-states.html) and [`mobile-showcase.html`](./mobile-showcase.html).

---

## 3. Page-by-Page Changes & Rationale

### The 4 Priority Detail Pages

#### A. Application Detail — `/applications/<app_id>/` ([`app-detail.html`](./app-detail.html))
- **Before:** Plain header with Delete right next to Edit; permanent 4-field "Add contact" form eating the left column; cloud & server counts shown as single badge lines with raw `<details>` for notifications; stacked tables; raw `<code>` audit events.
- **After:**
  - **Hero card** with dark monospace App ID chip + copy button, application name, source/classification/portfolio metadata chips, primary **Send reminder / Notify team** CTA (opens Bootstrap Modal), **Edit**, and a **More ▾** menu safely housing CSV export and Delete.
  - **4-card Posture KPI strip**: Open Cloud Findings, Open Server Findings, Due Soon / Past SLO, and Notification Readiness (green check when Support + Owner are set).
  - **Active follow-up callout bar** with amber accent border, recipient preview, and direct reminder button.
  - **Tabbed findings workspace** (`Cloud findings` / `Server findings`) showing an inline preview of top open findings right on the page (so users don't have to leave the app page to see what's open), followed by clean **Linked Cloud Accounts** and **CMDB Servers** tables.
  - **Right sidebar**: 2-column metadata grid, grouped **Contacts** card with a collapsible **+ Add** form (instead of permanently taking 220px), and a legacy-style **Recent Activity timeline**.

#### B. Cloud Account Detail — `/cloud-accounts/<id>/` ([`cloud-account-detail.html`](./cloud-account-detail.html))
- **Before:** Minimal 2-column stub showing only an App ID form, a tiny `<dl>`, a 1-line finding count, and raw audit logs — no breakdown by App ID and no findings list at all.
- **After:**
  - **Hero card** with provider pill (`AWS`), account name, monospace account ID with copy button, CSB ID, and prominent **No App ID assigned** badge when unassigned.
  - **Unassigned impact banner** explaining how many untagged findings reach nobody vs how many carry their own App ID from Salus.
  - **3-column top summary strip** (restored from legacy):
    1. **Account Ownership** card with searchable App ID picker, smart suggestion ("APP-1002 owns 36 of 37 findings here"), and quick link to register a new app.
    2. **Findings Posture** card with Open / Past SLO / Fixed 30d numbers, proportional stacked severity bar, and clickable severity chips.
    3. **Open Findings by App ID** breakdown showing tagged vs untagged counts.
  - **Inline Open Cloud Findings table** scoped to the account with All / Untagged / Past SLO quick toggles.
  - **Bottom 2-column row**: structured **Account Metadata & Cloud Attributes** grid alongside a clean **Assignment & Audit Timeline**.

#### C. Cloud Finding Detail — `/cloud-findings/<alert_id>/` ([`cloud-finding-detail.html`](./cloud-finding-detail.html))
- **Before:** 6 plain stacked cards; the package upgrade version (`2.9.10` → `2.15.3`) is buried mid-way inside a 15-row "Where" `<dl>`; "Who it belongs to" and "Who fixes it" are fragmented across two cards; layer ID/instruction is squashed into `<dl>`.
- **After:**
  - **Critical/Severity-accented Hero card** with large severity pill, monospace CVE, package subtitle, Open days, Past SLO chip, Asset type, Alert ID with copy button, and top-right actions (Disposition request + NVD advisory).
  - **Remediation Spotlight bar** immediately below the hero: `jackson-databind` with red→green version pills (`2.9.10 → 2.15.3`), package path, and container image tag.
  - **Left column (7 cols)**: **Affected Asset & Runtime Context** grouped into Cloud & Cluster, Image & OS (with EOL badge), and a dark monospace **Container Layer Evidence** box with copy button + prominent link to other open findings on the same asset; followed by **Vulnerability Summary**.
  - **Right column (5 cols)**: **Unified Ownership & Resolver Routing** card (Application + Who fixes it + collapsible Hand Over form), **False Positive / Risk Acceptance** card, and **SLA & Scan Timeline** milestone boxes (`First seen` / `SLO due` / `Last seen` + import links).

#### D. Server Finding Detail — `/server-findings/<id>/` ([`server-finding-detail.html`](./server-finding-detail.html))
- **Before:** Same generic `<dl>` stack; CISA KEV is a small inline badge; QDS `95` / TruRisk `537` are plain text buried inside "Detection"; Threat and Solution share one dense card; Qualys scan output is a raw `<pre>` at the bottom.
- **After:**
  - **High/KEV-accented Hero card** with large severity pill, high-visibility **CISA KEV** crimson badge, full vulnerability title, QID with copy button, Confirmed/Open chips, and Retired server warning chip.
  - **4-card Risk & Detection Score strip**: **Qualys QDS** (`95 / 100` with risk meter bar), **Asset TruRisk** (`537 / 1,000` with meter), **SLO due date** (with remaining/overdue countdown), and **Detections** (`11 · ACTIVE`).
  - **Left column (7 cols)**: **Solution & Patch Availability** elevated to the top in a soft-green callout with Category/Published/Patch dates; **Threat Intelligence** with color-coded exploit chips (`Easy Exploit`, `Public Exploit`, `CISA KEV`); dark monospace **Qualys Detection Output** terminal with one-click Copy.
  - **Right column (5 cols)**: **Server & Ownership** card combining App ID, CMDB server match badge (`Matched by IP`), Retired/Staging pills, Qualys host ID, IP, ports, and OS; collapsible **Who Fixes It** card; **Disposition** card (highlighting past rejected request `#3`); and **Detection Timeline** milestones.

---

### Main & List Pages

| Page | Mockup | Key Improvements |
| :--- | :--- | :--- |
| **Dashboard** | [`dashboard.html`](./dashboard.html) | Pill-style Cloud/Server switcher with counts; 6 KPI tiles with left semantic accents & color-coded danger/success numbers; severity horizontal bars in true severity colors (instead of single-color blue); restored **Ownership & Coverage Gaps** widget from legacy; cleaner weekly SVG chart; Top Applications table with legacy **severity pills** and contact readiness status. |
| **Applications** | [`applications.html`](./applications.html) | Quick coverage filter chips (`With open findings`, `Missing support contact`, `No contacts`); filter bar inside a crisp card; adds open Cloud/Server finding count chips directly in the table alongside contact badges. |
| **Cloud findings** | [`cloud-findings.html`](./cloud-findings.html) | Shared **Cloud** segmented sub-nav (`Findings` / `Accounts`); clickable severity & urgency pills; collapses secondary filters (`Asset type`, `Team`, `Disposition`, `Not seen`) into a **More filters** drawer instead of 10 cramped dropdowns; unified `Package → Fix` column; clean bulk-action toolbar. |
| **Cloud accounts** | [`cloud-accounts.html`](./cloud-accounts.html) | Shared **Cloud** segmented sub-nav; prominent unassigned warning banner; adds open finding count column and direct **Assign** action button per row. |
| **Server findings** | [`server-findings.html`](./server-findings.html) | Shared **Servers** segmented sub-nav (`Findings` / `Servers (CMDB)` / `Unmatched hosts`); KEV and Past SLO quick chips; bold crimson QDS scores; streamlined filter bar and bulk-action toolbar. |
| **Servers (CMDB)** | [`servers.html`](./servers.html) | Shared **Servers** segmented sub-nav; clean status chips (`Operational` / `Retired`) and App ID badges. |
| **Resolver teams** | [`teams.html`](./teams.html) | Pill sub-nav (`Teams` / `Routing rules` / `Handover history`) with counts; cleaner typography and warning chips for missing team email. |
| **False positives** | [`false-positives.html`](./false-positives.html) | Pill status tabs with pending badge; distinct dashed `False positive` vs green `Risk accepted` badges (legacy pattern); expiring-soon red date emphasis. |
| **Notifications** | [`notifications.html`](./notifications.html) | Pill sub-nav (`Follow-ups` / `Bulk send` / `Batches` / `Sent emails`); interactive status KPI cards replacing flat buttons; cleaner follow-up progress table. |
| **Imports** | [`imports.html`](./imports.html) | Inviting dropzone-style upload card on left; source chips (`Salus` / `Qualys` / `CMDB`) and highlighted `Preview ready` rows with `+/-` counts on right. |
| **Settings** | [`settings.html`](./settings.html) | Card-framed left sidebar nav; severity-accented SLO input cards (`Critical` / `High` / `Medium` / `Low`) so policy numbers are visually unmistakable. |

---

## 4. Legacy Patterns Kept & Modernized

- **Brand logo**: `bi-shield-check` + bold **Herald** wordmark (`legacy-final:templates/base.html` L54).
- **Grouped navbar dropdowns** for Cloud and Servers with actionable amber count badges (`unassigned_accounts`, `unassigned_servers`), plus icon-hiding at compact laptop widths (`1200–1399px`).
- **Active bulk-send indicator pill** in the navbar while a notification batch is sending/paused.
- **Dashboard coverage block**: unassigned alerts banner + % of apps with support contacts progress bar.
- **Top Applications severity pills** for instant visual triage instead of four plain numeric columns.
- **Vertical `.herald-timeline`** with semantic colored dots for audit and assignment history.
- **Cloud Account 3-card top strip + inline findings table** (from `legacy-final:templates/vulns/account_detail.html`).
- **Application Detail inline findings preview + modal notification compose** (replacing raw `<details>`).
- **Distinct False Positive (dashed neutral) vs Risk Accepted (soft green) badges**.

---

## 5. Backend Additions Needed for Implementation

Most of this redesign is pure template + CSS work using data already passed to templates. The following small backend additions unlock the full experience:

| Feature | Current State | Needed Addition |
| :--- | :--- | :--- |
| **Navbar unassigned counts** (`Cloud` & `Servers` badges) | Only `open_imports` and `dispositions_pending` exist in context processors (`apps/ingest/context_processors.py`, `apps/dispositions/context_processors.py`). | Add a lightweight cached/indexed context processor (e.g. `apps/core/context_processors.py`) exposing `nav_unassigned_accounts`, `nav_unassigned_servers`, `nav_unmatched_hosts`, and `active_send_batch` (gated by `can.*` permissions). |
| **Application Detail inline findings preview** | `apps/applications/views.py` passes `cloud_counts` and `server_counts` only. | Pass top 10 open `cloud_findings` and `server_findings` (ordered by `-severity`, `slo_date`) to `applications/detail.html`. |
| **Cloud Account Detail inline findings & App ID breakdown** | `apps/applications/views.py` passes `cloud_counts` only. | Pass `by_app_breakdown` (grouped count of open findings by `application__app_id`), `untagged_open_count`, `remediated_30d`, and top 15 open findings for the account. |
| **Applications List open finding counts** | `applications/_app_rows.html` shows server & account counts, not open finding counts. | Annotate queryset (or join `dashboard.FindingTotal`) with `open_cloud` and `open_server` counts + top severity for pill styling. |
| **Cloud Accounts List open finding counts** | `applications/accounts.html` shows no finding counts per account. | Annotate `CloudAccount` queryset with `open_findings=Count('findings', filter=Q(findings__status='open'))`. |
| **Dashboard contact coverage & Top Apps contact badge** | `dashboard/home.html` shows unassigned findings but not % of open apps with a support contact. | Add `apps_with_support` count and boolean `has_support` / `has_owner` per row in `top_apps`. |
| **Human-readable audit event labels** | `_history.html` outputs raw `event.action` code slugs (e.g. `account.assigned`). | Add a small `action_label` property/filter mapping audit action keys to readable titles. |

---

## 6. Files & Templates a Later Build Would Touch

- **Static assets:**
  - `static/css/herald.css` (adopt tokens and component classes from `herald-redesign.css`)
  - `static/js/herald.js` (add theme toggle persistence + copy feedback; keep existing `data-width`, `data-confirm`, `data-tip`, `data-check-all`)
  - `static/js/charts.js` (minor palette update to `--viz-1` / `--viz-2`)
- **Base & shared partials:**
  - `templates/base.html` (brand mark, grouped navbar, right utility bar, pending banner)
  - `templates/_history.html` (vertical timeline markup)
  - `templates/findings/_open_counts.html`, `templates/findings/_severity.html`
  - `templates/teams/_who_fixes.html`, `templates/dispositions/_finding_card.html`, `templates/notifications/_app_notify.html`
- **4 Priority Detail templates:**
  - `templates/applications/detail.html`
  - `templates/applications/account_detail.html`
  - `templates/findings/cloud_detail.html`
  - `templates/findings/server_detail.html`
- **Main & list templates:**
  - `templates/dashboard/home.html`
  - `templates/applications/list.html`, `templates/applications/_app_rows.html`, `templates/applications/accounts.html`
  - `templates/findings/cloud_list.html`, `templates/findings/_cloud_rows.html`
  - `templates/findings/server_list.html`, `templates/findings/_server_rows.html`
  - `templates/inventory/list.html`, `templates/inventory/_server_rows.html`
  - `templates/teams/list.html`, `templates/teams/_tabs.html`
  - `templates/dispositions/list.html`, `templates/dispositions/_status.html`
  - `templates/notifications/follow_ups.html`, `templates/notifications/_tabs.html`
  - `templates/ingest/list.html`
  - `templates/settings/_base.html`, `templates/settings/policy.html`
- **Backend views & context processors:**
  - `apps/core/context_processors.py` (new or extended) + `herald/settings/base.py`
  - `apps/applications/views.py`, `apps/dashboard/views.py`
  - Template/view tests in `tests/` (update any selectors checking nav link text or detail markup)

---

## 7. Rough Effort Estimate

| Phase | Scope | Rough Effort |
| :--- | :--- | :--- |
| **1. Design system & Navigation** | `herald.css`, `herald.js`, `base.html`, new nav context processor + tests | 1–1.5 days |
| **2. The 4 Detail Pages** | `applications/detail`, `account_detail`, `cloud_detail`, `server_detail` + backend preview queries & `_history.html` timeline | 2–2.5 days |
| **3. Dashboard & Findings Lists** | `dashboard/home.html`, `cloud_list`, `server_list`, `accounts`, `servers`, `applications/list` + queryset count annotations | 1.5–2 days |
| **4. Workflow & Admin Pages** | `teams`, `dispositions`, `notifications`, `imports`, `settings` + responsive QA & test updates | 1–1.5 days |
| **Total** | Full implementation, dark mode verification, phone QA, and test suite pass | **~6–7.5 engineering days** |
