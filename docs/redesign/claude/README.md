# Herald 2 redesign: Claude's proposal

Static HTML mockups for review. Nothing in the app was changed. Open `index.html` in a browser to see them all.

- **Data:** copied from the live app (http://localhost:8100) on 16 Dec 2026. "Due tomorrow" and similar phrases are relative to that day.
- **Stack:** the mockups use the app's own Bootstrap 5.3 and Bootstrap Icons, copied from `static/vendor` into `assets/vendor/`. They have no inline `style=` and no inline `<script>`, so they already follow the CSP.
- **Design notes:** the purple dashed boxes explain each choice. The "Hide design notes" button at the bottom right removes them.
- **Screenshots:** every page at 1440px is in `screenshots/`, plus two pages at phone width (`phone-*.png`).

## Files

| File | What it shows |
|---|---|
| `index.html` | A gallery of every mockup |
| `nav.html` | The nav closed, each menu open (Cloud, Servers, user), every badge showing, and the import banner |
| `phone.html` | Five pages in 390px phone frames, including the open menu and three detail pages |
| `dashboard-phone-nav.html` | The phone menu opened, with Cloud expanded (used by `phone.html`) |
| `app-detail.html` | **Detail:** `/applications/APP10001/` |
| `cloud-account-detail.html` | **Detail:** `/cloud-accounts/10/` (sub-analytics-prod) |
| `cloud-finding-detail.html` | **Detail:** `/cloud-findings/ALR-100103/` |
| `server-finding-detail.html` | **Detail:** `/server-findings/4/` |
| `dashboard.html`, `applications.html` | Main pages |
| `cloud-findings.html`, `cloud-accounts.html` | The Cloud group |
| `server-findings.html`, `servers.html` | The Servers group |
| `teams.html`, `false-positives.html`, `notifications.html`, `imports.html`, `settings.html` | Main pages, at least at header and layout level |
| `assets/herald-redesign.css` | The CSS a build would merge into `static/css/herald.css` |
| `assets/herald-redesign.js` | The JS a build would merge into `static/js/herald.js` |
| `assets/mockup-only.*` | Mockup scaffolding only: design notes, gallery and phone frames |
| `_build/` | A Python script that writes the pages from one shared nav and layout (`python3 _build/build.py`) |
| `screenshots/` | PNGs of every page |

## Design decisions

1. **The old app's look, tidied.** It used a light grey page (`#f3f4f6`), white cards with no border and a soft shadow, small uppercase card titles, big bold numbers, severity pills and a timeline. The new app has thin-bordered cards, `h6` headers and small grey text, so everything has the same weight. The mockups bring the old look back and add a few new parts:
   - a page header with a back link, title, metadata line, status chips and actions on the right;
   - a fact strip;
   - section tabs.
2. **One way to show each thing.** Every severity is the same pill. Every date that is past its SLO is red with an alarm icon, and every date due within 7 days is amber with "in N days". Every list is the same table: a filter bar, active-filter chips, a bulk-action bar and pagination. Every detail page has the same skeleton:
   - the header;
   - a fact strip ("whose is it, who fixes it, where");
   - a main column (what it is and how to fix it);
   - a sticky side column (timeline, ownership, false-positive status).
3. **Detail pages answer the next question.** Today they are mostly `<dl>` lists split across two columns. The mockups lead with the decision-making facts and turn data into answers:
   - The fix shows as `2.35 → 2.35-0ubuntu3.6`.
   - The SLO shows as "due tomorrow".
   - A retired CMDB server that Qualys still detects gets a callout.
   - An account with no App ID says whether that actually matters (0 of 33 findings rely on it) and suggests an App ID.
4. **Forms open on demand.** "Hand to…" and "Mark as false positive…" become header buttons that open the existing forms in a Bootstrap modal. Today these forms sit open in the left column. Adding a contact opens in a collapse. Delete moves into a "⋯" menu.
5. **Phone width works.** Below 1200px:
   - The nav collapses. The avatar stays next to the menu button, so the user menu is always reachable.
   - Tables become stacked, labelled rows (`.table-stack`, using `td[data-label]` and pure CSS).
   - Side columns move under the main column.
6. **Dark mode is optional and cheap.** Bootstrap 5.3's `data-bs-theme` handles it. Herald's own colours are CSS variables with dark values. The user menu offers Light, Dark or Match my device. The choice is stored in `localStorage` by `herald.js`, with no backend.
7. **Severity colours:** Critical keeps today's dark red (`#7a1022`, decided 17 Dec 2026). High, Medium and Low use the old app's palette: red `#d32f2f`, orange `#f57c00` and blue `#1976d2`. High is a brighter red than today's `#c8102e`, so it is easier to tell apart from Critical.

## Navigation

```
[shield] Herald   Dashboard  Applications  Cloud ▾ (13)  Servers ▾ (1)  Teams  False positives (n)  Notifications  Imports (n)  Settings      (QA) ▾
                                           ├ Cloud findings      311 open   ├ Server findings        13 open
                                           ├ Cloud accounts           18    ├ Servers (CMDB)              64
                                           ├ Accounts that need           ├ Unmatched Qualys hosts      none
                                           │   an App ID           [13]     ├ Servers without an App ID   [1]
                                           ├ ─────────                      ├ ─────────
                                           └ Upload a Salus report          ├ Upload a Qualys report
                                                                            └ Upload a CMDB report
User menu: name, email, role · Change password · Theme (Light / Dark / Match my device) · Sign out
```

- **Logo:** `bi-shield-check` and a bold "Herald", as in `legacy-final:templates/base.html` line 54.
- **Structure:** your suggestion, as is. That is nine items, down from eleven, with Cloud and Servers as Bootstrap dropdowns, as in the old app. I kept Teams, Notifications, Imports and Settings as plain links, as you listed them.
- **Badges kept:** False positives waiting (`dispositions_pending`) and open imports (`open_imports`).
- **Badges added:**
  - Cloud shows the number of accounts that need an App ID. That is an account with no App ID whose open findings have no App ID of their own (13 today, not the 16 that have no App ID at all).
  - Servers shows the number of Qualys hosts not matched to CMDB plus the servers without an App ID that have open findings.
  - Both are optional, and both need a small backend change (see below).
- **Optional:** the old app's "Sending 4 / 12" pill for an email batch in progress.
- **Fitting it in:** the menu expands at 1200px, as today.
  - The user menu is only an avatar (the name shows from 1400px), so it can't be cut off.
  - Menu icons show from 1500px up, as in the old app, and always in the phone menu.
  - At exactly 1200px the whole bar, avatar included, fits with about 100px to spare (checked in Firefox). Today eleven items and a full-name user button overflow it.
- **Section tabs:** the pages inside a group repeat it as tabs under the page title. For example, Cloud has Findings 311, Cloud accounts 18 and Need an App ID 13. The sibling page is then one click away without opening the menu.
- **Upload links:** the "Upload a … report" links go to Imports with the kind already chosen (`?kind=salus`).

## Page by page

### Application detail (`/applications/<app_id>/`)
- **Header:**
  - The title is the App ID and name.
  - One metadata line shows the source, whether contacts are managed in Herald, the portfolio and the data classification.
  - Actions: "Send a reminder" (primary, or "Send to support" when there is no follow-up yet), Edit, and "⋯" (CSV, Delete).
- **Stat tiles:** open findings (cloud and server), Critical or High (with a severity bar), past SLO (with "N due in the next 7 days"), remediated in 30 days, and the follow-up state. These are the old app's Summary card.
- **Main column:** a tabbed card with Cloud findings, Server findings, Servers, Cloud accounts and History.
  - The findings tabs show the real rows, as the old app did, with a filter and the bulk bar.
  - Today the page shows only counts that link away.
  - Each tab reuses the list page's row partial, loaded with htmx (`?app_id=…`), so there is only one table design to maintain.
- **Side column:**
  - Notifications: per source, the state, recipients and an inline "Send a reminder…" that expands.
  - Contacts: grouped by role, each with an initials avatar and a source badge. Remove shows on hover, and "Add" opens a collapse.
  - Details.
- **Why:** you can see which findings the application has without leaving the page. The email action, which is what this page is for, is the main button.

### Cloud account detail (`/cloud-accounts/<id>/`)
- **Header:**
  - A provider icon (`bi-amazon`, `bi-microsoft` or `bi-google`), the account name and a "No App ID" badge.
  - The account ID in a monospace font with a copy button, and the date it was added and its source.
- **Stat tiles:** open findings (with a severity bar), past SLO, **"rely on this account's App ID"** (open findings with no App ID of their own), and remediated.
- **Side column:**
  - An App ID card, outlined in amber while the account has none. It suggests the App ID most of the open findings carry ("All 33 open findings say APP-1004 · Use it"), then shows the existing picker.
  - "Open findings by App ID" with bars, from the old app.
  - Account details, including the Salus attributes: CMS, participating firm, CSB ID, country and function.
  - The App ID history as a timeline, from the old app.
- **Main column:** the account's findings, in the standard table.
- **Why:** today the page always warns "won't reach anyone", even here, where every finding already reaches APP-1004. The page should say how much is actually at stake and give the one-click fix.

### Cloud finding detail (`/cloud-findings/<alert_id>/`)
- **Header:**
  - A severity pill, the CVE (linked to NVD), the package and asset type, and the Alert ID with a copy button.
  - Status chips: Open for N days, SLO due (with days left, or "past by N days"), and Counted / Not counted.
  - Actions: "Hand to a team…" and "Mark as false positive…".
- **Fact strip:** the application and where its App ID came from, who fixes it, the cloud account, and "N other open findings on the same asset".
- **Main column:**
  - **The fix:** the package with a current → recommended version diff, the package path and the image layer instruction.
  - **Vulnerability:** the description and the NVD link.
  - **Where it runs:** grouped into Image (image, registry, repository, layer and OS, with an end-of-life chip) and Runtime (asset type, asset ID, cluster, instance and environment).
- **Side column:**
  - A timeline: first seen, last seen and the SLO date as an upcoming (dashed) point, with the import numbers.
  - False-positive status.
  - Who fixes it, with a "Hand to a resolver team…" button.

### Server finding detail (`/server-findings/<id>/`)
- **Header:**
  - A severity pill, the title, the QID with a copy button, the detection type, the category and the server.
  - Chips: Open for N days, **CISA known exploited** (solid red), SLO with days left, and Counted.
- **Fact strip:** the CMDB server (with a Retired badge and the match method), the application, who fixes it, and the Qualys risk (QDS, TruRisk and times detected).
- **Callout:** shown only when CMDB says the server is retired but Qualys still detects the finding.
- **Main column:**
  - **Threat**, with the threat indicators as tags and KEV in red.
  - **Solution**, with the URL Qualys puts in brackets turned into a button, and the patch release date in context.
  - **What Qualys found**, as a code block with a Copy button.
- **Side column:**
  - The detection timeline: first detected, last detected and SLO due.
  - Who fixes it, with the hand-over history as a timeline.
  - The Qualys host: name, ID, IPs, OS and ports.
  - False-positive status, including earlier requests ("risk acceptance #3 was rejected").

### Dashboard
- **Same content as today.** The Cloud | Servers choice becomes a segmented switch, and "Recount" sits next to "Counted at".
- **Tiles:** six, in the old app's style, coloured only when a number is good or bad. "Reaching nobody" moves into the tiles.
- **Severity bars:** in severity colours (today they are all blue), with the "reaching nobody" call to action under them.
- **Weekly chart:** the same SVG chart as today.
- **Top applications:** gains a severity bar per application.
- **Follow-ups:** shown as four numbers.

### Applications list
- **New columns:** open findings (count and severity bar) and past SLO.
- **Contacts:** a Support tick and an Owner tick, plus "Can't be emailed" when there is no support team.
- **New filter:** "Has open findings" / "Has past-SLO findings".
- **Sort order:** open Critical, then High.

### Cloud findings and cloud accounts (the Cloud group)
- **Header:** one "Cloud" header with section tabs.
- **Summary chips:** clickable, by severity, plus Past SLO and No App ID.
- **Cloud findings:**
  - Filters: search, Status, Severity, App ID and **More filters**. The other six drop-downs go in a collapse, with active filters shown as removable chips.
  - Rows: Fix (current → recommended) and Where (image and instance) get their own columns.
  - Ticking rows shows a dark bulk bar ("2 selected · Hand to a team… · Mark as false positive… · CSV") instead of the form that is always shown under the table today.
- **Cloud accounts:**
  - A new "Reaching nobody" column sorts unassigned accounts by how much they matter.
  - The callout says 13, not 16.
  - Each row has an Assign button.

### Server findings and servers (the Servers group)
- **Header:** one "Servers" header with the tabs Findings, Servers, Unmatched Qualys hosts and Servers without an App ID. Today "Unmatched hosts" is a button that is easy to miss.
- **Server findings:**
  - A new SLO column: today the SLO date is only on the detail page.
  - KEV and Reopened badges next to the title.
  - Ports under the QID.
- **Servers:**
  - A new open-findings column.
  - A warning icon on retired servers that still have detections.

### Teams
- The long explanation moves into a proper empty state with "Add the first team". The live app has no teams.
- A populated example table is shown below it with made-up rows, marked as an example.
- Teams and Routing rules are underline tabs with counts.

### False positives
- The four state tabs become underline tabs with counts.
- The "how to ask" text becomes a small info callout.
- The type is a badge (grey for false positive, green for risk accepted).
- The status is a chip.

### Notifications
- Underline tabs: Follow-ups, Send, Batches and Sent emails, with counts.
- The four follow-up states become stat tiles.
- The "open, first → latest" column gets a trend arrow.

### Imports
- The upload form has the three kinds as choice cards with icons (Salus, Qualys and CMDB), so a file is less likely to be uploaded as the wrong kind. The file input sits in a drop area.
- A "How it works" card gives three numbered steps: upload, preview, apply.
- In the history, each row has a kind icon, and the Rejected count is red when it is not zero.

### Settings
- The same side navigation, grouped: General (Findings policy, Email), Access (Users, Roles, Service accounts), Integrations (Webhooks) and Records (Audit log).
- Findings policy is split into cards. SLO days sit next to their severity pill, with a "days" suffix.
- The resolver-team option becomes a switch.

### Pages not mocked
The CMDB server detail, team detail, false-positive detail, import detail, notification send and batch pages, and the other settings pages. They would use the same parts: page header, fact strip, cards with `card-title-sm`, `.kv` lists, timeline and the standard table.

## Old-version patterns kept

- The `bi-shield-check` brand with a bold wordmark.
- Bootstrap dropdowns for Cloud and Servers, with count badges and the upload links inside.
- Nav icons that hide on mid-width screens.
- The "Sending x / y" pill.
- The light grey page with borderless shadowed cards, the `card-title-sm` labels and the big `.stat` numbers.
- The `.sev` pills, and the old palette for High, Medium and Low.
- "← Back" links above the title.
- The timeline for history: assignments, hand-overs and detections.
- Summary numbers on detail pages (open, past SLO, remediated).
- The findings table on the application and account pages.
- "Open by App ID" on the account page.
- Tabs with count badges on the application page.
- Recent notifications on the application page.
- The banner for an import waiting to be applied.

## What a build would touch

**Shared**
- `templates/base.html`: the brand, grouped nav, user menu, theme choice and toggler placement.
- `static/css/herald.css`: merge `assets/herald-redesign.css`. Replace today's `.sev-*` and `.stat-*` rules; keep the `viz-*` rules.
- `static/js/herald.js`: merge `assets/herald-redesign.js` (theme, bulk bar). `data-width` and copy already exist.
- New partials:
  - `templates/_page_header.html` (back link, title, sub line, actions);
  - `_section_tabs.html` (Cloud and Servers groups);
  - `_stat.html`;
  - `_sevbar.html`;
  - `_timeline.html`;
  - `_filter_chips.html`;
  - `_bulk_bar.html`.
- Updated partials:
  - `_pagination.html` (ellipsis);
  - `_page_size.html`;
  - `_history.html` (as a timeline);
  - `findings/_severity.html`;
  - `findings/_open_counts.html` (as chips).

**Detail pages**
- `applications/detail.html`
- `applications/account_detail.html`
- `findings/cloud_detail.html`
- `findings/server_detail.html`
- The forms move into modals: `teams/_who_fixes.html`, `teams/_hand_over_bar.html` and `dispositions/_finding_card.html`.
- `notifications/_app_notify.html`

**Lists**
- `findings/cloud_list.html`, `_cloud_rows.html`, `server_list.html`, `_server_rows.html` and `hosts.html`
- `applications/list.html`, `_app_rows.html` and `accounts.html`
- `inventory/list.html` and `_server_rows.html`

**Other pages**
- `dashboard/home.html`
- `teams/list.html` and `_tabs.html`
- `dispositions/list.html`
- `notifications/_tabs.html` and `follow_ups.html`
- `ingest/list.html`
- `settings/_base.html` and `policy.html`

**Tests**
- Template tests that assert on markup or the nav text will need updating.
- The CSP tests should keep passing, because nothing inline is added.

## What the backend needs

| Need | Where | Notes |
|---|---|---|
| Nav counts: cloud accounts needing an App ID, servers without an App ID that have open findings, unmatched Qualys hosts | New context processor (for example `apps/core/context_processors.py`) | Cache it for about 60s, or recompute when an import is applied or an App ID changes. The section-tab counts (open findings, accounts, servers) can come from the same place. |
| Per-application open counts by severity, and past SLO | Applications list query | Annotations over cloud findings and server findings (via `host__server__application`), plus sorting by them. |
| App detail: "due in 7 days", "remediated in 30 days", and findings rows in tabs | App detail view, and the cloud and server list views | The list views need to render only their rows partial for an htmx request with `app_id`. Check what `_cloud_rows.html` supports today. |
| Account detail: open by App ID, open with no App ID of their own, a suggested App ID, remediated count | Account detail view | The suggestion is shown when one `salus_app_id` covers most of the open findings. |
| Accounts list: open and "reaching nobody" per account, and a "Needs an App ID" filter | Accounts list query | Annotations. |
| Servers list: open findings per server | Inventory list query | Annotation. |
| Server findings list: SLO due column | Server list | Uses the existing `slo_due`. Check for an N+1 on the policy lookup. |
| Server finding detail: earlier false-positive requests on this finding | Server and cloud detail views | Query dispositions that covered this finding. |
| Server finding detail: retired-but-detected callout, URL pulled out of the Solution text | Template, plus a small template filter | No model change. |
| Imports: `?kind=` preselects the kind | Ingest upload form initial value | Small change. |
| Optional "Sending" pill | Context processor | The active `SendBatch`, if any. |

Nothing needs a migration. Dark mode needs no backend unless you want the choice saved per user.

## Rough effort

| Part | Days |
|---|---|
| Base, nav, CSS and JS, shared partials | 2 |
| Four detail pages, including modals for the forms | 3.5 |
| Cloud and Servers lists, accounts, servers, applications (with tabs, bulk bar and filters) | 2.5 |
| Dashboard, Teams, False positives, Notifications, Imports, Settings | 1.5 |
| Backend counts and annotations, with tests | 2 |
| QA at desktop and phone width, light and dark, and test updates | 1.5 |
| **Total** | **about 13 days** |

It can ship in phases:
1. Nav and base.
2. The four detail pages.
3. The lists.
4. The rest.

Each phase works on its own.

## Open questions for you

1. ~~Should Critical be purple or stay dark red?~~ Decided: dark red.
2. ~~Avatar-only user menu until 1400px?~~ Built as proposed.
3. ~~The new Cloud and Servers badges?~~ Built as proposed.
4. ~~Dark mode in the first build?~~ Built as proposed: Light, Dark or Match my device, in the user menu.

## Build (17 Dec 2026)

The proposal was approved with one change, Critical stays dark red, and has been built on the `rebuild` branch. Nothing is committed yet.

**Where it differs from the mockups**
- **Menu item counts:** the counts inside the Cloud and Servers menus ("311 open", "18") are left out, because they would add queries to every page. The section tabs show the same numbers.
- **Not built:** the optional "Sending 4 / 12" pill.
- **Tab counts:** the Teams and Notifications tabs have no counts. The False positives tabs do, because their counts already existed.
- **Application list counts:** these come from the dashboard's prepared totals (`FindingTotal`), so they are as fresh as the last dashboard count. The list says when that was.
- **Application page:** "Send a reminder" jumps to the Notifications card, where the per-source forms are.
- **Rows on detail pages:** the application page shows the first 25 open findings per source, and the cloud account page the first 15. Both link to the full list.
- **Count chips:** they read number first ("44 Critical").
- **Pages not redesigned one by one** (forms, the server, team, import and false-positive detail pages, notification send, batches and log, the other settings pages, sign-in): they take the new look from shared CSS rules for `card-header h6`, `table-light` and `h1.h3`.

**Backend added:** `apps/core/context_processors.nav_counts`, `apps/core/sections.py`, `apps/core/templatetags/herald.py`, `apps/findings/chips.py`, `apps/dashboard/selectors.with_open_totals`, and the filters `owner=needs` (cloud accounts and servers), `findings=` and `sort=` (applications) and `?kind=` (imports). There are no migrations.

**Tests:**
- New tests are in `tests/test_layout.py`.
- `tests/test_cloud_accounts.py::test_unassigned_accounts_are_flagged` now checks the new "needs an App ID" callout.
- 424 tests pass, and ruff is clean.
