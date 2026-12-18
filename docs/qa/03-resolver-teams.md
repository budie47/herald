# QA Report — Task 3: Resolver Teams Redesign & Bulk Team Import

**Date:** 2026-12-18  
**Scope:** Task 3 only — Resolver teams sectioned form (`templates/teams/form.html`), detail and list page redesign (`templates/teams/detail.html`, `templates/teams/list.html`, `templates/teams/_contact.html`), case-insensitive unique team names, email routing verification, migrations `0002_tidy_team_contacts` and `0003_team_name_unique_ignoring_capitals`, bulk team import (`/teams/import/`, `apps/teams/importer.py`, shared `apps/core/bulk_import.py`, `templates/_import.html`, `templates/teams/import.html`), plus a quick regression check of `/applications/import/` after the shared-code refactor.  
**Overall verdict:** **Pass with minor issues** — all core Task 3 UI flows, browser UX, permissions, audit entries, email routing (team notices, reminders, escalations, post-escalation reminders), application-import regression check, and the full 491-test suite pass. Found **1 medium bug** (migration `0002` can steal an already-existing `"<Name> (2)"` name and unnecessarily rename an unrelated team to `"<Name> (2) (2)"`) and **3 low bugs** (`Team email` / `Also notify` accept 255–320 character addresses instead of enforcing the 254-char RFC 5321 / `escalation_email` cap; punctuation-only cells like `,` or `;` in bulk Update wipe existing emails; pre-existing missing `ORDER BY` on `/teams/` after `.annotate(Count(...))`), plus confirmed carryover of shared-code bugs already reported in QA 2.

---

## Test Environment

- Isolated Django server run from the working tree inside `herald-v2-app` (`herald-qa-03-web`) on `http://127.0.0.1:8197` against dedicated temporary PostgreSQL databases (`herald_qa_03` and `herald_qa_03_mig`) inside `herald-rebuild-testdb` (container stopped and both databases dropped after QA).
- Live app and database on port `8100` (`herald-v2-web-1` / `herald-v2-db-1`) were not touched.
- Real browser testing performed via T3 Code preview browser (incognito profile) across Administrator (`admin@qa.local`), Operation (`ops@qa.local`), Team Member User (`member@qa.local`), and Outsider User (`outsider@qa.local`), supplemented by Django client, locmem outbox, and migration verification scripts.

---

## Automated Checks

| Check | Result | Details |
|---|---|---|
| Full test suite (`pytest -v`) | **PASS** | `491 passed in 48.01s` (including `tests/test_teams.py`, `tests/test_team_contacts_migration.py`, `tests/test_team_import.py`, `tests/test_application_import.py`) |
| Linter (`ruff check .`) | **PASS** | `All checks passed!` |
| Migration check (`manage.py makemigrations --check --dry-run`) | **PASS** | `No changes detected` |

---

## QA Coverage & Results

| Area | Status | What was verified |
|---|---|---|
| Sectioned form (`templates/teams/form.html`) | **PASS** | Two fieldsets in order: `#details` (**Team details**: `Team name`, `Description`) and `#contacts` (**Notification contacts**: `Team email`, `Escalation contact name`, `Escalation contact email`, `Also notify`) with help text, visibility note, and Cancel/back links on both add and edit. |
| Happy path: Add & Edit in browser | **PASS** | Created `Database Ops` with leading/trailing spaces, multiline description, semicolon/comma/newline-delimited mixed-case duplicate emails; verified normalization/deduplication, flash (`Team Database Ops saved.`), detail rendering, pre-filled Edit form via `/teams/<pk>/edit/#contacts`, and case-only self-rename (`Database Ops` → `DATABASE OPS`). |
| Validation (duplicates, emails, lengths, whitespace) | **PASS** *(minor issue: Bug #2)* | Verified whitespace-only name rejected (`This field is required.`), case-insensitive duplicate name rejected directly on the `Team name` field (both Add and Edit, no non-field alert), malformed emails rejected in `Team email` and `Also notify`, multiple addresses rejected in `Escalation contact email` (single-address rule), `name` >100, `escalation_name` >150, `escalation_email` >254, and `emails` >320 all cleanly rejected with HTTP 400. Unlike Task 1, no 500 crash occurs on >254-char emails; however, `Team email` and `Also notify` accept 255–320 char addresses (Bug #2). `escalation_name` without `escalation_email` is saved and rendered cleanly. |
| Detail page (`templates/teams/detail.html`) | **PASS** | Description renders under team name (`#team-description`, preserving line breaks). **Notification contacts** card (`#contacts`) matches the application page's layout with avatar initials, `Edit` anchor to `/teams/<pk>/edit/#contacts`, and clear empty-state warnings (`No team email. Herald can't email the team until there is one.` and `No escalation contact email. Escalations need one.`), disabling the notify button when there is no team email. |
| List page (`templates/teams/list.html`) & search | **PASS** *(minor pre-existing issue: Bug #4)* | **Import** button sits immediately left of **Add team** for `teams.manage` users. **Contacts** column displays team emails (or `No team email` warning badge), `Escalation: <name> · <email>` (handling name-only cleanly), and `Also notify: N email(s)`. Search matches escalation contact name (`Maya Chen`), escalation email, and Also notify email (`soc-watch@qa.local`). Found pre-existing arbitrary row ordering after `.annotate(Count(...))` (Bug #4). |
| Permissions (`teams.manage`) & visibility | **PASS** | Verified in browser: Operation (`ops@qa.local`) sees all teams and detail pages without Import/Add/Edit/Delete buttons and receives HTTP `403` on `/teams/new/`, `/teams/<pk>/edit/`, `/teams/import/`, and template downloads. User on `Also notify` (`member@qa.local`) sees only `Security Agents` (`200`), gets `404` on other teams and `403` on manage/import routes. Outsider User (`outsider@qa.local`) sees `"You aren't on any resolver team"` with no action buttons. |
| Audit log | **PASS** | Verified in `/settings/audit/`: `team.created`, `team.updated` (with exact field diffs), and one `teams.imported` event per confirmed import file (with `file`, `existing`, `new`, `update`, `unchanged`, `skip`). |
| Email routing (outbox verification) | **PASS** | Verified against Django locmem outbox with site copy (`bcc`) enabled: initial server notice and reminder go `to=team email`, `cc=also notify` (deduplicated against `to`), `bcc=site copy`; escalation goes `to=escalation contact email`, `cc=team email + also notify`, `bcc=site copy`; post-escalation reminder keeps going `to=escalation contact email`, `cc=team email + also notify`; cloud notice routes identically; team without `emails` is cleanly skipped (`Team No Contacts Yet has no team email. Add one to notify it.`). |
| Migrations `0002` & `0003` | **FAIL** *(see Bug #1)* | Tested on isolated DB migrated `0001` → `0002` → `0003` → `0001` → `0003` with raw pre-0002 messy data: trimmed names, lower-cased/deduplicated/comma-separated email lists, preserved invalid entries flagged on next `TeamForm` save, trimmed/lower-cased escalation fields, 100-char collision truncation, unchanged `updated_at`, DB `IntegrityError` on case-insensitive duplicate inserts, and all attached `CloudFinding`, `ServerFinding`, `RoutingRule`, and `FollowUp` relations intact. **However:** if `"Alpha"`, `"alpha"`, and `"Alpha (2)"` exist in chronological order, `0002` renames `"alpha"` to `"alpha (2)"` and then unnecessarily renames the unrelated `"Alpha (2)"` to `"Alpha (2) (2)"` (Bug #1). |
| Bulk team import (`/teams/import/`) | **PASS** *(see Bug #3 & QA 2 carryovers)* | Verified in browser and via client probes: CSV + Excel templates (`herald-resolver-teams-template.csv/.xlsx`, `@` text cells, guide sheet, 404 on unknown format, empty template error), `.csv` (UTF-8 BOM, comma, semicolon, tab, Windows-1252), `.xlsx` (with preamble), `.xlsm`, all documented header aliases, Update vs Skip mode, case-insensitive matching, in-file duplicate detection (case-insensitive), all-or-nothing error blocking, confirm token single-use & `405` on GET apply, concurrent count-change re-check, XSS escaping, limits (`5,000` rows previewed in `17.11s`, `5,001` rows and `>10 MB` rejected), and confirmed imports never rename teams or touch finding assignments. Found punctuation-only cell edge case (Bug #3) and confirmed shared-code carryovers from QA 2. |
| Application import regression (`/applications/import/`) | **PASS** | Ran happy-path CSV upload, preview, and apply (`APP-QA3-IMP`) in browser after the shared `apps/core/bulk_import.py` refactor; completed cleanly with redirect flash (`1 added`) and application visible on `/applications/`. |

---

## Bugs Found (New in Task 3)

### Bug 1 — Migration `0002_tidy_team_contacts` can steal an already-existing `"<Name> (2)"` name and unnecessarily rename an unrelated team
- **Severity:** Medium
- **Suspected location:** [`apps/teams/migrations/0002_tidy_team_contacts.py:37-45`](file:///home/budie/Projects/herald/apps/teams/migrations/0002_tidy_team_contacts.py#L37-L45) (`forwards`, `_free_name`)
- **Steps to reproduce:**
  1. On a database at `teams.0001_initial`, have three teams in chronological `created_at` order (all distinct and legal pre-0002):
     - Team 1 (day 1): `"Alpha"`
     - Team 2 (day 2): `"alpha"`
     - Team 3 (day 3): `"Alpha (2)"`
  2. Run `python manage.py migrate teams 0003_team_name_unique_ignoring_capitals`.
- **Expected:** Team 1 keeps `"Alpha"`, Team 3 keeps its already-unique name `"Alpha (2)"`, and Team 2 (the duplicate) gets the next unused suffix `"alpha (3)"`.
- **Actual:** `taken` is only populated as rows are visited in `(created_at, pk)` order. Team 2 collides with `"ALPHA"` and `_free_name("alpha", taken)` assigns `"alpha (2)"`. When the loop then reaches Team 3 (`"Alpha (2)"`), `"ALPHA (2)"` is now in `taken`, so Team 3 is unexpectedly renamed to `"Alpha (2) (2)"`.
- **Suggested fix:** Pre-populate `reserved = {(t.name or "").strip().upper() for t in teams}` and pass `taken | reserved` to `_free_name()` so generated suffixes never collide with an existing team's name.

### Bug 2 — `Team email` and `Also notify` accept 255–320 character emails, inconsistent with `Escalation contact email` (254 chars) and RFC 5321
- **Severity:** Low
- **Suspected location:** [`apps/teams/forms.py:9-18`](file:///home/budie/Projects/herald/apps/teams/forms.py#L9-L18) (`clean_email_list`)
- **Steps to reproduce:**
  1. Open `/teams/new/` (or upload a CSV to `/teams/import/`).
  2. Enter a syntactically valid 268-character email (e.g. 60 `a`s + `@` + four 50-char labels + `.com`) in **Team email**, **Escalation contact email**, and **Also notify**.
  3. Submit the form.
- **Expected:** All three email fields enforce the same 254-character maximum (matching `EmailField` / RFC 5321 `RCPT TO` limit).
- **Actual:** `Escalation contact email` rejects the address (`"Ensure this value has at most 254 characters (it has 268)."`), while `Team email` and `Also notify` accept and save it because `clean_email_list()` uses `forms.EmailField()` (whose Django 5 default `max_length` is `320`, rejecting only >320 chars) and `ResolverTeam.emails` / `extra_emails` are `TextField`. *(Note: unlike QA 1 Bug #1 on `ApplicationForm`, this does **not** crash with HTTP 500.)*
- **Suggested fix:** Use `forms.EmailField(max_length=254)` in `clean_email_list()`.

### Bug 3 — Separator-only cells (`,` or `;`) in `Team email` or `Also notify` wipe existing emails during bulk Update
- **Severity:** Low
- **Suspected location:** [`apps/teams/importer.py:125-140`](file:///home/budie/Projects/herald/apps/teams/importer.py#L125-L140) (`_plan_update`)
- **Steps to reproduce:**
  1. Have an existing team `Security Agents` with `Team email = "agents@qa.local, agents-oncall@qa.local"` and `Also notify = "member@qa.local"`.
  2. Upload a CSV in **Update them** mode containing row `Team name = Security Agents`, `Team email = ","`, `Also notify = ";"`.
  3. Inspect the preview and click **Import**.
- **Expected:** Per `TEMPLATE_NOTES` (`"When updating, an empty cell keeps the current value... To remove an email, edit the team in Herald."`), a cell containing only separators should either keep the current emails or fail validation rather than clearing them.
- **Actual:** `(row.get(k) or "").strip()` treats `","` and `";"` as filled, then `clean_email_list()` splits them to `""`. Preview plans `Team email: (none)` (with warning `"No Team email: Herald can't email the team until there is one."`) and `Also notify: (none)`, wiping both fields on apply.
- **Suggested fix:** In `_plan_update()`, treat email cells where `not split_emails(row.get(k))` as unfilled (or reject punctuation-only cells in `clean_email_list()`).

### Bug 4 — Resolver teams list (`/teams/`) renders in arbitrary database order instead of alphabetical order *(pre-existing)*
- **Severity:** Low
- **Suspected location:** [`apps/teams/views.py:41-43`](file:///home/budie/Projects/herald/apps/teams/views.py#L41-L43) (`team_list`), [`apps/teams/models.py:60`](file:///home/budie/Projects/herald/apps/teams/models.py#L60) (`Meta.ordering = ["name"]`)
- **Steps to reproduce:**
  1. Have several resolver teams (e.g. `Cloud Platform`, `DATABASE OPS`, `Mute Imported`, `Network Platform`, `No Contacts Yet`, `Security Agents`).
  2. Open `/teams/`.
- **Expected:** Teams are listed alphabetically by name per `ResolverTeam.Meta.ordering = ["name"]`.
- **Actual:** `.annotate(rules=Count(...))` creates a `GROUP BY teams_resolverteam.id` query and Django drops `Meta.ordering` on `GROUP BY` annotations, producing SQL with no `ORDER BY` clause. Rows rendered in arbitrary hash-aggregate order (`Network Platform`, `Cloud Platform`, `No Contacts Yet`, `DATABASE OPS`, `Security Agents`, `Mute Imported`).
- **Suggested fix:** Add `.order_by("name")` (or `Lower("name")`) after `.annotate(...)` in `team_list()`.

---

## Cross-Reference to Earlier QA Bugs (Shared Code)

Per instructions, shared-code bugs already reported in QA 2 are **not** re-filed above; their status on Task 3 was verified as follows:

- **QA 2 Bug #1 (UTF-16 / NUL-byte CSV crashes with HTTP 500 `DataError`):** Confirmed same symptom on `/teams/import/` — [`apps/teams/importer.py:99`](file:///home/budie/Projects/herald/apps/teams/importer.py#L99) calls `name_taken(name)` before form validation, hitting PostgreSQL `DataError: PostgreSQL text fields cannot contain NUL (0x00) bytes`. Fixing `_csv_rows()` in `apps/ingest/reader.py` will fix both imports.
- **QA 2 Bug #2 (Confirm re-check only compares aggregate summary counts):** Confirmed same symptom on `/teams/import/apply/` — a concurrent edit to `Security Agents`'s `Description` that leaves `summary == {update: 1}` is silently overwritten without re-showing the check. Fixing `apps/core/bulk_import.py` will fix both imports.
- **QA 2 Bug #5 (CRLF vs LF multiline text falsely flagged as `Update`):** Confirmed same symptom on `Description` in [`apps/teams/importer.py:136`](file:///home/budie/Projects/herald/apps/teams/importer.py#L136) (browser `<textarea>` submits `\r\n`, so importing the same text with `\n` from CSV/Excel — or vice versa — flags `Update`).
- **Not reproduced in Task 3:** QA 1 Bug #1 (500 on >254-char email), QA 1 Bug #2 (silent drop of name without email), QA 1 Bug #3 (duplicate key on `__all__`), and QA 2 Bug #3 (no-op false `Update` on reordered emails) do **not** occur on Resolver teams.

---

## Minor Observations / Non-Blocking Notes

1. **Updating an unrelated column on a legacy team with a preserved invalid email ([`apps/teams/importer.py:125-135`](file:///home/budie/Projects/herald/apps/teams/importer.py#L125-L135)):** Because `_plan_update()` merges existing values for empty cells and validates the full `TeamForm`, if migration `0002` preserved an invalid entry in a team's `Team email` or `Also notify`, a bulk import that updates only `Description` (leaving `Team email` blank) will fail that row with `"Team email: <bad> isn't an email address."` and block the file until the bad email is fixed (either in the CSV or on the edit form). This is consistent with `"every row is checked by TeamForm"` and gives a clear column-prefixed error, just worth noting operationally right after upgrading.
2. **5,000-row preview latency:** Previewing 5,000 rows took `17.11s` (calling `name_taken(name)` per row, same N+1 pattern noted in QA 2 Observation #4 for applications). Well within timeouts, though prefetching existing team names into a dict would make it near-instant.

---

## Fix status (2026-12-18)

All four bugs and the shared-code carryovers are fixed in the working tree, each with a regression test. Full suite: 536 passed; `ruff check`, `ruff format --check` and `makemigrations --check` clean.

| Bug | Status | Fix | Regression test |
|---|---|---|---|
| 1 — Migration `0002` steals "Name (2)" | **Fixed** (edited in place) | `apps/teams/migrations/0002_tidy_team_contacts.py` reserves every existing team name (stripped, upper-cased) before numbering, so `_free_name()` picks the first suffix no team uses: `Alpha`, `alpha`, `Alpha (2)` become `Alpha`, `alpha (3)`, `Alpha (2)`. Editing in place is safe: the migration is uncommitted, and the live database (`herald-v2-db-1`) is still at `teams.0001_initial`, so the corrected version runs there on upgrade. | `tests/test_team_contacts_migration.py::test_a_new_number_never_takes_another_teams_name` |
| 2 — Team email / Also notify accept 255–320 chars | **Fixed** | `clean_email_list()` in `apps/teams/forms.py` caps each address at 254 with the same message as the application form. Escalation contact email was already capped by its `EmailField`. | `tests/test_teams.py::test_every_team_email_is_capped_at_254_characters` (all 3 fields, and exactly 254 is accepted); `tests/test_team_import.py::test_an_email_too_long_to_store_is_a_row_error` |
| 3 — Separator-only cells wipe emails | **Fixed** | `bulk_import.filled()` treats an email cell with nothing but commas, semicolons or whitespace as empty, so Update keeps the current emails. The application import had the same bug and is fixed the same way. | `tests/test_team_import.py::test_cells_with_only_separators_keep_the_current_emails`; `tests/test_application_import.py::test_cells_with_only_separators_keep_the_current_emails` |
| 4 — `/teams/` unordered after `annotate()` | **Fixed** | `team_list()` in `apps/teams/views.py` adds `.order_by("name")` after the `Count` annotation (same order as `Meta.ordering`). | `tests/test_teams.py::test_team_list_is_alphabetical` (asserts both the rendered order and `ORDER BY` in the SQL) |
| Carryover QA 2 #1 (UTF-16/NUL) | **Fixed** | Shared reader, see QA 2. | `tests/test_team_import.py::test_nul_bytes_are_refused_not_a_crash` |
| Carryover QA 2 #2 (count-only re-check) | **Fixed** | Shared fingerprint and lock, see QA 2. The team fingerprint covers name, description and all contacts. | `tests/test_team_import.py::test_an_edit_after_the_check_shows_the_check_again_even_with_the_same_counts` |
| Carryover QA 2 #5 (CRLF description) | **Fixed** | `TeamForm.clean_description()` stores `\n`; the importer and `update_team()` compare ignoring line endings. | `tests/test_team_import.py::test_crlf_description_is_no_change`; `tests/test_teams.py::test_a_description_typed_in_a_browser_is_the_same_as_one_from_a_file` |

**Minor observations**

1. Legacy invalid email blocks an unrelated column update: **Not changed, by design.** Every row is validated as a whole by `TeamForm`, as on the edit page, so Herald never writes a team the form would refuse. The row error names the column and the bad address. Fix it once on the edit page.
2. 5,000-row preview latency: **Partly fixed**: teams are matched with one query (`bulk_import.matcher()`) instead of `name_taken()` per row. `TeamForm`'s own name check and constraint validation still run per row (2 queries per row, down from 3). Test: `test_checking_existing_teams_doesnt_look_each_one_up_again`.
