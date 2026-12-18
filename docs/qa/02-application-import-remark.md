# QA Report — Task 2: Bulk Application Import & Follow-Up Remark Popup Fix

**Date:** 2026-12-18  
**Scope:** Task 2 only — follow-up Remark button/popup fix (`_app_notify.html`, `_app_follow_up.html`, `_app_follow_up_modals.html`, `apps/applications/views.py`, `apps/notifications/views.py`) and bulk application import (`apps/applications/importer.py`, `apps/core/bulk_import.py`, `templates/_import.html`, `templates/applications/import.html`, `apps/applications/views.py`, `apps/applications/urls.py`), tested against the current working tree (post-refactor into shared `bulk_import.py`).  
**Overall verdict:** **Pass with issues** — the Remark button bug is completely fixed in a real browser across both Cloud and Server tabs and the follow-up page, and all core bulk-import flows, templates, permissions, Salus coexistence, and the full 491-test suite pass. Found **2 medium bugs** (HTTP 500 on UTF-16 / NUL-byte `App ID` CSV; confirm re-check compares only aggregate summary counts and misses same-count concurrent DB edits) and **3 low bugs** (false `Update` preview/audit count on reordered emails or contact name without email; pre-existing non-ISO `responded_on` date format leaving Record response modal's date blank in browsers; CRLF multiline `Notes` always flagged as changed), plus carryover impact from QA 1 Bug #1 (>254-char valid email causes HTTP 500 on apply).

---

## Test Environment

- Isolated Django server run from the working tree inside `herald-v2-app` on `http://127.0.0.1:8198` (with production CSP enabled) against a dedicated temporary PostgreSQL database (`herald_qa_02`) inside `herald-rebuild-testdb` (container stopped and `herald_qa_02` dropped after QA).
- Live app and database on port `8100` (`herald-v2-web-1` / `herald-v2-db-1`) were not touched.
- Real browser testing performed via T3 Code preview browser (incognito profile) across Superadmin (`admin@qa.local`), Operation (`ops@qa.local`), and User (`user@qa.local`), supplemented by Django client & importer edge-case probes.

---

## Automated Checks

| Check | Result | Details |
|---|---|---|
| Full test suite (`pytest -v`) | **PASS** | `491 passed in 41.37s` (including `tests/test_application_import.py` and `tests/test_notifications.py`) |
| Linter (`ruff check .`) | **PASS** | `All checks passed!` |
| Migration check (`manage.py makemigrations --check --dry-run`) | **PASS** | `No changes detected` |

---

## QA Coverage & Results

### Part A — Follow-Up Remark Button & Popup Fix

| Area | Status | What was verified |
|---|---|---|
| Original bug condition reproduction | **PASS** | Seeded `APP-REMARK` with open Cloud and Server findings, Support/Owner/Additional contacts, and active open follow-ups for both sources so the Notifications card rendered `"Send a reminder…"` (`#notify-message-cloud` and `#notify-message-server`) alongside all follow-up action buttons. Verified zero duplicate DOM IDs (`dupIds: []`), zero broken `<label for>` attributes, and zero CSP/console errors. |
| Application page — Cloud modals (`Add remark`, `Record response`, `Escalate to owner`, `Close`) | **PASS** (see Bug #4) | Tested in browser with Notifications `"Send a reminder…"` both collapsed and expanded (`<details open>`). All 4 modals (`#follow-up-{remark,respond,escalate,close}-cloud`) opened visibly above the backdrop, focused their own fields when clicking labels, closed cleanly via Cancel / `×` / `Escape` (removing `.modal-backdrop` and `body.modal-open`), and submitted cleanly (redirecting back to `/applications/APP-REMARK/` or to `/notifications/batches/<pk>/` on Escalate). *Note:* `Record response` modal opened with blank `On` date due to pre-existing Bug #4. |
| Application page — Server modals | **PASS** | Switched to `Server findings` tab; confirmed `herald.js` synced Support follow-up and Notifications cards to Server (`#notify-message-server` present). Verified `#follow-up-remark-server`, `#follow-up-respond-server`, `#follow-up-escalate-server`, and `#follow-up-close-server` all opened, closed, and submitted cleanly. |
| Follow-up page (`/notifications/follow-ups/<pk>/`) & form errors | **PASS** | Verified zero duplicate IDs and distinct prefixed field IDs (`remind-remark`, `escalate-remark`, `respond-*`, `remark-text`, `close-text`) on initial GET, after a 400 validation error on Escalate (empty reason after team response), and after a 400 validation error on Remark (whitespace-only text). Clicking each form's label focused its own field; valid submission redirected back with `"Remark added."`. |

### Part B — Bulk Application Import

| Area | Status | What was verified |
|---|---|---|
| Navigation & permissions | **PASS** | Verified **Import** button sits immediately left of **Add application** on `/applications/` for `admin@qa.local` (`applications.manage`). Verified in browser as `ops@qa.local` (Operation) and `user@qa.local` (User): Import button is hidden, and `/applications/import/`, `/applications/import/template.csv`, and `/applications/import/template.xlsx` all return HTTP `403`. `GET /applications/import/apply/` returns HTTP `405`. |
| Excel & CSV template downloads | **PASS** | Both download with `200`, proper `Content-Type`, and `Content-Disposition` (`herald-applications-template.csv` / `.xlsx`); unknown format (`template.pdf`) returns `404`. CSV has UTF-8 BOM and exact 10 form headers. Excel has `Applications` (frozen row 1, rows 2–501 formatted as text `@`) and `How to fill it in` (10 column descriptions + 5 usage notes). Empty template re-upload reports `"The file has a header row but no applications under it."`; filled template round-trips cleanly. |
| File formats, encodings & delimiters | **FAIL** (see Bug #1) | Tested UTF-8 with BOM, plain UTF-8, Windows-1252 (`“Café”`, `Müller — note`), comma CSV with semicolons inside email cells, semicolon-delimited CSV (European Excel) with commas inside email cells, tab-delimited CSV, single-column (`App ID` only) CSV, `.xlsx` (multi-sheet reading 1st sheet only, preamble up to row 50, row 51 rejected, numeric IDs, uncached formulas), and `.xlsm` — all passed. Wrong file types (`.pdf`), renamed CSV-as-`.xlsx`, empty files (0 bytes), header-only files, and binary PNG-as-`.csv` show clean form errors. **However:** UTF-16 CSVs (with or without BOM) or any CSV with NUL (`\x00`) in `App ID` crash with HTTP 500 (`DataError`). |
| Header variants, whitespace, blank rows & case | **PASS** | Verified all documented aliases (`AppID`, `Application ID`, `Application name`, `Service`, `Support team`, `Support team emails`, `Support email`, `Owner`, `Application owner emails`, `Owner email`, `Also notify`, `Additional email`), blank rows, leading/trailing whitespace, case-insensitive duplicate App ID detection in-file, and case-insensitive matching against existing DB App IDs. |
| Row validation & all-or-nothing preview | **PASS** (see QA 1 carryover) | Missing App ID, invalid App ID chars (` `, `/`), overlong App ID (>64), overlong Name/Service/Department (>200), overlong Support/Owner name (>150), duplicate App ID (case-insensitive), and bad emails across all three email fields all fail cleanly, displaying only problem rows with column-prefixed messages, no Import button, and nothing saved. *(Inherits QA 1 Bug #1: valid-syntax email >254 chars passes preview and crashes apply with HTTP 500.)* |
| Update vs Skip semantics & Salus coexistence | **FAIL** (see Bugs #3, #5) | **Update** replaces filled cells, keeps empty cells, and replaces a role's emails when its email cell is filled (leaving Salus `Group contact` untouched). **Skip** leaves existing App IDs untouched and imports only new ones. Name-only update on `APP-SALUS` preserves `contacts_managed_in_herald=False` and `source='salus'`; changing contacts flips `contacts_managed_in_herald=True`. **However:** reordered emails only, contact name without email, and CRLF multiline `Notes` produce false `Update` previews/counts. |
| Session token, double submit, Cancel & concurrent DB changes | **FAIL** (see Bug #2) | Nothing is saved during preview; confirm token cannot be reused after apply (`"That check has expired..."`). When a concurrent DB change alters the aggregate counts (e.g. `APP-RACE-1` added concurrently: `1 new` → `1 to update`), confirm re-shows the check with the warning notice and lets the user confirm the refreshed plan. **However:** concurrent DB edits that leave summary counts unchanged are silently overwritten (Bug #2), and clicking Cancel does not clear the session token (Observation #1). |
| Limits (5,000 rows & 10 MB) | **PASS** | `> 10 MB` rejected (`"The file is larger than 10 MB."`); `5,001` rows rejected (`"The file has more than 5000 rows. Split it into smaller files."`); `5,000` rows previewed successfully (`HTTP 200` in 10.41s, stored in DB-backed session). |
| Audit log & XSS / formula safety | **PASS** | Verified in `/settings/audit/`: one `applications.imported` event per confirmed file (with `file`, `existing`, `new`, `update`, `unchanged`, `skip`) plus individual `application.created`, `application.updated`, `contact.added`, and `contact.removed` events. Verified `<script>alert(1)</script>` and `=SUM(1,1)` / `@cmd()` are safely HTML-escaped in preview and formula-escaped by `csvsafe.safe()` on CSV export. |

---

## Bugs Found

### Bug 1 — UTF-16 CSV (or any CSV containing NUL `\x00` bytes in `App ID`) crashes `/applications/import/` with HTTP 500 (`DataError`)
- **Severity:** Medium
- **Suspected location:** [`apps/ingest/reader.py:91-98`](file:///home/budie/Projects/herald/apps/ingest/reader.py#L91-L98) (`_csv_rows`), [`apps/ingest/reader.py:27-28`](file:///home/budie/Projects/herald/apps/ingest/reader.py#L27-L28) (`normalize_header`), [`apps/applications/importer.py:96`](file:///home/budie/Projects/herald/apps/applications/importer.py#L96) (`plan`)
- **Steps to reproduce:**
  1. Sign in as an Administrator or Superadmin and open `/applications/import/`.
  2. Create a UTF-16LE CSV (either with BOM, e.g. `"App ID,Name\r\nAPP-U16B,Hello\r\n".encode("utf-16")`, or without BOM, or any UTF-8 CSV with a `\x00` byte in the `App ID` column).
  3. Upload the file and click **Upload and check**.
- **Expected:** Either UTF-16 is decoded cleanly (if BOM is present), or the file is rejected on the form with `"The file isn't readable text. Save it as CSV (UTF-8) or Excel."` (or a row validation error).
- **Actual:** `_csv_rows()` decodes UTF-16LE-with-BOM as `cp1252` (and UTF-16LE-without-BOM as `utf-8-sig`), leaving `\x00` bytes between every ASCII character. `normalize_header()` strips `\x00` and `\xff\xfe`, so `"App ID"` still matches the header row. `importer.plan()` then calls `find_application(app_id)` before `ApplicationForm` validation, sending `\x00` to PostgreSQL and crashing with `django.db.utils.DataError: PostgreSQL text fields cannot contain NUL (0x00) bytes` (HTTP 500).
- **Suggested fix:** Check for UTF-16 BOMs (`b"\xff\xfe"`, `b"\xfe\xff"`) in `_csv_rows()`, and reject decoded text containing `"\x00"` with `FileProblem("The file isn't readable text. Save it as CSV (UTF-8) or Excel.")`.

### Bug 2 — Confirm re-check only compares aggregate summary counts, silently overwriting concurrent DB edits when counts stay the same
- **Severity:** Medium
- **Suspected location:** [`apps/core/bulk_import.py:303-309`](file:///home/budie/Projects/herald/apps/core/bulk_import.py#L303-L309) (`_preview`), [`apps/core/bulk_import.py:350-354`](file:///home/budie/Projects/herald/apps/core/bulk_import.py#L350-L354) (`apply`)
- **Steps to reproduce:**
  1. Have an existing application `APP-EXIST` with `Name = "Updated Portal Name"`.
  2. Upload a CSV with `APP-EXIST, Name = "Import Target"`. Preview shows `0 new, 1 to update` (`summary = {new: 0, update: 1, unchanged: 0, skip: 0, error: 0}`).
  3. Before clicking **Import**, another admin updates `APP-EXIST`'s `Name` to `"Urgent Manual Edit"`.
  4. Click **Import 1 application**.
- **Expected:** Because `APP-EXIST` changed in the database since preview, Herald re-shows the check with `"Applications changed since the file was checked. Look over the result again."`
- **Actual:** `apply()` checks `plan.summary != stored["summary"]`. Because `plan.summary` is still `{new: 0, update: 1, ...}`, the check passes and `"Urgent Manual Edit"` is silently overwritten with `"Import Target"` (HTTP 302 to `/applications/`). The same bypass happens if another admin creates one app and deletes another in a mixed file so the `new`/`update` totals remain equal.
- **Suggested fix:** Store a fingerprint of the per-row planned state (or current DB state / `updated_at` timestamps of matched records plus `(key, action, changes)`) instead of only aggregate counts in `stored["summary"]`.

### Bug 3 — Reordered emails or contact name without email produce a false "Update" preview and `update: 1` audit entry while changing nothing
- **Severity:** Low
- **Suspected location:** [`apps/applications/importer.py:135-149`](file:///home/budie/Projects/herald/apps/applications/importer.py#L135-L149) (`_plan_update`), [`apps/applications/forms.py:100-108`](file:///home/budie/Projects/herald/apps/applications/forms.py#L100-L108) (`contacts_changed`), [`apps/applications/services.py:134-173`](file:///home/budie/Projects/herald/apps/applications/services.py#L134-L173) (`set_contacts`)
- **Steps to reproduce:**
  - *Case A (reordered emails):*
    1. Have `APP-SALUS` with Support emails `salus-b@qa.local` and `salus-support@qa.local` (`source='salus'`, `contacts_managed_in_herald=False`).
    2. Upload a CSV with `App ID = APP-SALUS`, `Support team email = "salus-support@qa.local, salus-b@qa.local"` (same addresses, reversed order).
    3. Click **Upload and check**, then **Import 1 application**.
  - *Case B (contact name without email, bulk-import manifestation of QA 1 Bug #2):*
    1. Have `APP-IMP-NOEMAIL` with no Support team email.
    2. Upload a CSV with `App ID = APP-IMP-NOEMAIL`, `Support team name = "Ghost Support"` (no email).
    3. Click **Upload and check**, then **Import 1 application**.
- **Expected:** Case A should show **No change** (since `set_contacts()` treats emails as an unordered set). Case B should either fail validation (requiring an email) or show **No change**, not falsely report an update.
- **Actual:** In both cases, `contacts_changed()` compares ordered strings / raw `support_name`, so preview shows **Update** (`1 to update`), **Import** succeeds with `"0 added, 1 updated"`, and `applications.imported` logs `update: 1`, even though `set_contacts()` makes zero DB changes (and emits zero `contact.*` audit entries). Re-uploading the exact same file repeats `"1 to update"` indefinitely.
- **Suggested fix:** Compare email sets (e.g. `set(...)`) in `contacts_changed()`, and either validate name-without-email in `ApplicationForm` or ignore name changes when the role's email list is empty.

### Bug 4 — Record response popup/form `On` (`responded_on`) date field always opens blank in browsers due to non-ISO initial value
- **Severity:** Low *(pre-existing in `ResponseForm`, encountered while testing the Record response modal)*
- **Suspected location:** [`apps/notifications/forms.py:58-60`](file:///home/budie/Projects/herald/apps/notifications/forms.py#L58-L60) (`ResponseForm.responded_on`), [`herald/settings/base.py:269`](file:///home/budie/Projects/herald/herald/settings/base.py#L269) (`LANGUAGE_CODE = "en-gb"`)
- **Steps to reproduce:**
  1. Open `/applications/APP-REMARK/` (with an open follow-up) and click **Record response** (or open `/notifications/follow-ups/<pk>/`).
  2. Fill in **Who responded** and **What they said**, assuming **On** defaults to today (`initial=timezone.localdate`).
  3. Click **Record response**.
- **Expected:** The **On** `<input type="date">` is pre-filled with today's date (`2026-12-18`) and submits immediately.
- **Actual:** Django renders `<input type="date" name="responded_on" value="18/12/2026" required>` because `LANGUAGE_CODE = "en-gb"` and `DateInput` omits `format="%Y-%m-%d"`. Browsers discard non-ISO values on `type="date"`, leaving the input blank and blocking submit with `"Please fill out this field."` until the user manually picks a date.
- **Suggested fix:** Use `widget=forms.DateInput(format="%Y-%m-%d", attrs={"type": "date"})`.

### Bug 5 — Multiline `Notes` with CRLF (`\r\n`) always report as `Update` against stored LF (`\n`)
- **Severity:** Low
- **Suspected location:** [`apps/applications/importer.py:134`](file:///home/budie/Projects/herald/apps/applications/importer.py#L134) (`_plan_update`)
- **Steps to reproduce:**
  1. Import `APP-IMP-1` with `Notes` containing `"Line 1\nLine 2"`.
  2. Re-upload an Excel-exported CSV where the quoted `Notes` cell uses Windows line endings `"Line 1\r\nLine 2"`.
- **Expected:** Preview marks the row as **No change**.
- **Actual:** `cleaned["notes"] != current["notes"]` compares `"Line 1\r\nLine 2"` against `"Line 1\nLine 2"` and marks the row as **Update** (`Notes: Line 1\r\nLine 2`).
- **Suggested fix:** Normalize `\r\n` (and `\r`) to `\n` in `reader.to_text()` or when comparing multiline fields.

---

## Cross-Reference to QA 1 Bugs Affecting Bulk Import

- **QA 1 Bug #1 (Email > 254 characters crashes with HTTP 500 `DataError`):** Confirmed this also affects bulk import. A CSV/Excel row with a syntactically valid 268-character email passes **Upload and check** (`0 errors`, `1 new`), then crashes **Import** (`/applications/import/apply/`) with `django.db.utils.DataError: value too long for type character varying(254)` (HTTP 500), rolling back the entire import transaction. Fixing `_email_list()` in [`apps/applications/forms.py:12-25`](file:///home/budie/Projects/herald/apps/applications/forms.py#L12-L25) resolves both forms and bulk import.

---

## Minor Observations / Non-Blocking Notes

1. **Cancel link does not clear the pending session token ([`apps/core/bulk_import.py:320-338`](file:///home/budie/Projects/herald/apps/core/bulk_import.py#L320-L338), [`templates/_import.html:32`](file:///home/budie/Projects/herald/templates/_import.html#L32)):** Clicking **Cancel** navigates via `GET /applications/import/`, which leaves `request.session["applications_import"]` populated. If the user presses the browser Back button and clicks **Import**, the cancelled plan still executes. Clearing `self.session_key` on `GET` would ensure Cancel invalidates the token.
2. **Double-submit race window on large imports ([`apps/core/bulk_import.py:341-363`](file:///home/budie/Projects/herald/apps/core/bulk_import.py#L341-L363), [`templates/_import.html:29-33`](file:///home/budie/Projects/herald/templates/_import.html#L29-L33)):** The session token is popped only after `apply()` completes, and the confirm button is not disabled on click. A rapid double-click on a large file (200 rows took 2.42s; 5,000 rows extrapolate to ~60s) can execute two concurrent `apply()` requests with the same token.
3. **`.txt` files accepted silently ([`apps/core/bulk_import.py:140`](file:///home/budie/Projects/herald/apps/core/bulk_import.py#L140), [`apps/ingest/reader.py:19-20`](file:///home/budie/Projects/herald/apps/ingest/reader.py#L19-L20)):** `ALLOWED_SUFFIXES` includes `.txt`, so `.txt` files are accepted and parsed as CSV even though the page, file input `accept=".csv,.xlsx,.xlsm"`, and error text specify only CSV, `.xlsx`, or `.xlsm`. Harmless, just a minor UI/code discrepancy.
4. **N+1 queries on 5,000-row imports ([`apps/applications/importer.py:96,159-168`](file:///home/budie/Projects/herald/apps/applications/importer.py#L96-L168)):** `plan()` runs one `find_application()` query per row (`5,000` queries; 5,000-row preview took ~10.4s), and `apply()` runs `plan()` again plus per-row `create_application()` / refresh triggers (~60s for 5,000 new rows, within Gunicorn's 120s timeout but worth prefetching `Application` by `app_id` if large imports are common).

---

## Fix status (2026-12-18)

All five bugs and the QA 1 carryover are fixed in the working tree, each with a regression test. Full suite: 536 passed; `ruff check`, `ruff format --check` and `makemigrations --check` clean.

| Bug | Status | Fix | Regression test |
|---|---|---|---|
| 1 — UTF-16 / NUL CSV → HTTP 500 | **Fixed** | `apps/ingest/reader.py` `_decode()`: a UTF-16 byte order mark (LE or BE) means the file is decoded as UTF-16. Any decoded text containing `\x00` (UTF-16 without a BOM, or a stray NUL) raises `FileProblem("The file isn't readable text. Save it as CSV (UTF-8) or Excel.")`. This is the shared reader, so the CMDB, Salus and Qualys imports are covered too. | `tests/test_reader.py::test_utf16_csv_with_a_byte_order_mark_is_read`, `::test_text_with_nul_characters_is_refused`; `tests/test_application_import.py::test_utf16_csv_is_read_and_nul_bytes_are_refused`; `tests/test_team_import.py::test_nul_bytes_are_refused_not_a_crash` |
| 2 — Confirm re-check compares only counts | **Fixed** | `apps/core/bulk_import.py`: the session keeps `Plan.fingerprint`, a SHA-256 of every row's number, key, action, errors, changes and data, plus `RowPlan.state` (the matched record's current values: details and contacts for applications, all fields for teams). On **Import**, `ImportPages.apply()` takes a PostgreSQL advisory lock per import kind (new `apps/core/locks.py`), plans again and applies only if the fingerprint matches; otherwise it shows the check again with the "changed since" notice. The lock also serialises a double click: the second request waits, then sees a different fingerprint. | `tests/test_application_import.py::test_an_edit_after_the_check_shows_the_check_again_even_with_the_same_counts`, `::test_a_contact_change_after_the_check_shows_the_check_again`, `::test_the_same_check_cannot_be_imported_twice`; `tests/test_team_import.py::test_an_edit_after_the_check_shows_the_check_again_even_with_the_same_counts` |
| 3 — False "Update" (reordered emails; name without email) | **Fixed** | New `changed_contact_fields()` in `apps/applications/forms.py` compares emails as sets (the way `set_contacts()` applies them). It is used by `contacts_changed()` and by the importer's change list. Case B is now a row error (see QA 1 Bug 2). | `tests/test_application_import.py::test_emails_in_another_order_and_crlf_notes_are_no_change`, `::test_a_contact_name_without_an_email_is_a_row_error`; `tests/test_applications.py::test_the_same_emails_in_another_order_are_no_change` |
| 4 — Record response `On` date blank | **Fixed** | `ResponseForm.responded_on` uses `DateInput(format="%Y-%m-%d")` (`apps/notifications/forms.py`). I also checked the other `type="date"` inputs: the false-positive "Review by" boxes are rendered by hand with `|date:'Y-m-d'`, so they were never affected and are unchanged. | `tests/test_notifications.py::test_record_response_date_is_filled_with_today` (follow-up page and application page modal) |
| 5 — CRLF notes always "Update" | **Fixed** | New `apps/core/text.py` (`one_newline`, `same`). The application and team forms store notes and descriptions with `\n`. The importers, `update_application()` and `update_team()` compare text ignoring line endings, so text already stored with `\r\n` (typed in a browser before this fix) produces no false change either. | `tests/test_application_import.py::test_emails_in_another_order_and_crlf_notes_are_no_change`; `tests/test_applications.py::test_notes_typed_in_a_browser_are_the_same_as_notes_from_a_file`; `tests/test_team_import.py::test_crlf_description_is_no_change`; `tests/test_teams.py::test_a_description_typed_in_a_browser_is_the_same_as_one_from_a_file` |
| QA 1 carryover — >254-char email crashes apply | **Fixed** | See QA 1 Bug 1. Salus `split_emails()` (`apps/ingest/values.py`) also drops over-long addresses, which closes the same `DataError` on a Salus import. | `tests/test_application_import.py::test_an_email_too_long_to_store_is_a_row_error_not_a_crash`; `tests/test_reader.py::test_email_lists_from_files_drop_addresses_too_long_to_store` |

**Minor observations**

1. Cancel didn't clear the token: **Fixed**: Cancel links to `?cancel=1`, which drops the session check, so Back + Import says the check expired. Test: `test_cancel_ends_the_check`.
2. Double-submit race: **Fixed**: the advisory lock plus fingerprint (Bug 2) makes a second concurrent apply re-show the check instead of applying again. The confirm form also has `data-submit-once`: `static/js/herald.js` ignores a second submit and disables the button. The JS change is syntax-checked with `node --check` but not browser-tested.
3. `.txt` accepted: **Fixed**: the bulk imports accept only `.csv`, `.xlsx` and `.xlsm` (`bulk_import.ALLOWED_SUFFIXES`). The CMDB, Salus and Qualys imports still read `.txt`, which their docs promise. Test: `test_txt_files_are_refused_like_the_page_says`.
4. N+1 on large imports: **Partly fixed**: `bulk_import.matcher()` loads every matched application (with contacts prefetched) or team in one query. Updating existing applications no longer queries per row (test: `test_checking_existing_applications_doesnt_query_each_row`, 30 rows ≤ 4 queries). New-row and team rows still run the form's own uniqueness check per row (about 1 query per new application; 2 per team, down from 3). Removing those would mean bypassing form validation, which isn't worth the risk.
