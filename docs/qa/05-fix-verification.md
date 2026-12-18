# QA Report — Fix Verification Pass (Tasks 1–4)

**Date:** 2026-12-18  
**Scope:** Focused re-test verifying all fixes for bugs and minor observations reported in `01-add-application.md`, `02-application-import-remark.md`, `03-resolver-teams.md`, and `04-purge.md`, browser verification of the `static/js/herald.js` changes, happy-path smoke regression across all four features, and automated checks.  
**Verdict:** **GO — ready to commit.** Every original bug (15/15) and every checked minor-observation fix is verified fixed with zero regressions and zero HTTP 500s or browser console errors. One non-blocking low-severity JS edge-case observation is noted below.

---

## Test Environment

- Isolated Gunicorn + Django production-settings (`herald.settings.prod`, CSP enabled) server container (`herald-qa-05-web`) running the uncommitted working tree on `http://127.0.0.1:8195` against disposable PostgreSQL databases (`herald_qa_05`, `herald_qa_05_mig`) in `herald-rebuild-testdb`, plus a temporary `postgres:16-alpine` container (`herald-qa-05-backup-db`) configured with non-default `POSTGRES_USER=custom_admin` and `POSTGRES_DB=herald_custom_prod`.
- Live app and DB on port `8100` (`herald-v2-web-1` / `herald-v2-db-1`) were not touched and remained healthy (`GET /healthz` → `200 {"status": "ok", "database": "ok"}`).
- Real browser verification performed via T3 Code preview browser (incognito profile).
- All temporary containers, databases, temp files, and preview tabs were cleaned up after testing.

---

## Automated Checks

| Check | Result | Details |
|---|---|---|
| Full test suite (`pytest -v`) | **PASS** | `536 passed in 56.88s` |
| Linter (`ruff check .`) | **PASS** | `All checks passed!` |
| Formatter (`ruff format --check .`) | **PASS** | `249 files already formatted` |
| Migration check (`manage.py makemigrations --check --dry-run`) | **PASS** | `No changes detected` |

---

## Original Bug Verification (QA 1–4)

| Source | Original bug | Status | Verification notes |
|---|---|---|---|
| QA 1 #1 | >254-char valid email causes HTTP 500 (`DataError`) | **Verified fixed** | Tested 268-char valid-syntax email on Add form (all 3 email fields), Edit form (all 3 email fields), and `/applications/import/` CSV: cleanly rejected with max-254 error; no 500 and nothing saved. |
| QA 1 #2 | Contact name without email silently discarded | **Verified fixed** | Add form rejects `support_name`/`owner_name` without email with field error (`Enter the Support team email too…` / `Enter the Application owner email too…`). Bulk import flags new row without email as a row error, while allowing name-only update on an existing application that already has an email (`APP-FOLLOWUP`). |
| QA 1 #3 | Duplicate App ID shown as top non-field error (`__all__`) | **Verified fixed** | Submitting `app-legacy` against existing `APP-LEGACY` attaches `"APP-LEGACY is already in Herald (capitals don't matter)."` directly to `id_app_id`, with no top-of-form non-field alert. |
| QA 2 #1 | UTF-16 / NUL-byte CSV crashes import with HTTP 500 | **Verified fixed** | On `/applications/import/`: UTF-16LE with BOM and UTF-16BE with BOM both decoded and previewed cleanly (`1 new`); UTF-16LE without BOM and UTF-8 CSV with `\x00` in `App ID` both refused cleanly (`The file isn't readable text…`). Confirmed `\x00` CSV also cleanly refused on `/teams/import/`. |
| QA 2 #2 | Confirm re-check compares only counts, missing same-count concurrent edits | **Verified fixed** | Tested same-count concurrent edits between preview and confirm for: (a) application `Name`, (b) application contacts (`Contact.objects.create`), and (c) resolver team `Description`. All three caught the mismatch, re-showed the check with `"changed since the file was checked"`, and left the concurrent DB edit untouched. |
| QA 2 #3 | Reordered emails / name without email falsely flagged as `Update` | **Verified fixed** | Uploading `APP-LEGACY` with reversed Support emails (`sup2@qa.local, sup1@qa.local`) showed `1 unchanged, 0 to update`. Name-without-email on a new app is now a row error (QA 1 #2). |
| QA 2 #4 | Record response `On` date blank in browsers (non-ISO value) | **Verified fixed** | Verified HTML `value="2026-12-18"` and live browser `<input type="date">` value `"2026-12-18"` on both `/applications/APP-FOLLOWUP/` modals (Cloud + Server) and `/notifications/follow-ups/1/` & `/2/`. Submitted **Record response** modal in browser without touching the date field → `Response recorded.` cleanly. |
| QA 2 #5 | CRLF (`\r\n`) multiline Notes/Description always flagged as `Update` | **Verified fixed** | Re-uploading `APP-LEGACY` with `Line 1\r\nLine 2` Notes and `Zebra Ops` with `Line A\r\nLine B` Description against stored LF text showed `1 unchanged, 0 to update` on both imports. |
| QA 3 #1 | Migration `0002` steals existing `"<Name> (2)"` name | **Verified fixed** | On fresh disposable DB (`herald_qa_05_mig`) migrated to `teams.0001_initial`, inserted `"Alpha"`, `"alpha"`, `"Alpha (2)"` in `created_at` order and migrated to `teams.0003`: resulted in `["Alpha", "alpha (3)", "Alpha (2)"]` with `updated_at` preserved. |
| QA 3 #2 | Team email / Also notify accept 255–320 char emails | **Verified fixed** | All 3 team email fields (`emails`, `escalation_email`, `extra_emails`) rejected 268-char addresses on `/teams/new/` (HTTP 400) and `/teams/import/` (`1 with errors`), and accepted exactly 254-char addresses on `/teams/new/` (HTTP 302). |
| QA 3 #3 | Separator-only cells (`,` / `;`) wipe existing emails on Update | **Verified fixed** | Uploaded `,` / `;` / ` , ; ` in email cells in Update mode on both `/teams/import/` (`Zebra Ops`) and `/applications/import/` (`APP-LEGACY`): both reported `1 unchanged, 0 to update` and kept existing emails. |
| QA 3 #4 | `/teams/` list unordered after `.annotate(Count(...))` | **Verified fixed** | Seeded teams in non-alphabetical creation order with `RoutingRule` rows; `/teams/` rendered strictly alphabetically (`Alpha Net`, `Beta Cloud`, `Gamma Platform`, `Mango Sec`, `Smoke Imported Team`, `Zebra Ops`). |
| QA 4 #1 | Purge double submit wipes first `data.purged` audit record | **Verified fixed** | (a) Two concurrent real HTTP POSTs (same valid page `token` + CSRF via `threading.Barrier` against 2-worker Gunicorn): both returned `302` (PRG), one purged 66 rows and the other hit `AlreadyPurged`; `core_auditevent` retained exactly 1 `data.purged` row (`id=1`, `total_rows: 66`, `Applications and contacts: 14`). (b) Browser double-click on 5 seeded apps + 5 contacts produced a single `POST /settings/purge/` and 1 `data.purged` row (`total_rows: 11`, `Applications and contacts: 10`). |
| QA 4 #2 | Blank password on purge logged as `data.purge_refused` (`wrong password`) | **Verified fixed** | Submitting `/settings/purge/` with blank password returned form validation error (`This field is required.`) and logged **0** `data.purge_refused` events. Submitting a wrong password logged 1 `data.purge_refused` event with `{"reason": "wrong password"}`. |
| QA 4 #3 | Backup `pg_dump`/`pg_restore` expands `${POSTGRES_USER}`/`${POSTGRES_DB}` in host shell | **Verified fixed** | Audited all templates and docs: every `pg_dump`/`pg_restore` snippet now uses single-quoted `sh -c '… "$POSTGRES_USER" … "$POSTGRES_DB"'`. Verified end-to-end dump → truncate → restore against `herald-qa-05-backup-db` (`POSTGRES_USER=custom_admin`, `POSTGRES_DB=herald_custom_prod`) with host `POSTGRES_USER`/`POSTGRES_DB` unset. |

---

## Browser JS Verification (`static/js/herald.js`)

| Check | Result | Details |
|---|---|---|
| Purge `data-confirm` skipped when form incomplete | **PASS** | Tested in real browser on `/settings/purge/` with: (1) all fields blank, (2) phrase + password filled with backup unticked, and (3) phrase + backup filled with password blank. In all three cases, clicking **Purge all data** triggered **no** `window.confirm` dialog and went straight to server validation errors. |
| Purge `data-confirm` shown when form complete + cancel leaves button unlocked | **PASS** | With all 3 required fields complete, clicking **Purge all data** opened `"Delete all Herald data now? This can't be undone."`. Dismissing Cancel kept `form.dataset.submitted` unset and the submit button enabled. |
| `data-submit-once` disables button & blocks duplicate submit | **PASS** | Verified in browser on both `/applications/import/` confirm form and `/settings/purge/`: first submit sets `dataset.submitted = "1"` and disables `button[type=submit]` on next tick; second submit is prevented (`defaultPrevented === true`); `pageshow` with `persisted = true` clears `dataset.submitted` and re-enables the button. |
| Compatibility with other `herald.js` forms | **PASS** | Verified regular forms (Add/Edit application, Add/Edit team, Follow-up Remark modal, Record response modal) and non-`submit-once` `data-confirm` form (`Close follow-up` on `/notifications/follow-ups/2/`, both Dismiss and Accept) work with zero console/CSP errors. |

---

## Spot-Checks of Minor-Observation Fixes

| Observation | Status | Verification notes |
|---|---|---|
| Department search (UI placeholder + API `q`) | **Verified fixed** | `/applications/` search input placeholder reads `"App ID, name, service, department or contact email"`. `GET /api/v1/applications?q=Cyber+Resilience` (with `applications:read` token) returned `APP-LEGACY` only. |
| Legacy contact names kept & shown on detail | **Verified fixed** | `/applications/APP-LEGACY/` displayed distinct names (`Primary Support`, `Secondary Desk`, `Legacy CC Person`, `Salus Group Name`). Editing `extra_emails` preserved both Support contacts' distinct names (`Primary Support` / `Secondary Desk`). |
| Cancel ends the import check | **Verified fixed** | Cancel link points to `?cancel=1` on both `/applications/import/` and `/teams/import/`. Visiting `?cancel=1` invalidated the session token so re-POSTing the old token to `/apply/` imported nothing. |
| `.txt` refused by bulk imports, accepted by CMDB/Salus/Qualys | **Verified fixed** | `.txt` files rejected on `/applications/import/` and `/teams/import/` (prompting for `.csv`, `.xlsx`, `.xlsm`), while `POST /imports/` accepted `.txt` for all three (`cmdb`, `salus`, `qualys` → HTTP 302). |
| `PUT` / `DELETE` on `/settings/purge/` → `405` | **Verified fixed** | Both `PUT /settings/purge/` and `DELETE /settings/purge/` returned HTTP `405`. |
| Backups path `/var/backups/herald` | **Verified fixed** | `/settings/purge/` backup snippet (`sudo install -d -m 700 /var/backups/herald` + `| sudo tee /var/backups/herald/herald-before-purge-$(date -u +%F).dump > /dev/null`) and `docs/operations.md` / `docs/installation.md` consistently use `/var/backups/herald`. |

---

## Smoke Regression (Browser Happy Paths)

- **Add & Edit Application:** Created `APP-SMOKE-UI` on `/applications/new/`, edited department on `/applications/APP-SMOKE-UI/edit/` → saved cleanly.
- **Application Bulk Import:** Uploaded CSV on `/applications/import/`, checked preview, confirmed import → `APP-SMOKE-IMP` added and listed on `/applications/`.
- **Follow-up Remark & Record Response:** Submitted Cloud **Add remark** (`Remark added.`) and **Record response** with pre-filled today date (`Response recorded.`) on `/applications/APP-FOLLOWUP/`, and closed Server follow-up on `/notifications/follow-ups/2/`.
- **Add & Edit Team + Team Import:** Created and edited `Gamma Platform`, imported `Smoke Imported Team` via `/teams/import/`, verified alphabetical order on `/teams/`.
- **Purge & Fresh Use:** Purged via browser, loaded empty `/` dashboard cleanly, created `APP-FRESH-1` (`pk=1`) and `Fresh Ops Team` (`pk=1`) with zero errors and zero 500s in Gunicorn logs.

---

## New Observations (Non-Blocking)

### Minor observation — `data-submit-once` checks `form.dataset.submitted` after `window.confirm()`
- **Severity:** Low (non-blocking edge case)
- **Location:** `static/js/herald.js:6-18`
- **Steps to reproduce:** On a form with both `data-confirm` and `data-submit-once` (`/settings/purge/`), if a second `submit` event is dispatched programmatically or within the same tick before `setTimeout()` disables `button[type=submit]` (after the first confirm was accepted and `form.dataset.submitted = "1"`), `window.confirm(message)` is called a second time before `if (form.dataset.submitted) { event.preventDefault(); return; }` discards the duplicate submit.
- **Expected:** Checking `if ("submitOnce" in form.dataset && form.dataset.submitted) { event.preventDefault(); return; }` *before* `window.confirm(message)` suppresses any spurious second confirm dialog.
- **Actual:** `window.confirm()` runs first, then the submit is still safely blocked (`defaultPrevented === true`). Does not trigger on Enter key once the submit button is disabled (`btn.disabled === true`).

---

## Commit Verdict

**GO.** All 15 original bugs from QA passes 1–4 and all targeted minor-observation fixes are verified fixed, browser JS behavior and happy-path smoke flows pass cleanly with zero console/server errors, and `pytest` (536 passed), `ruff check`, `ruff format --check`, and `makemigrations --check` are all green.
