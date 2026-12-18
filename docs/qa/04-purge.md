# QA Report — Task 4: Purge All Data (Settings → Danger zone)

**Date:** 2026-12-18  
**Scope:** Task 4 only — **Settings > Danger zone > Purge all data** (`apps/core/purge.py`, `templates/settings/purge.html`, `tests/test_purge.py`, and edits in `apps/core/views.py`, `apps/core/settings_forms.py`, `apps/core/settings_urls.py`, `apps/core/models.py`, `apps/accounts/roles.py`, `templates/settings/_base.html`, `docs/admin-guide.md`, `docs/operations.md`, `docs/reference.md`).  
**Overall verdict:** **Pass with minor issues** — core purge transaction, `TRUNCATE … RESTART IDENTITY` without `CASCADE`, complete table/disk wipe, sequence reset, kept-item preservation (users, roles, encrypted SMTP password, findings policy, service accounts/API tokens, encrypted webhook secrets, Axes lockouts), RBAC/CSRF/cache protection, SSO-only user path, 15-second lock timeout, stale Procrastinate job cancellation, post-purge usability, visual rendering in both light and dark modes, and all 491 automated tests pass. Found **1 medium bug** (double submit wipes out the first purge's `data.purged` audit record and counts) and **2 low bugs** (blank password submission falsely records `data.purge_refused` with `reason: "wrong password"`; `pg_dump` backup snippet expands `${POSTGRES_USER}` / `${POSTGRES_DB}` in the host shell instead of inside the container, breaking on customized `.env` DB/user names).

---

## Test Environment

- Isolated Gunicorn + Django production-settings (`herald.settings.prod`, CSP enabled) server container (`herald-qa-04-web`) running the uncommitted working tree on `http://127.0.0.1:8196` against dedicated temporary PostgreSQL databases (`herald_qa_04` and `herald_qa_04_backup_test`) inside `herald-rebuild-testdb` (`127.0.0.1:55432`) and dedicated Docker volumes (`herald-qa-04-uploads`, `herald-qa-04-static`).
- Live app and database on port `8100` (`herald-v2-web-1` / `herald-v2-db-1`) were not touched (verified healthy before and after QA).
- All temporary containers, volumes, databases, and browser tabs were removed after QA.
- Real browser testing performed via T3 Code preview browser (incognito profile, light & dark modes) across Superadmin (`superadmin@qa.local`) and Administrator (`admin@qa.local`), supplemented by HTTP probes for Operation (`ops@qa.local`), User (`user@qa.local`), SSO-only Superadmin (`ssoadmin@qa.local`), anonymous visitors, API tokens, live Procrastinate worker runs, local HMAC-verified webhook receiver, and direct PostgreSQL table/sequence inspection.

---

## Automated Checks

| Check | Result | Details |
|---|---|---|
| Full test suite (`pytest -v`) | **PASS** | `491 passed in 45.32s` (including all 26 tests in `tests/test_purge.py`, verifying every Herald model is classified as purged or kept) |
| Linter (`ruff check .`) | **PASS** | `All checks passed!` |
| Migration check (`manage.py makemigrations --check --dry-run`) | **PASS** | `No changes detected` |

---

## QA Coverage & Results

| Area | Status | What was verified |
|---|---|---|
| Seeded realistic dataset | **PASS** | Populated all 28 purged tables (including both `Disposition` M2M tables), 4 uploaded import files under `/data/uploads/imports/2026/12/` (CMDB, Salus, Qualys, pending CSV), dashboard totals/weekly flows/refresh, webhook deliveries, audit log, 5 users across all 4 roles plus an SSO-only Superadmin, custom policy + encrypted SMTP settings, service account + API token + rate window, active webhook with encrypted secret, Axes `AccessAttempt` lockout record, and 18 queued Procrastinate jobs (14 stale + 4 non-stale). |
| Browser UI & visual inspection (light & dark themes) | **PASS** | Inspected `/settings/purge/` in both dark and light modes at 1280×800: zero console errors, zero CSP violations, zero document horizontal overflow, clean danger/warning callouts, clear Deleted/Kept side-by-side cards with accurate live badges, crisp Danger zone form, `window.confirm` prompt (`"Delete all Herald data now? This can't be undone."`) canceling cleanly on Dismiss and submitting on OK, and `/settings/roles/` showing updated Superadmin description and `data.purge` capability. |
| Access control & menu visibility (`data.purge`) | **PASS** | Verified Administrator, Operation, and User roles all get HTTP `403` on both `GET` and `POST /settings/purge/` (with valid CSRF and confirmation data; 0 rows deleted), and the Settings sidebar hides **Danger zone** / **Purge all data** for Administrators. Signed-out visitors and `Authorization: Bearer hrd_…` API tokens redirect to `/accounts/login/` (`302`) on `GET` and fail with `403` on `POST` (API token still works on `/api/v1/*`). |
| HTTP methods, CSRF & cache headers | **PASS** | `GET /settings/purge/` (including with query parameters matching confirmation fields) renders page only and deletes nothing. `POST` without CSRF returns `403`. `PUT` and `DELETE` delete nothing (see Observation #3). Both `GET` and `POST` responses include `Cache-Control: max-age=0, no-cache, no-store, must-revalidate, private`. |
| Live counts accuracy | **PASS** | Verified every badge in `#purge-deleted` and the header summary (`101` / `102` records and `4` uploaded files) matched live DB row counts and on-disk file count before and after purge (`0` across all groups, `1` for `Audit log`, `0` uploaded files). |
| Confirmation validation & audit refusal | **PASS** *(see Bug #2)* | Verified empty phrase, lowercase (`purge all data`), mixed case (`Purge All Data`), extra internal space (`PURGE  ALL DATA`), wrong password, empty password, and unticked backup checkbox all block deletion (`status 200`, clear `.invalid-feedback`, password input not echoed back). Leading/trailing whitespace (`"  PURGE ALL DATA  "`) is trimmed and accepted. Wrong password logs `data.purge_refused` (`{"reason": "wrong password"}`). **However:** submitting a blank password also logs `data.purge_refused` with `reason: "wrong password"` (Bug #2). |
| Double submit | **FAIL** *(see Bug #1)* | Firing two concurrent valid `POST /settings/purge/` requests succeeded without 500/deadlock, **but** the second purge truncated `core_auditevent` and destroyed the first purge's `data.purged` audit record (replacing `total_rows: 13` with `total_rows: 1, Audit log: 1`). |
| SSO-only Superadmin path | **PASS** | Signed in as `ssoadmin@qa.local` (`has_usable_password() == False`): password input is omitted and replaced with `"You sign in with single sign-on, so Herald has no password to ask for."`; unticked backup still blocks; valid confirm phrase + ticked backup purges cleanly (`302`, success flash, `data.purged` attributed to `ssoadmin@qa.local`). |
| Post-purge DB tables, M2M tables, disk & sequences | **PASS** | Directly queried every table in PostgreSQL `public` schema: all 27 non-audit purged tables (including `dispositions_disposition_cloud_findings` and `dispositions_disposition_server_findings`) had `0` rows; `core_auditevent` had exactly `1` row (`pk=1`, `data.purged`, actor `superadmin@qa.local`, IP `127.0.0.1`, accurate per-group counts, `total_rows=102`, `upload_files=4`, `jobs_cancelled=14`). All 27 purged table sequences reset (`last_value=None`; `core_auditevent_id_seq` = `1`). `/data/uploads/imports` completely removed (0 files left). |
| Kept items intact & working | **PASS** | After purge: purger remained signed in; all 4 password users (`superadmin`, `admin`, `ops`, `user`) logged in cleanly; `SiteSettings` policy (custom SLO/Not seen/overdue days) and SMTP settings (including decryptable encrypted password) unchanged; `ServiceAccount`, `ApiToken`, and `RateWindow` intact (`GET /api/v1/me`, `/api/v1/applications`, `/api/v1/dashboard` all returned `200`); `Webhook` intact and fired a live `ping` HTTP POST with a valid HMAC-SHA256 `X-Herald-Signature`; `axes_accessattempt` preserved. |
| Empty dashboard & post-purge usability | **PASS** | All 17 main web pages (Cloud & Server dashboards, Applications, Cloud/Server findings & accounts, Teams, False positives, Notifications, Imports, all Settings pages) returned HTTP `200` with zero errors. Added `APP-POST-1` (`pk=1`), added resolver team `Fresh Ops` (`pk=1`), uploaded and applied a new CMDB CSV import (`ImportRun pk=1`, recreating `/data/uploads/imports/2026/12/post-cmdb.csv`, creating `Server pk=1`), and ran dashboard refresh cleanly. |
| Concurrency: 15s lock timeout | **PASS** | Held `ACCESS SHARE` lock on `applications_application` for 20s in a separate PostgreSQL session and submitted a valid purge: request timed out in `15.28s`, redirected to `/settings/purge/` with `"Nothing was deleted: Herald was busy with these records (an import or a send, for example). Wait for it to finish and try again."`, leaving all DB rows, all 4 uploaded files, and all 18 queued jobs completely untouched and writing zero `data.purged` events. |
| Concurrency: stale jobs & busy-work warning | **PASS** | Verified real `.defer()` task names in `procrastinate_jobs` match `purge.STALE_TASKS` verbatim. After purge, all 14 stale `todo` jobs (`read_import`, `apply_import`, `send_batch`, `email_requester`, `deliver_webhook`) became `cancelled`, while `send_password_reset_email`, `refresh_dashboard`, `apply_routing_rules`, and `sync_dispositions` remained `todo`. Ran a real Procrastinate worker after creating new `pk=1` records: none of the 14 cancelled jobs executed (`attempts=0`), while new `pk=1` import/webhook/dashboard jobs ran cleanly. Confirmed **Work in progress** warning banner displays accurately when an import is `reading`/`applying` or a send batch is `running`. |
| Backup & restore instructions | **PASS** *(see Bug #3)* | Verified `db` service name, default `herald` user/DB, and `docs/operations.md` restore section match `docker-compose.yml`. Tested full `pg_dump -Fc` → purge → `pg_restore --clean --if-exists` cycle on a disposable DB (`herald_qa_04_backup_test`): exited `0` cleanly and restored all pre-purge data, including Procrastinate schema objects. **However:** the copy-pasted `pg_dump` command fails if `.env` overrides `POSTGRES_USER` or `POSTGRES_DB` (Bug #3). |

---

## Bugs Found

### Bug 1 — Concurrent double-submit destroys the real purge's `data.purged` audit record and counts
- **Severity:** Medium
- **Suspected location:** [`apps/core/views.py:167-200`](file:///home/budie/Projects/herald/apps/core/views.py#L167-L200) (`purge_data`), [`templates/settings/purge.html:65-76`](file:///home/budie/Projects/herald/templates/settings/purge.html#L65-L76)
- **Steps to reproduce:**
  1. Have non-empty data in Herald (e.g. 10 applications).
  2. Sign in as Superadmin, open `/settings/purge/`, fill in `PURGE ALL DATA`, password, and tick the backup checkbox.
  3. Submit the form twice rapidly (double-click after confirming, or send two concurrent `POST /settings/purge/` requests with the same CSRF token).
- **Expected:** Only the first submission executes the purge (or the submit button disables immediately and a one-time token rejects the duplicate POST), preserving the `data.purged` audit entry with the real count of deleted records (`13 records`).
- **Actual:** Both POST requests succeed sequentially. Request 1 purges the 13 real records and writes `data.purged` (`total_rows: 13`, `Applications and contacts: 10`). Request 2 immediately runs a second `TRUNCATE TABLE … RESTART IDENTITY`, wiping Request 1's `data.purged` row and leaving `core_auditevent` with only `{"total_rows": 1, "rows": {"Audit log": 1, "Applications and contacts": 0, ...}, "upload_files": 0, "jobs_cancelled": 0}`. The audit record of how much data was actually purged is lost.
- **Suggested fix:** Disable the submit button once confirmed in JS (`herald.js`) and guard the POST with a single-use token stored in `request.session` (or refuse an automatic second purge within a few seconds unless re-loaded).

### Bug 2 — Submitting the purge form with a blank password logs `data.purge_refused` with `reason: "wrong password"`
- **Severity:** Low
- **Suspected location:** [`apps/core/views.py:199-200`](file:///home/budie/Projects/herald/apps/core/views.py#L199-L200) (`purge_data`)
- **Steps to reproduce:**
  1. Sign in as a password-based Superadmin and open `/settings/purge/`.
  2. Leave **Your password** blank (either with or without filling in the confirmation phrase and backup checkbox) and click **Purge all data**, confirming the browser dialog.
  3. Open `/settings/audit/?action=data.`.
- **Expected:** Either no `data.purge_refused` event is recorded when no password was entered (form validation error only), or `reason` accurately distinguishes `"missing password"` from `"wrong password"`.
- **Actual:** `if "password" in form.errors:` matches Django's `"This field is required."` error too, recording `data.purge_refused` with `{"reason": "wrong password"}` even though no password was supplied.
- **Suggested fix:** Check whether a non-empty password was provided (e.g. `if "password" in form.errors and request.POST.get("password"):` or attach a custom `code="wrong_password"` on the `ValidationError` in `PurgeForm.clean_password()` and check `form.has_error("password", "wrong_password")`).

### Bug 3 — Backup `pg_dump` command expands `${POSTGRES_USER}` / `${POSTGRES_DB}` in the host shell instead of inside the `db` container
- **Severity:** Low
- **Suspected location:** [`templates/settings/purge.html:16-17`](file:///home/budie/Projects/herald/templates/settings/purge.html#L16-L17) (also matches [`docs/operations.md:49-50,60`](file:///home/budie/Projects/herald/docs/operations.md#L49-L50) and [`docs/installation.md:356`](file:///home/budie/Projects/herald/docs/installation.md#L356))
- **Steps to reproduce:**
  1. Configure a deployment with a non-default `POSTGRES_USER` or `POSTGRES_DB` in `/opt/herald/.env` (e.g. `POSTGRES_DB=herald_prod`).
  2. Copy and run the command shown in the **Take a backup first** box on `/settings/purge/`:
     ```bash
     cd /opt/herald
     docker compose exec -T db pg_dump -U "${POSTGRES_USER:-herald}" -Fc "${POSTGRES_DB:-herald}" > herald-before-purge-$(date -u +%F).dump
     ```
- **Expected:** `pg_dump` backs up the deployment's configured database using the container's `POSTGRES_USER` and `POSTGRES_DB`.
- **Actual:** Because `"${POSTGRES_USER:-herald}"` and `"${POSTGRES_DB:-herald}"` are double-quoted in the host shell and `.env` is not sourced, bash expands both to `herald` before invoking `docker compose exec`. On default deployments this succeeds, but on any deployment that customized `POSTGRES_USER` or `POSTGRES_DB` in `.env`, `pg_dump` fails (`FATAL: database "herald" does not exist`) and leaves an empty 0-byte `.dump` file on disk.
- **Suggested fix:** Run `pg_dump` inside a single-quoted container shell so the container's own environment variables are used:
  ```bash
  docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > herald-before-purge-$(date -u +%F).dump
  ```

---

## Minor Observations / Non-Blocking Notes

1. **`window.confirm` triggers before form validation ([`templates/settings/purge.html:65`](file:///home/budie/Projects/herald/templates/settings/purge.html#L65), [`static/js/herald.js:4-9`](file:///home/budie/Projects/herald/static/js/herald.js#L4-L9)):** Because the form has `novalidate` and `data-confirm`, clicking **Purge all data** on an empty or partially filled form still pops up `"Delete all Herald data now? This can't be undone."` before showing `"This field is required."`. Harmless, though slightly jarring (and compounds Bug #2 if the user clicks OK with an empty password).
2. **Backup file location & uploaded files on restore ([`templates/settings/purge.html:16-17`](file:///home/budie/Projects/herald/templates/settings/purge.html#L16-L17), [`docs/operations.md:66-71`](file:///home/budie/Projects/herald/docs/operations.md#L66-L71)):** Running the copy-pasted backup command writes `herald-before-purge-YYYY-MM-DD.dump` into `/opt/herald` (the git checkout, with default umask) rather than `/var/backups/herald/` with `chmod 600`. Also, restoring only the PostgreSQL dump after a purge restores `ImportRun` rows whose original files in `/data/uploads/imports/` were deleted (acceptable since `docs/operations.md` documents the `uploads` volume as optional, just worth noting if an operator tries to re-read an unapplied preview import after restoring).
3. **Non-GET/POST methods on `/settings/purge/` ([`apps/core/views.py:167-169`](file:///home/budie/Projects/herald/apps/core/views.py#L167-L169)):** `PUT` and `DELETE` requests return HTTP `200` (rendering the GET page without deleting anything) instead of `405 Method Not Allowed`. Adding `@require_http_methods(["GET", "POST"])` would make the method contract explicit.
4. **Counts sampled before `TRUNCATE` acquires lock ([`apps/core/purge.py:196-206`](file:///home/budie/Projects/herald/apps/core/purge.py#L196-L206)):** Under PostgreSQL's default `READ COMMITTED`, `counts()` runs before `TRUNCATE TABLE` acquires its `ACCESS EXCLUSIVE` lock, so if a concurrent transaction commits while `TRUNCATE` waits (up to 15s), the audited/flashed counts can be slightly out of date relative to what was truncated. Locking the tables first (or accepting minor drift) is a low-priority polish item.

---

## Fix status (2026-12-18)

All three bugs are fixed in the working tree, each with a regression test. Full suite: 536 passed; `ruff check`, `ruff format --check` and `makemigrations --check` clean.

| Bug | Status | Fix | Regression test |
|---|---|---|---|
| 1 — Double submit wipes the first `data.purged` | **Fixed** | Server side: the form carries a signed `token`, the time the page was loaded (`purge.page_token()`, checked by `PurgeForm.clean_token()`). `purge_all(loaded_at=…)` takes a PostgreSQL advisory lock (`apps/core/locks.py`), then raises `AlreadyPurged` if a `data.purged` event is newer than the page. The view answers "Herald was already purged after this page was loaded… nothing more was deleted." The lock wait is bounded by the existing 15 s `lock_timeout`. Client side: the form has `data-submit-once` (`static/js/herald.js` ignores the second submit and disables the button). | `tests/test_purge.py::test_a_second_click_doesnt_purge_again_or_lose_the_first_purges_record`, `::test_the_page_token_must_be_herald_s`. I also checked it with two real concurrent threads against PostgreSQL: one purged 13 rows, the other was refused, and the single `data.purged` record kept `13`. |
| 2 — Blank password logged as "wrong password" | **Fixed** | `clean_password()` raises with `code="wrong_password"`; the view logs `data.purge_refused` only for `form.has_error("password", code="wrong_password")`. | `tests/test_purge.py::test_a_blank_password_isnt_recorded_as_a_wrong_one` (`test_a_wrong_password_is_recorded` still passes) |
| 3 — `pg_dump` snippet expands variables in the host shell | **Fixed** | `templates/settings/purge.html` now runs `docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"'` and writes to `/var/backups/herald/`. The same single-quoted form replaces every `pg_dump`/`pg_restore` command in `docs/operations.md`, the daily backup script in `docs/installation.md`, and the copies in `docs/antigravity-docs/` and `docs/claude/operations.md`. | `tests/test_purge.py::test_the_backup_command_reads_the_database_name_inside_the_container` |

**Minor observations**

1. `window.confirm` before validation: **Fixed**: `herald.js` asks only when the form passes the browser's own required-field check. An empty or unticked purge form goes straight to the server's errors, with no dialog. Syntax-checked with `node --check`; not browser-tested.
2. Backup location and restore of uploads: **Fixed** (docs): the page and runbook write the dump to `/var/backups/herald/` (`chmod 700` from the installation) instead of the git checkout. `docs/operations.md` notes that restoring the database alone brings back `ImportRun` rows whose files the purge deleted.
3. PUT/DELETE return 200: **Fixed**: `@require_http_methods(["GET", "POST"])` returns 405. Test: `test_only_get_and_post`.
4. Counts sampled before TRUNCATE's lock: **Fixed**: `purge_all()` now runs `LOCK TABLE … IN ACCESS EXCLUSIVE MODE` (under the same 15 s timeout) before `counts()`, so the audited counts are exactly what was truncated.
