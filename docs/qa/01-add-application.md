# QA Report — Task 1: Add Application Redesign

**Date:** 2026-12-18  
**Scope:** Task 1 only (Add Application redesign, sectioned form, `set_contacts`, removed contact roles, migration `0004`, `department` field, notification wording, API schema, permissions, and docs).  
**Overall verdict:** **Pass with minor issues** — core flows, browser UX, permissions, Salus coexistence, API schema, migration `0004`, and the full automated test suite pass; **1 medium bug** (500 crash on >254-char valid-syntax email) and **2 low bugs** (silent drop of name without email; duplicate App ID rendered as non-field error) were found.

---

## Test Environment

- Isolated Django dev server run from the working tree inside `herald-v2-app` on `http://127.0.0.1:8199` against dedicated temporary PostgreSQL databases (`herald_qa_01` and `herald_qa_01_mig`) inside `herald-rebuild-testdb` (both dropped and container removed after QA).
- Live app on port `8100` (`herald-v2-web-1` / `herald-v2-db-1`) was not touched.
- Real browser testing performed via T3 Code preview browser (incognito profile) across Superadmin (`admin@qa.local`), Operation (`ops@qa.local`), and User (`user@qa.local`) accounts, plus Django client & API verification.

---

## Automated Checks

| Check | Result | Details |
|---|---|---|
| Full test suite (`pytest -v`) | **PASS** | `491 passed in 41.27s` (including `test_applications.py`, `test_contact_roles_migration.py`, `test_notifications.py`, `test_salus_import.py`, `test_api_v1.py`, `test_api_directory.py`) |
| Linter (`ruff check .`) | **PASS** | `All checks passed!` |
| Migration check (`manage.py makemigrations --check --dry-run`) | **PASS** | `No changes detected` |

---

## QA Coverage & Results

| Area | Status | What was verified |
|---|---|---|
| Rename "Register application" → "Add application" | **PASS** | Applications list button, Add page title/H1/submit button, success flash (`APP-QA1 was added.`), `/settings/roles/` capability text (`Add, edit and delete applications and their contacts`), and main docs (`admin-guide.md`, `user-guide.md`, `architecture.md`, `reference.md`, `overview.md`, `concepts.md`). No page or active template mentions "Register application" or the removed roles. |
| Sectioned form (`templates/applications/form.html`) | **PASS** | Three fieldsets (`#application` Application, `#contacts` Notification contacts, `#notes` Notes) with all specified fields, help texts, and cancel/back links on both add and edit. |
| Happy path: Add & Edit | **PASS** | Created `APP-QA1` with all fields and multiple contacts in browser; edited department, support team name, support emails, and additional emails; verified detail page updates and flash messages. |
| Multiple emails & Additional emails parsing | **PASS** | Tested commas, semicolons, spaces, tabs, CRLF/newlines, trailing/repeated separators, mixed-case normalization, deduplication within a field, and reusing the same email across different roles. |
| Validation (missing App ID, invalid chars, bad emails, field lengths, duplicates) | **FAIL** (see Bugs #1, #2, #3) | Missing App ID, invalid App ID chars (` `, `/`, `,`, `;`), malformed emails in all three email fields, and field max lengths (`app_id` 64, `name`/`service`/`department` 200, `support_name`/`owner_name` 150) are properly rejected. **However:** valid-syntax email > 254 chars crashes with HTTP 500 (`DataError`); contact name without email is silently dropped; duplicate App ID attaches to `__all__` instead of `app_id`. |
| App ID locked on edit | **PASS** | Omitted from edit form UI (shown in heading/back link) and ignored server-side even when tampered in raw POST data. |
| Detail page layout & Edit anchor | **PASS** | Card titled `Notification contacts · N`, laid out in form order (Support team, Application owner, Additional emails, optional Group contact), with `Edit` link pointing to `/applications/<app_id>/edit/#contacts`. Old `#add-contact` form, `×` remove buttons, and `/contacts/add/` & `/contacts/<pk>/remove/` routes are removed (return 404). `Department` displays under `Details`. |
| Non-form fields & Salus-managed contacts | **PASS** | `Group contact`, `Portfolio`, `Service area`, and `Data classification` are absent from the edit form, remain visible on detail, and are not blanked on save. Editing details only on `APP-SALUS` leaves `contacts_managed_in_herald=False` and preserves `Salus` sources. Reordering emails only does not flip `contacts_managed_in_herald`. Renaming Support team on `APP-SALUS` preserves `source='salus'`, leaves `Group contact` untouched, and flips `contacts_managed_in_herald=True`. |
| Audit entries (`set_contacts`) | **PASS** | Verified `application.created`, `application.updated`, `contact.added`, `contact.updated` (with `name: [old, new]`), and `contact.removed` in both the app's History tab and `/settings/audit/?action=contact.`. |
| Permissions (without `applications.manage`) | **PASS** | Tested in browser as Operation (`ops@qa.local`) and User (`user@qa.local`): no Add/Import/Edit/Delete buttons rendered; direct GET/POST to `/applications/new/` and `/applications/<id>/edit/` return 403; User sees only applications where their email is a contact (404 on others). |
| Search by department | **PASS** | Live HTMX search on `/applications/` matched `APP-DEPT` by `Cyber Security`. (Minor note on placeholder text & API search below.) |
| API `department` field & OpenAPI | **PASS** | `GET /api/v1/applications` and `GET /api/v1/applications/{app_id}` include `department`. Live `/api/v1/openapi.json` matches `docs/api/openapi.json` exactly, including updated `ContactOut.role` description. |
| Notification wording | **PASS** | Verified `APP-NOEMAIL` (with open cloud finding and no contacts) displays `"No Support team email. Add one under Notification contacts."` and empty-state text in Notification contacts card. |
| Migration `0004` & Salus import behaviour | **PASS** | Tested on isolated DB migrated from `0003_api_v1` → `0004` with realistic multi-role data (including Technical-only apps, apps with both Support and duplicate-email Technical, Business/CMS/Financial-only apps, and reverse migration `0004` → `0003` → `0004`). Confirmed `department` defaults to `""`, Technical folds into Support (preserving `source` and `name`) only where no Support existed, Business/CMS/Financial are deleted, users with only removed-role contacts lose visibility as documented, and `SalusAdapter._sync_contacts` fills Support only when Herald has no non-Salus Support team. |

---

## Bugs Found

### Bug 1 — Email address > 254 characters passes validation and causes HTTP 500 (`DataError`)
- **Severity:** Medium
- **Suspected location:** `apps/applications/forms.py:12-25` (`_email_list`), `apps/applications/services.py:151` (`Contact.objects.create`)
- **Steps to reproduce:**
  1. Sign in as an Administrator or Superadmin and open `/applications/new/` (or `/applications/<app_id>/edit/`).
  2. Enter a valid `App ID` (e.g. `APP-LONGEMAIL`).
  3. In **Support team email**, **Application owner email**, or **Additional emails**, enter a syntactically valid email longer than 254 characters, e.g. 60 `a`s + `@` + four 50-char labels + `.com` (268 chars).
  4. Submit the form.
- **Expected:** Form validation rejects the address with a clear validation error (e.g. max 254 characters).
- **Actual:** Django's `validate_email()` validates syntax and per-label length (≤ 63) but does not enforce total length ≤ 254, whereas `Contact.email` (`EmailField`) is `varchar(254)`. Form validation succeeds and `set_contacts()` crashes with `django.db.utils.DataError: value too long for type character varying(254)` (HTTP 500). Verified on both Add and Edit.
- **Suggested fix:** Check `len(token) > 254` (or `Contact._meta.get_field("email").max_length`) in `_email_list()`.

### Bug 2 — Entering a Support team name or Application owner without an email is silently discarded
- **Severity:** Low
- **Suspected location:** `apps/applications/forms.py:28-73` (`ApplicationForm`), `apps/applications/services.py:128-168` (`set_contacts`)
- **Steps to reproduce:**
  1. Open `/applications/new/` or edit an application that has no Support team email (e.g. `APP-NOEMAIL`).
  2. Fill in **Support team name** (e.g. `Ghost Team`) and/or **Application owner** (e.g. `Ghost Owner`), leaving the corresponding email field blank.
  3. Click **Add application** / **Save**.
- **Expected:** Either a validation error telling the user to enter an email address when providing a team/owner name, or the name is persisted.
- **Actual:** Form saves with success flash (`APP-NOEMAIL was updated.`), `set_contacts()` iterates over an empty email list and does nothing, and both names are silently lost with no feedback.

### Bug 3 — Duplicate App ID displays as a non-field error (`__all__`) with "registered" wording instead of a field error on `App ID`
- **Severity:** Low
- **Suspected location:** `apps/applications/forms.py:75-77` (`validate_unique`), `apps/applications/models.py:37-41`, `apps/applications/services.py:29-30`
- **Steps to reproduce:**
  1. Open `/applications/new/`.
  2. Enter an existing App ID (same or different case, e.g. `app-salus`) and submit.
- **Expected:** Per `apps/applications/forms.py:76` (`# Uniqueness (ignoring capitals) is checked by the service, with a clearer message.`), the error should be attached to the **App ID** field (ideally consistent with the new "added" wording).
- **Actual:** Overriding `validate_unique()` to `pass` does not skip `Model.validate_constraints()` in Django 5.x, so the `UniqueConstraint` (`application_app_id_unique_ci`) fires during `form.is_valid()` before `services.create_application()` runs. The error renders as a top-of-form non-field alert (`"That App ID is already registered (capitals don't matter)."`) rather than highlighting the `App ID` input.

---

## Minor Observations / Non-Blocking Notes

1. **Search input placeholder (`templates/applications/list.html:11`):** Placeholder still reads `"App ID, name, service or contact email"` and does not mention `department`, even though search now covers `department`.
2. **API search does not cover `department` (`apps/api/directory.py:177,200-202`):** `GET /api/v1/applications?q=...` filters only `app_id`, `name`, and `service` (consistent with its docstring, but differs from the web list search which includes `department`).
3. **Legacy multi-name contacts (`apps/applications/forms.py:87-96`, `apps/applications/services.py:156-168`, `templates/applications/_contact.html`):** If an application already had two Support or Owner contacts with different `name` values prior to the redesign, only the first name is shown in the header/form, and editing any contact field unifies all contacts of that role to that first name (recording `contact.updated`). Similarly, pre-existing `name` values on `Additional emails` (`other`) or `Group contact` (`group`) rows are no longer shown as text on the detail page (only used for avatar initials).
4. **Unused legacy contact service helpers (`apps/applications/services.py:97-109,177-190`):** `add_contact()` and `remove_contact()` are no longer wired to any views/URLs; harmless if kept for internal callers/tests, otherwise candidates for cleanup.

---

## Fix status (2026-12-18)

All three bugs are fixed in the working tree, each with a regression test. Full suite: 536 passed; `ruff check`, `ruff format --check` and `makemigrations --check` clean.

| Bug | Status | Fix | Regression test |
|---|---|---|---|
| 1 — Email > 254 chars → HTTP 500 | **Fixed** | `_email_list()` in `apps/applications/forms.py` rejects addresses over `EMAIL_MAX_LENGTH` (254, new `apps/core/text.py`) with "… is too long for an email address (268 characters, at most 254)". Covers Add, Edit and the import (which validates with the same form). | `tests/test_applications.py::test_an_email_too_long_to_store_is_an_error_not_a_crash` (all 3 fields, add + edit); `tests/test_application_import.py::test_an_email_too_long_to_store_is_a_row_error_not_a_crash` |
| 2 — Name without email silently dropped | **Fixed** | `ApplicationForm.clean()` puts an error on the email box: "Enter the Support team email too, or leave Support team name empty." (same for Application owner). In an import Update, an email already on the application counts. | `tests/test_applications.py::test_a_contact_name_needs_an_email`; `tests/test_application_import.py::test_a_contact_name_without_an_email_is_a_row_error` |
| 3 — Duplicate App ID shown at the top | **Fixed** | New `ApplicationForm.clean_app_id()` checks `find_application()` and raises on the App ID field ("APP-SALUS is already in Herald (capitals don't matter)."). With an error on `app_id`, Django skips the `UniqueConstraint` check, so the top-of-form alert no longer appears. The service's message uses the same wording. The model's `violation_error_message` is unchanged (changing it would need a migration on `0001`; it is no longer reached from the form). | `tests/test_applications.py::test_a_duplicate_app_id_is_shown_on_the_app_id_box` (and the updated `test_adding_rejects_duplicates_and_bad_ids`) |

**Minor observations**

1. Search placeholder: **Fixed**: now "App ID, name, service, department or contact email" (`templates/applications/list.html`). Test: `test_search_box_says_it_finds_departments`.
2. API search and department: **Fixed**: `GET /api/v1/applications?q=` also matches `department` (`apps/api/directory.py`); `docs/api/openapi.json` regenerated. Test: `tests/test_api_directory.py::test_application_search_covers_the_department_like_the_web_list`.
3. Legacy multi-name contacts: **Fixed**, mostly. `set_contacts()` now renames a role's existing contacts only when the role's name in the form was changed, so editing other contacts no longer unifies legacy names. The detail page shows a contact's own name under its email when it differs from the role's name (and for Additional emails / Group contact rows). The form still shows one name per role, by design. Test: `test_contacts_keep_names_of_their_own_while_other_contacts_change`.
4. Unused `add_contact()` / `remove_contact()`: **Removed** from `apps/applications/services.py`. Their only callers, two tests, now use `set_contacts()`.
