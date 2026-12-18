# 7. Code base review

> **Sensitive document.** This review describes real weaknesses. Keep it where only your team can read it. Don't publish
> it in a public repository until the issues are fixed.

This review first covered Herald at commit `a67f567`. The Phase 1 fixes were then merged in commit `37e2a32`. The
features built since, up to commit `69f2cdd` (servers, bulk sending, resolver teams, routing rules, and false
positives), were reviewed for version 2.0 of this handbook; see [9. Features added since the first review](#9-features-added-since-the-first-review).
Every finding below shows its current status. **The review itself changed no application code.**

## How to read this review

Every section is written at three levels, so you can stop at the level that suits you.

| Label | Written for | What you get |
|---|---|---|
| **In plain words** | Anyone, with no coding knowledge | What it does and why it matters |
| **For developers** | People who will change the code | Where it is and how to change it safely |
| **Expert notes** | Senior engineers and security reviewers | Trade-offs, edge cases, and deeper risk |

### What the severity labels mean

| Severity | Meaning | When to act |
|---|---|---|
| **Critical** | Likely to cause serious harm now | Stop and fix |
| **High** | Could expose data, take Herald offline, or make its results wrong | **Before real production use** |
| **Medium** | A real weakness that needs certain conditions | Within the next few releases |
| **Low** | Minor or cosmetic, with limited impact | When convenient |

### What "verified" means

- **Reproduced:** we made the problem happen on a temporary test copy.
- **Confirmed in code:** we read the code and the behavior is clear, but there was no need for a live demonstration.

### What the status labels mean

| Status | Meaning |
|---|---|
| **Fixed** | Changed in the code, and the original problem no longer reproduces |
| **Mitigated** | Still present in the app, but the documented setup blocks the main risk |
| **Open** | Not fixed yet |

---

## 1. Summary

### In plain words

**Herald is well designed for its job and handles very large data on a small server. Eight of the eleven High findings
are now fixed. Herald can be used on an internal network as long as your team follows the upload rules, but the items
below should still be closed before relying on it fully.**

The most important remaining issues are:

1. **A filtered upload can wrongly mark real vulnerabilities as fixed.** Keep all severities for an export in one draft.
2. **The code repository is public,** so anyone can read how Herald works.
3. **Protection against very large anonymous uploads depends on Nginx,** so the Nginx setup in the guide matters.
4. **There's no limit on sign-in attempts,** and no monitoring or built-in backup schedule.

### Scorecard

| Area | Rating | Comment |
|---|---|---|
| Fit for purpose | **Strong** | Matches the real workflow closely |
| Architecture | **Strong** | Simple, clear, and suited to one small server |
| Performance and scale | **Strong** | Benchmarked at 6 million alerts, before the date check was added |
| Data safety design | **Good** | Previews, guards, and safe date handling, with one important gap (D1) |
| Readability | **Good** | Clear naming and small modules, with one large views file |
| Automated tests | **Good** | 239 passing tests at `69f2cdd` (110 at the first review, with 79% of code covered then), with gaps in the worker and email setup |
| Security | **Good** | High code issues fixed. Sign-in limits, CSP, and audit logging remain |
| Operations | **Needs work** | Runs reliably, but lacks monitoring and scheduled backups by default |
| Dependency upkeep | **Good** | No published advisories on 24 November 2026, but no automatic scanning yet |

### Number of findings

| Severity | Found | Fixed | Mitigated | Open |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 12 | 8 | 2 | 2 |
| Medium | 15 | 2 | 0 | 13 |
| Low | 14 | 2 | 0 | 12 |

The counts include the findings in features built after the first review: one High (D6) and five Low (L10 to L14).

---

## 2. What to fix first

| Order | ID | Issue | Severity | Status | Effort | Safe way of working until fixed |
|---|---|---|---|---|---|---|
| 1 | [D1](#finding-d1) | Filtered upload can close real alerts | High | Open | 2 to 3 days | **Always upload every alert for each asset** |
| 2 | [S7](#finding-s7) | Public repository exposes internals | High | Open | Minutes, plus deploy key | Don't push this review while the repository is public |
| 3 | [S4](#finding-s4) | Anonymous large uploads can fill the disk | High | Mitigated | 1 to 2 days for an app fix | Use the Nginx configuration in the install guide |
| 4 | [S8](#finding-s8) | No limit on sign-in attempts | Medium | Open | Half a day | Keep Herald on an internal network |
| 5 | [O3](#finding-o3) | Backups aren't automated | Medium | Open | Done by the install guide | Use the scheduled backup, and copy it off the server |
| 6 | [O2](#finding-o2) | No health checks or monitoring | Medium | Open | 1 to 2 days | Run the daily health check |
| 7 | [S9](#finding-s9) | Spreadsheet formula injection in downloads | Medium | Open | Half a day | Don't enable content in downloaded files |
| 8 | [O1](#finding-o1) | Encryption key setting is ignored | Medium | Open | 1 hour | Re-enter the SMTP password after a key change |
| 9 | [L12](#lower-priority-items) | Rolling back past `2fbb8cf` breaks the dashboard rebuild | Low | Open | Documented | Restore the backup when rolling back, as in [Operations](04-operations.md#upgrade-notes-by-version) |

### Fixed in `37e2a32`

| ID | Issue | What changed |
|---|---|---|
| [S1](#finding-s1) | Outdated dependencies | Django 5.2.19 LTS and cryptography 50.0.2 |
| [S2](#finding-s2) | Script injection through CVE links | Only `http` and `https` links are used |
| [S3](#finding-s3) | Script injection through Cancel | Return addresses are validated |
| [S5](#finding-s5) | HTTPS not configured | HTTPS settings added and tested behind real Nginx |
| [S6](#finding-s6) | Known default secrets | Herald refuses missing or published secrets |
| [A1](#finding-a1) | `/` in an ID breaks pages | Those rows are rejected, and stored values no longer break pages |
| [A2](#finding-a2) | Worker crash blocks imports | The file is marked failed, so the draft can be discarded |
| [D2](#finding-d2) | US-format dates misread | Date order is detected per file, and undecidable files are refused |

### Fixed later

| ID | Issue | What changed |
|---|---|---|
| [A3](#finding-a3) | Retried bulk send emails twice | `0709832`: bulk sends are batches with a saved result per application |
| [A4](#finding-a4) | Sending ties up the website | `b393611`, `7201b49`: nothing is locked while sending, and single sends are queued |
| [L13](#lower-priority-items) | Routing rules not run after an account assignment | `db88440`: the assignment queues the container `route` job |

---

## 3. Findings

### Security

<a id="finding-s1"></a>

#### S1. Outdated Django and cryptography

**Severity:** High · **Verified:** Checked against the OSV vulnerability database on 24 November 2026 · **Status:** **Fixed in `37e2a32`**

**In plain words:** Herald is built on other people's software, and those projects regularly publish security fixes.
Herald was using old versions, like a building with locks the manufacturer had recalled. They've now been replaced.

**For developers:**

| Package | Before | After | Advisories before | Advisories now |
|---|---|---|---|---|
| Django | 5.1.4 | **5.2.19 LTS** | 20 | 0 |
| cryptography | 44.0.0 | **50.0.2** | 7 | 0 |
| psycopg, gunicorn, openpyxl, python-dateutil, WhiteNoise | Same | Same | 0 | 0 |

**Still to do:** new advisories appear regularly. Add automated dependency scanning so this doesn't recur.

<a id="finding-s2"></a>

#### S2. Script injection through CVE links

**Severity:** High · **Verified:** Reproduced, then re-tested · **Status:** **Fixed in `37e2a32`** · **Where:** `vulns/models.py`, `safe_web_url`

**In plain words:** Each alert can include a web link for its CVE. Herald used to trust that link, so a harmful one could
run code in the browser of whoever clicked it. Herald now accepts only normal web links.

**For developers:** `cve_url` passes the scanner's value through `safe_web_url`, which allows only `http` and `https` URLs
with a host and rejects control characters and backslashes. If the link isn't usable, a real CVE ID falls back to NVD.

**Expert notes:** There's still no Content Security Policy to limit any future script injection. See [S11](#finding-s11).

<a id="finding-s3"></a>

#### S3. Script injection through the Cancel link

**Severity:** High · **Verified:** Reproduced, then re-tested · **Status:** **Fixed in `37e2a32`** · **Where:** `vulns/views.py`, `_safe_next`

**In plain words:** A specially crafted Herald link could turn the **Cancel** button into something that runs an
attacker's code. Herald now ignores any return address that doesn't point back to Herald.

**For developers:** `_safe_next` validates `next` with `url_has_allowed_host_and_scheme`. Use it for any new redirect or
link built from a request value.

<a id="finding-s4"></a>

#### S4. Anonymous large uploads can fill the disk

**Severity:** High · **Verified:** Reproduced · **Status:** **Mitigated by the Nginx setup** · **Where:** `herald/settings.py`, Django's CSRF check

**In plain words:** Someone who isn't signed in can send a very large file to the sign-in page. Herald rejects it, but
only after temporarily saving it. Enough of these at once could fill the disk and stop Herald.

**For developers:** CSRF validation reads `request.POST`, so Django streams the multipart body to
`FILE_UPLOAD_TEMP_DIR` before any view checks login. In our test, an anonymous request wrote a 45 MB temporary file.

**Until fixed:** The [Nginx configuration](03-installation.md#38-step-7-set-up-https-with-nginx) allows only 1 MB by
default and larger bodies only on the upload pages. We confirmed a 3 MB anonymous request is refused with HTTP 413. **An
install without this Nginx setup is still exposed.**

**Expert notes:** The upload routes still accept 512 MB from anonymous clients at the proxy. For stronger protection, use
an authenticated upload handler or restrict those paths to the corporate network.

<a id="finding-s5"></a>

#### S5. HTTPS isn't fully configured in the app

**Severity:** High · **Verified:** Reproduced, then re-tested behind real Nginx · **Status:** **Fixed in `37e2a32`** · **Where:** `herald/settings.py`

**In plain words:** Herald didn't know it was behind HTTPS, so password reset emails contained an insecure link. It can
now be told, and the install guide turns this on.

**For developers:** New `.env` settings control the proxy header, secure cookies, SSL redirect, and HSTS. They're **off by
default** so plain-HTTP test installs keep working. On a clean install with real Nginx, cookies were `Secure`, reset links
used `https`, there was one HSTS header, and `check --deploy` showed only `W005` and `W021`, which are the optional
subdomain and preload settings.

**Expert notes:** `DJANGO_SECURE_PROXY_SSL_HEADER=1` is safe only when Herald can't be reached except through a proxy
that overwrites `X-Forwarded-Proto`. The guide binds Herald to `127.0.0.1` for this reason.

<a id="finding-s6"></a>

#### S6. Known default passwords and secrets

**Severity:** High · **Verified:** Confirmed in code, then re-tested · **Status:** **Fixed in `37e2a32`** · **Where:** `docker-compose.yml`, `herald/settings.py`

**In plain words:** Herald used to start with example passwords visible to anyone who could read its code. It now refuses
to start until real values are set.

**For developers:** Compose requires `DJANGO_SECRET_KEY` and `POSTGRES_PASSWORD`. With `DEBUG` off, settings reject an empty
key or any previously published placeholder. `SUPERADMIN_PASSWORD` is only needed until a Superadmin exists.

**Upgrade note:** an install relying on old defaults must add these values first. See
[Upgrading](04-operations.md#upgrading-from-a-version-before-37e2a32).

<a id="finding-s7"></a>

#### S7. Public repository exposes internals

**Severity:** High · **Verified:** Confirmed on GitHub · **Status:** **Open**

**In plain words:** Anyone on the internet can read Herald's code, including its default settings and any weakness in
this review if it were published there.

**For developers:** Make the repository private. **Before doing that, give every server a way to pull**, because a
private repository will break the current anonymous `git pull`. Use a read-only deploy key. Then scan the Git history
for any secrets that were ever committed, and add a license if the code is to be shared.

<a id="finding-s8"></a>

#### S8. No limit on sign-in attempts

**Severity:** Medium · **Verified:** Reproduced

**In plain words:** Someone can keep guessing a password forever. We made 100 wrong attempts and could still sign in
right away.

**For developers:** Add per-account and per-IP throttling, for example with `django-axes`. Also limit the forgot-password
form, which can currently be used to flood a user's inbox. Nginx `limit_req` on `/login/` is a useful interim measure.

<a id="finding-s9"></a>

#### S9. Spreadsheet formula injection in downloads

**Severity:** Medium · **Verified:** Reproduced · **Where:** `vulns/notify.py:38`, `vulns/views.py` export functions

**In plain words:** A value such as `=HYPERLINK(...)` in scan data stays active in Herald's CSV files. When someone opens
that file in Excel, it can run as a formula. These files are also emailed to support teams.

**For developers:** Reuse the `_safe()` approach from `vulns/contacts.py` in `write_vulns_csv`, `stream_vulns_csv`, and
`import_planned_export`. Bulk contact downloads are already protected.

<a id="finding-s10"></a>

#### S10. Third-party page assets aren't integrity-checked

**Severity:** Medium · **Verified:** Confirmed in code · **Where:** `templates/base.html:7,8,93`

**In plain words:** Herald's styling and scripts load from an outside website on each visit. If that site were
compromised, its files would run inside Herald. It also means Herald looks broken without internet access.

**For developers:** Serve Bootstrap and its icons from Herald's own static files through WhiteNoise, which is already
installed. If the CDN stays, add `integrity` and `crossorigin` attributes.

<a id="finding-s11"></a>

#### S11. No Content Security Policy

**Severity:** Medium · **Verified:** Confirmed in code

**In plain words:** Browsers can be told which scripts a site is allowed to run. Herald doesn't send those instructions,
so a bug like S2 does more damage.

**For developers:** Move inline scripts and `onclick` handlers into static files, then add a strict policy. This work is
easier after S10.

<a id="finding-s12"></a>

#### S12. Excel files are parsed without XML hardening

**Severity:** Medium · **Verified:** Confirmed in code

**In plain words:** A deliberately malformed Excel file could consume so much memory that the worker crashes.

**For developers:** openpyxl recommends installing `defusedxml`, which isn't in `requirements.txt`. Add it, and consider
a limit on the decompressed size. Only administrators can upload, which reduces exposure.

<a id="finding-s13"></a>

#### S13. No SSO, multi-factor sign-in, or idle timeout

**Severity:** Medium · **Verified:** Confirmed in code

**In plain words:** A stolen password is enough to get in, and a signed-in browser stays signed in for two weeks.

**For developers:** Plan OIDC or SAML through your identity provider. Meanwhile, shorten `SESSION_COOKIE_AGE`. Django's
default password settings use a minimum of 8 characters, which is worth raising for administrators.

### Data accuracy

<a id="finding-d1"></a>

#### D1. A filtered upload can close real alerts

**Severity:** High · **Verified:** Reproduced · **Where:** `vulns/lifecycle.py:275`, `_prepare`

**In plain words:** Herald decides something is fixed when an asset has a newer scan and the alert isn't listed. If you
export **only Critical alerts**, Herald sees the asset's newer scan and assumes its High, Medium, and Low alerts are gone.

> **Example from our test:** an asset had 1 Critical and 4 Low alerts among 35 open alerts. We uploaded only the Critical
> alert with a newer scan date. Herald marked **all 4 Low alerts as remediated**. They were not fixed.

This matters because your Power BI batches are filtered by Account ID, asset type, days open, and severity.

**Why the guards miss it:**

- The Power BI total check passes when the total entered is for the same filtered view.
- The 20% warning doesn't appear when the affected alerts are a small share of all open alerts.

**Until fixed:** Follow these rules.

1. **Put all batches for the whole export into one draft.** Severity filtering is safe only when every severity is in
   that same draft.
2. **Enter the total for the unfiltered population.**
3. For a partial upload, tick **Apply new and changed alerts, but mark nothing remediated**.
4. Review the **Will be marked remediated** list, and use **Download full list**, before finalizing.

**For developers:** Add an explicit upload scope. Show which filters were applied, compare per-account totals, and make
"Update only" the default for partial uploads.

**Expert notes:** Herald has no way to know an asset's expected alert count. A per-asset or per-account control total
from Power BI would make this check reliable.

<a id="finding-d2"></a>

#### D2. US-format dates are misread

**Severity:** High · **Verified:** Reproduced, then re-tested · **Status:** **Fixed in `37e2a32`** · **Where:** `vulns/parsing.py`, `StreamParser`

**In plain words:** `11/05/2026` could mean 11 May or 5 November. Herald used to always assume day first. It now works out
the order from the same file and **refuses to guess** when it can't tell.

**For developers:** The first date that can only be read one way sets the file's order. A row that contradicts it is
rejected. If nothing settles it, the file fails with a clear message until an administrator chooses **Date order**. Excel
date cells and ISO dates are read exactly. The choice is stored in `ImportFile.date_order`, added by migration `0008`.

**Expert notes:** Detection re-reads the file only when it meets an ambiguous date. It has been tested to about 30,000 rows,
**not on a full-size real export**, so check timing during your first large import with text dates.

<a id="finding-d3"></a>

#### D3. A database crash can leave an empty draft that still finalizes

**Severity:** Medium · **Verified:** Reproduced · **Where:** `vulns_stagedalert` (unlogged table), `finalize`

**In plain words:** Draft rows are deliberately kept in a fast table that PostgreSQL empties after a crash. Herald would
still show the old row count and could finalize the draft with no effect.

**For developers:** Compare `unique_rows` with the actual staged row count before finalizing, and show a clear error.

**Until fixed:** After any database crash, discard open drafts and upload the batches again.

<a id="finding-d4"></a>

#### D4. Any word in the Exception column counts as "yes"

**Severity:** Medium · **Verified:** Reproduced · **Where:** `vulns/parsing.py:117`, `to_bool`

**In plain words:** If the column says `Rejected` or `Pending`, Herald records the alert as having an exception.

**For developers:** Use an explicit list of true values based on your real export, and reject anything unknown.

<a id="finding-d5"></a>

#### D5. Alerts without an Asset ID never close automatically

**Severity:** Medium · **Verified:** Reproduced

**In plain words:** Herald needs the asset to confirm a fix. With no Asset ID, the alert stays open indefinitely.

**For developers:** Report these as a data-quality count on the dashboard, and consider a controlled manual close.

<a id="finding-d6"></a>

#### D6. A partial MFS12 upload can close real server vulnerabilities

**Severity:** High · **Verified:** Confirmed in code · **Status:** **Mitigated** by the server upload checks · **Where:** `servers/lifecycle.py`

**In plain words:** Herald treats each MFS12 upload as the complete current list. A vulnerability, or a whole server,
missing from a filtered export is marked remediated. This is like [D1](#finding-d1), but wider, because servers
aren't checked one asset at a time.

**For developers:** `servers/lifecycle.py` compares the draft with every open finding. Before finalizing, Herald
checks the Power BI total, refuses a report older than the newest one, asks for confirmation when more than 20% would
close, and never closes anything for a file with rejected rows or a failed file. See
[server upload rules](09-servers.md#server-upload-rules).

**Expert notes:** A scoped upload (by environment or App ID) would remove the remaining risk, at the cost of a more
complex finalize.

### Availability

<a id="finding-a1"></a>

#### A1. A `/` in an App ID or Account ID breaks pages

**Severity:** High · **Verified:** Reproduced, then re-tested · **Status:** **Fixed in `37e2a32`** · **Where:** `vulns/parsing.py`, page templates

**In plain words:** One row with an App ID such as `APP/1` used to make main pages fail for everyone. Herald now rejects
such rows and protects their assets. Any value stored earlier appears without a link instead of breaking the page.

**For developers:** `StreamParser._parse` rejects these IDs. Templates use `{% url ... as name %}` so a value that can't
form a URL no longer raises `NoReverseMatch`, and notifications refuse such an App ID.

<a id="finding-a2"></a>

#### A2. A worker crash can block all imports

**Severity:** High · **Verified:** Reproduced, then re-tested · **Status:** **Fixed in `37e2a32`** · **Where:** `vulns/jobs.py`, `vulns/lifecycle.py`

**In plain words:** If the worker crashed twice while reading a file, the import used to stay stuck forever. Herald now
marks that file as failed, so you can discard the draft and try again.

**For developers:** `_failed` calls `lifecycle.fail_file` for `parse` jobs. A failed file keeps none of its rows, removes
its stored upload, and blocks remediation for the whole import.

<a id="finding-a3"></a>

#### A3. A retried bulk send emails people twice

**Severity:** Medium · **Verified:** Reproduced · **Status:** **Fixed in `0709832`** (batches with a saved result per row) · **Where:** `vulns/followups.py:145`, `notify_many`

**In plain words:** If the worker restarts during a bulk send, it starts again from the first application. Teams already
emailed receive a second message, as a reminder.

**For developers:** Make it idempotent: record per-application progress in the job, or create one job per application.

<a id="finding-a4"></a>

#### A4. Sending a large email ties up the website

**Severity:** Medium · **Verified:** Confirmed in code · **Status:** **Fixed in `b393611` and `7201b49`** (no lock while sending; single sends queued) · **Where:** `vulns/views.py` `app_notify`, `vulns/followups.py:29`

**In plain words:** A single **Send** runs while the user waits. A very large application took about 69 seconds to
prepare in testing.

**For developers:** Move single sends to the job queue. `notify_support` also holds a database transaction and row lock
during SMTP delivery, so a slow relay holds them for the full send. Send outside the transaction, using an outbox
pattern. If a commit fails after a send, the email can't be recalled.

**Until fixed:** The Nginx guide sets a 300-second proxy timeout.

### Operations

<a id="finding-o1"></a>

#### O1. The encryption key setting is ignored in Docker

**Severity:** Medium · **Verified:** Reproduced · **Where:** `docker-compose.yml`, `core/crypto.py:9`

**In plain words:** The README says you can set a separate key for the SMTP password, but Docker never passes it to
Herald. The key is always derived from the Django secret, so **changing the secret silently erases the usable SMTP
password**, and emails start failing.

**For developers:** Add `HERALD_ENCRYPTION_KEY` to the Compose environment. Make `decrypt` report a clear error rather
than return an empty string.

**Until fixed:** If you change `DJANGO_SECRET_KEY`, re-enter the SMTP password in **Settings > Email**.

<a id="finding-o2"></a>

#### O2. No health checks or monitoring

**Severity:** Medium · **Verified:** Confirmed in code

**In plain words:** If the worker stops, the website looks normal, but imports quietly wait forever.

**For developers:** Add a `/health` endpoint, Compose health checks for `web` and `worker`, a worker heartbeat, and alerts
for failed jobs. A manual check is in [Operations](04-operations.md#43-daily-health-check).

<a id="finding-o3"></a>

#### O3. Backups aren't automated

**Severity:** Medium · **Verified:** Confirmed in code

**In plain words:** Herald doesn't back itself up. A disk failure without a separate backup loses everything.

**For developers:** Use the [scheduled backup](04-operations.md#scheduled-backups), copy it off the server, and test a
restore regularly.

<a id="finding-o4"></a>

#### O4. Audit trail has gaps

**Severity:** Medium · **Verified:** Confirmed in code

**In plain words:** Herald records notifications, assignments, imports, and contact uploads. It doesn't record sign-ins,
user or role changes, settings changes, or manual contact edits.

**For developers:** Add an append-only audit table, with actor, action, target, old value, new value, and IP address.

### Lower-priority items

| ID | Issue | Verified | Suggested fix |
|---|---|---|---|
| **L1** | Unusual inputs return a server error instead of a message: very large or special digits in the Power BI total, a tampered paging link, or the picker's account list | Reproduced | Validate with `str.isdecimal()` and range checks |
| **L2** | User-role accounts can see the latest import number and date, which aren't specific to their apps | Reproduced | Hide that line for the User role |
| **L3** | Nightly retention is skipped on a day when summaries were already rebuilt | Reproduced | Track the last archive date separately |
| **L4** | Herald uses UTC only, so "today" can be wrong for other time zones, including response dates | Confirmed in code | Add a display time zone setting |
| **L5** | `vulns_job`, contact import rows, and rejected rows are never purged | Confirmed in code | Add a retention task |
| **L6** | `vulns/views.py` is 867 lines and mixes several areas | Confirmed in code | Split into modules by feature |
| **L7** | MD5 is used for row identity, which can fail on FIPS-mode systems | Confirmed in code | Pass `usedforsecurity=False` |
| **L8** | Docker base images use moving tags, and indirect Python packages aren't pinned | Confirmed in code | Pin image digests and use a lock file |
| **L9** | Some code exists only for tests or history (`parse_file`, `vulns_csv`, `LegacyUpload`) | Confirmed in code | Remove when no longer needed |
| **L10** | Remediated server vulnerabilities aren't covered by retention | Confirmed in code | Extend `archive.py` to `ServerFinding` |
| **L11** | Server draft tables are normal (logged) tables, unlike `vulns_stagedalert` | Confirmed in code | **Accepted**: at 100,000 rows the cost is small |
| **L12** | Rolling back past `2fbb8cf` without the backup breaks the summary rebuild: `handed_over` on `vulns_alertsummary` and `servers_serversummary` is `NOT NULL` with no database default, so the older code's inserts fail | Confirmed in code | Documented: restore the backup. A `db_default=False` would let older code run |
| **L13** | Assigning a cloud account rebuilds counts but doesn't run the routing rules, so a container rule with an App ID condition misses those findings until the next import or daily refresh | Confirmed in code | **Fixed in `db88440`**: the assignment queues the container `route` job, with a test |
| **L14** | The documented Nginx configuration allowed only 1 MB on the server scan, CMDB and false positive evidence uploads | Confirmed in docs | **Fixed** in this handbook (v2.0): [Step 7](03-installation.md#38-step-7-set-up-https-with-nginx) adds those locations. Check any Nginx set up from an older copy |

---

## 4. What Herald does well

| Strength | Why it matters |
|---|---|
| **Preview before commit** | Mistakes can be caught before live data changes |
| **Atomic finalize** | If an import fails, live data stays as it was |
| **Careful remediation logic** | Older files, failed files, and unreadable rows can't close alerts |
| **Excellent scale for its size** | Pages stay fast at 6 million alerts in about 2 GB of memory |
| **Streaming everywhere** | Imports and exports don't load whole files into memory |
| **Clear business rules** | Key rules are written at the top of `lifecycle.py` and are easy to verify |
| **Server-side permissions** | Direct URLs to another team's application return 404 in tests |
| **Parameterized SQL** | No SQL injection path found. Raw SQL uses fixed text plus bound values |
| **Non-root container** | Limits damage if the application is compromised |
| **Encrypted SMTP password** | The database alone doesn't reveal it |
| **Simple operations** | Four containers, with no message broker or separate cache |
| **Worker recovery** | Reconnects after a database restart and resumes interrupted jobs |

---

## 5. Code walkthrough

This section explains the whole code base, in the order a new team member should read it.

### 5.1 Project layout

```text
herald/
├── herald/            Project settings and main URL list
├── accounts/          Users, roles, sign-in, passwords
├── core/              Settings pages, email sending, encryption
├── vulns/             Vulnerabilities, applications, imports, notifications
├── servers/           Server vulnerabilities and the CMDB inventory (added in dddf36c)
│   ├── management/commands/   Worker and sample data commands
│   ├── migrations/            Database structure history
│   └── templatetags/          Small helpers for HTML pages
├── templates/         All web pages and email layouts
├── docs/              This documentation
├── Dockerfile         Recipe for building the app image
├── docker-compose.yml Which services run and how they connect
├── entrypoint.sh      What each container does at startup
├── manage.py          Django's command-line tool
├── requirements.txt   Python packages
├── .env.example       Example configuration
└── README.md          Short project introduction
```

**In plain words:** Think of the repository as a company. `herald` is head office, `accounts` is security and HR, `core`
is facilities, `vulns` is the main business, and `templates` is everything customers see.

### 5.2 How to read Django code

**In plain words:** Nearly every Django feature uses the same four pieces.

| Piece | File | Everyday comparison | Example in Herald |
|---|---|---|---|
| **Model** | `models.py` | A form design that defines what is stored | `Application` |
| **URL** | `urls.py` | A building directory | `/applications/` goes to `app_list` |
| **View** | `views.py` | A clerk who handles a request | `app_list` gathers rows |
| **Template** | `.html` | The printed report | `app_list.html` |

Herald adds **service modules** such as `lifecycle.py`, so business rules don't live inside page handlers.

### 5.3 Configuration and startup

| File | In plain words | For developers |
|---|---|---|
| `herald/settings.py` | Herald's control panel | Reads environment variables, configures apps, middleware, database, email, and uploads |
| `herald/urls.py` | The main directory | Includes URLs from all three apps |
| `herald/wsgi.py` | The connection point for the web server | Entry point for Gunicorn |
| `manage.py` | The toolbox | Runs migrations, tests, and commands |
| `Dockerfile` | Recipe for the app package | Python 3.12 slim, installs requirements, runs as user `herald` |
| `docker-compose.yml` | Plan for all services | Defines services, limits, volumes, and PostgreSQL tuning |
| `entrypoint.sh` | The startup checklist | Waits for the database, then web migrates and bootstraps, while worker waits |

**Expert notes:** The PostgreSQL flags favor throughput on a small host: `shared_buffers=256MB`, `work_mem=16MB`, a 2 GB
WAL limit, a 15-minute checkpoint interval, `random_page_cost=1.1`, no parallel workers, and JIT off. The 1.1 value
assumes SSD storage, so reassess it on spinning disks.

### 5.4 `accounts`: who you are and what you may do

| File | In plain words | For developers |
|---|---|---|
| `models.py` | Defines users and roles | Email-based custom user. Role helpers include `is_admin` and `can_view_all` |
| `permissions.py` | The rules at each door | Decorators such as `admin_required`, plus `visible_app_ids` |
| `middleware.py` | Forces a password change | Redirects until `must_change_password` is cleared |
| `views.py` | Sign-in and user pages | Extends Django's auth views. User creation is Superadmin-only |
| `forms.py` | The sign-in and user forms | Validates emails and passwords |
| `urls.py` | Addresses for these pages | Login, password, users, and roles |
| `management/commands/bootstrap.py` | First-run setup | Idempotent creation of roles, settings, first Superadmin, and initial SMTP settings |

**Expert notes:** `visible_app_ids` does a broad `icontains` query, then checks exact emails, so `ann@x.com` can't match
`joann@x.com`. It runs several times per page for the User role, which is fine at current sizes.

### 5.5 `core`: settings, email, and encryption

| File | In plain words | For developers |
|---|---|---|
| `models.py` | Stores system settings | Single-row `AppSettings` and `EmailSettings` |
| `crypto.py` | Locks the SMTP password | Fernet, using a key derived from the secret key |
| `email.py` | Sends through your mail server | SMTP backend that reads its settings from the database |
| `views.py`, `settings_forms.py` | The Settings pages | General, email, and test email |
| `context_processors.py` | Adds the banner and badges to pages | Draft import and unassigned account count |
| `forms.py` | Shared form styling | `BootstrapMixin` |

### 5.6 `vulns`: the main product

#### `columns.py`: what a scanner file contains

**In plain words:** The dictionary of the 46 columns Herald understands.

**For developers:** `COLUMNS` holds label, key, and type. The odd spelling **`Enviroment` is deliberate**, because the real
export uses it. Change this file first when the export format changes.

#### `parsing.py`: reading files

**In plain words:** Opens each file, finds the headers, cleans each value, and sets aside rows it can't trust.

**For developers:** `StreamParser.batches()` yields accepted and rejected rows. It restores leading zeros in AWS account
numbers, lowercases Azure GUIDs, rejects IDs Excel rounded to scientific notation, and uppercases App IDs.

**Expert notes:** Encoding is detected from the first 1 MB only, then invalid bytes are replaced. Date order is settled per
file and never guessed, as described in [D2](#finding-d2).

#### `lifecycle.py`: the most important file

**In plain words:** Holds the rules for what happens to each alert: new, updated, fixed, reopened, or skipped.

**For developers:**

| Function | Purpose |
|---|---|
| `add_file` | Saves an upload and queues it |
| `process_file` | Reads one file into staging |
| `CatalogCache` | Reuses shared CVE, package, and context rows |
| `_stage_batch` | Bulk loads a batch and keeps the newest row per Alert ID |
| `_prepare` | Builds temp tables that classify rows and list remediations |
| `build_plan` | Saves the preview |
| `finalize_blockers` | Applies the safety rules |
| `finalize` | Applies everything in one transaction |
| `_sync_app_catalog` | Adds new App IDs without overwriting admin-entered values |
| `discard` | Throws away a draft |

**Expert notes:** `_prepare` runs the same logic for preview and finalize, which prevents the two from drifting.
`finalize` recalculates rather than trusting the stored plan. **Change this file only with new lifecycle tests.**

#### `models.py`: the database tables

**In plain words:** Describes every kind of record Herald stores.

**For developers:** `Vulnerability` has convenience properties that hide the split tables, so `vuln.package` still works.
Use `.browse()` to load related rows efficiently. Some foreign keys deliberately have no database constraint, to speed up
bulk writes.

**Expert notes:** Indexes match the sort order of keyset paging. Add new sort orders only with matching indexes, and
test them at scale. `single_draft_import` and `one_open_follow_up_per_application` are partial unique constraints that
enforce business rules in the database.

#### `queries.py`: reading data quickly

**In plain words:** Fetches the right rows for each page without scanning everything.

**For developers:** `filter_vulns` applies filters. `keyset_paginate` handles large tables. `paginate` handles short
lists. `application_rows` builds the Applications page. Scoped functions apply each user's access.

**Expert notes:** `application_rows` builds all rows in Python and is called twice per page view. It took about 1.1
seconds with 20,000 applications, which is the first thing to optimize if the catalog grows.

#### `summaries.py`: prepared totals

**In plain words:** Works out the dashboard's numbers ahead of time.

**For developers:** `refresh()` rebuilds all accounts or just the given ones. It runs in one transaction.

#### `assignment.py`: linking accounts to App IDs

**In plain words:** Lets people say "this cloud account belongs to this application".

**For developers:** `assign` records history and updates accounts. Up to 20,000 alerts update inline, and larger moves go
to the worker. `search_apps` powers the picker.

#### `contacts.py`: bulk contact import

**In plain words:** Reads a contact spreadsheet, shows every change, and saves only after approval.

**For developers:** `create_preview` compares each row with current data. `apply_import` re-checks that nothing changed
since the preview and rolls back if it did. `_safe` prevents spreadsheet formula injection.

**Expert notes:** The stale-preview check compares each changed field with its stored old value, a simple form of
optimistic locking.

#### `notify.py` and `followups.py`: emails and tracking

**In plain words:** `notify.py` writes and sends the email. `followups.py` remembers what happened next.

**For developers:** `send_app_notification` logs every attempt. `notify_support`, `escalate`, `record_response`, and
`close` are the follow-up state changes. A failed email never advances a follow-up.

#### `batches.py`: queued sends

**In plain words:** Every email to a team goes into a queue, and the worker sends them one at a time, at a set rate.

**For developers:** A `SendBatch` has one `SendItem` per application or team. `run_slice` sends for at most 60 seconds
through one connection wrapped in a `Throttle`, then re-queues itself. A row cut off mid-send becomes **check** and is
never re-sent automatically. `check_single` and `check_escalation` let the view refuse at once.

#### `teams.py` and `team_views.py`: resolver teams

**In plain words:** Lets vulnerabilities be handed to the team that fixes them, and emails that team.

**For developers:** `assign` sets `resolver_team`, `team_locked=True` and `routing_rule=None`, writes a
`TeamAssignment` per finding, and rebuilds only the affected totals; it refuses more than 500 at once.
`follow_rules` clears the lock and re-applies the rules. `scoped_teams` and `hides_handed_over` decide what a User
sees. `send_team_notification` groups the email by vulnerability and by application.

**Expert notes:** The functions take a `module` and switch between `Vulnerability` and `ServerFinding`, so both
modules share one set of rules. Keep it that way rather than copying code into `servers`.

#### `routing.py` and `routing_views.py`: routing rules

**In plain words:** Rules that hand matching vulnerabilities to a team automatically.

**For developers:** `RoutingRule.FIELDS` lists the fields per module. `rule_q` turns a rule into a query: every
condition must match, and any value within one. `apply` walks enabled rules by `position`, skips `team_locked` and
already-placed findings, and returns findings no rule matches to the application team. `preview` powers the editor.
Saving a rule queues the `route` job (`queue`) unless one is waiting.

**Expert notes:** Matching is case-insensitive except QID, which is exact, and port, which matches a whole number. A
change to `FIELDS` needs a matching `preview` test.

#### `dispositions.py` and `disposition_views.py`: false positives

**In plain words:** Requests to stop counting findings that aren't real or whose risk is accepted, approved by a
second Administrator.

**For developers:** `create` checks evidence (`check_evidence`) and the scope; `approve`, `reject`, `renew` and
`revoke` change the status and write a `DispositionEvent`; `can_decide` refuses the requester. `apply` sets
`disposition` on matching open findings. `sync` runs in every full summary rebuild: it expires approvals past their
review date, takes in new findings for app and everywhere scopes, and records findings that came back or cleared.
`notify_requester` never undoes a decision when the email fails.

**Expert notes:** Imports clear `disposition` when a finding is reopened, so a fixed-then-returned finding counts
again. Evidence downloads are checked against `scoped` and served with `nosniff` and a restrictive CSP.

#### `jobs.py` and `run_worker.py`: background work

**In plain words:** A to-do list in the database, and a worker that does one item at a time.

**For developers:** `claim` uses `SELECT ... FOR UPDATE SKIP LOCKED`. `recover` retries interrupted jobs once.
`daily_maintenance` refreshes totals on a new UTC day.

#### `archive.py`: retention

**In plain words:** Shrinks old fixed alerts to a compact record to save space.

**For developers:** Clears `context_id`, sets `archived_at`, and deletes context rows nobody uses.

#### `views.py`, `forms.py`, `urls.py`, `templatetags/`

**In plain words:** The page handlers, the forms, the address list, and small display helpers.

**For developers:** Views should stay thin and call service modules. Use the permission decorators on every new view.

#### `tests.py` and `sample_data.py`

**In plain words:** Automatic checks that Herald still works, and a generator for realistic fake data.

**For developers:** Tests need PostgreSQL. Background jobs run inline during tests. Run them with:

```bash
docker compose run --rm --entrypoint "" web python manage.py test --noinput
```

### 5.7 `templates`: what users see

| Folder | Pages |
|---|---|
| `templates/base.html` | Shared navigation and styling |
| `templates/accounts/` | Sign-in and password pages |
| `templates/vulns/` | Dashboard, applications, accounts, contacts, notifications, resolver teams, and false positives |
| `templates/imports/` | Upload and draft review |
| `templates/settings/` | General, users, roles, email, and routing rules, with the shared save bar |
| `templates/emails/` | HTML and text notification emails |

**For developers:** Files starting with `_` are reusable fragments. Never use `|safe` on stored data, and validate any
value placed inside `href`.

### 5.8 Database migrations

| Migration | What changed |
|---|---|
| `0001` | First version of the tables |
| `0002` | Ownership moved to cloud accounts |
| `0003` | Support-first follow-ups |
| `0004` to `0006` | Scale rebuild: split tables, summaries, jobs, and unlogged staging |
| `0007` | Contact imports |
| `0008` | Stores each uploaded file's chosen date order |
| `0009` | Adds a `module` (containers or servers) to follow-ups and notifications, with a database default |
| `servers.0001` | Creates the Servers module's tables |
| `0010` | Bulk-send batches (`SendBatch`, `SendItem`) and the `attachment` column on notifications, with a database default |
| `0011` | New batch and row statuses: **paused** and **cancelled** |
| `core.0004` | The **Emails per minute** setting, with a database default of 20 |
| `0012` | The `source` of a send batch (bulk, single, escalation) and the follow-up of an escalation |
| `0013`, `servers.0002` | Resolver teams, hand-over history, `resolver_team` and `team_locked` on findings, and teams on follow-ups and notifications |
| `0014`, `servers.0003` | `handed_over` on the summary tables (**no database default**: see L12) |
| `core.0005` | The **Show handed-over vulnerabilities to application teams** setting |
| `0015`, `servers.0004` | False positive and risk acceptance tables, evidence, and `disposition` on findings |
| `0016`, `servers.0005` | Routing rules, `routing_rule` on findings, and `rule_name` on the history; marks existing hand-overs as placed by hand |

**Expert notes:** `0005` rewrites the alert table with raw SQL and needs PostgreSQL. Back up first and test on a copy
before running a large migration.

---

## 6. Testing and code quality

### Test results

| Measure | Result |
|---|---|
| Automated tests | **239 passing** at `69f2cdd`, **243** at `db88440` |
| Growth | 110 at the first review, 146 with servers (`dddf36c`), 169 at `7201b49`, then resolver teams (`test_teams.py`, 33), routing rules (`test_routing.py`, 18) and false positives (`test_dispositions.py`, 13) |
| Code covered | **79%** of 3,274 statements at the first review; not re-measured since |
| Best covered | `archive`, `summaries` 100%, `models` 98%, `contacts` 96%, `lifecycle`, `notify` 94%, `parsing` 88% |
| Least covered | `run_worker`, `bootstrap`, `core/email` 0%, `core/crypto` 42%, `accounts/views` 48%, `jobs` 57% |

**In plain words:** The most business-critical rules are well tested. The parts that keep Herald running, such as the
worker and email setup, are tested mainly by hand.

### Recommended quality improvements

- Add a regression test whenever a finding is fixed, as was done for Phase 1.
- Run tests automatically on each change with GitHub Actions.
- Add `ruff` for code checks, plus dependency and secret scanning.
- Add a regular restore test.
- Keep a repeatable 6 million alert benchmark, and run it before releases that touch imports or indexes.

---

## 7. Recommended roadmap

```mermaid
flowchart LR
    A[Phase 1<br/>Safe to use<br/>Done] --> B[Phase 2<br/>Harden<br/>2 to 3 weeks]
    B --> C[Phase 3<br/>Operate<br/>2 weeks]
    C --> D[Phase 4<br/>Grow]
```

| Phase | Work | Items |
|---|---|---|
| **1. Safe to use (done)** | Upgraded components, fixed script injection, blocked bad IDs, fixed dates, repaired stuck drafts, secured settings | S1, S2, S3, S5, S6, A1, A2, D2 |
| **Now** | Make the repository private with a deploy key | S7 |
| **2. Harden** | Upload scopes, app-level upload limits, login limits, safe exports, local assets, CSP, exception parsing | D1, D6, S4, D3, D4, S8 to S12 |
| **3. Operate** | Health checks, monitoring, automated off-server backups, audit log, CI | O1 to O4, L1 to L12 |
| **4. Grow** | SSO and MFA, ETL service, high availability | S13, future features |

Effort estimates assume one developer who knows Django and has a test environment.

---

## 8. How this review was done

- Read the application source, including all security-relevant code and templates.
- Ran the full test suite and measured coverage.
- Reproduced findings on temporary copies with fake data, then deleted them.
- Ran `manage.py check --deploy`.
- Checked pinned Python packages against the public OSV vulnerability database.
- Installed Herald from scratch on clean Ubuntu 24.04, behind real Nginx with HTTPS.
- After the Phase 1 fixes, re-ran the original reproductions and tested an upgrade from `a67f567` with all data kept.

### What this review didn't cover

- A professional penetration test.
- Your real production data, network, identity provider, or SMTP relay.
- Performance on your real server. Benchmarks used fake data on a laptop limited to 1 CPU and about 2 GB.
- A line-by-line audit of third-party packages.
- Legal or compliance requirements for your organization.

Treat this as a thorough engineering review rather than a security certification.

---

## 9. Features added since the first review

These were built after the first review and checked for version 2.0 of this handbook. They reuse the reviewed
foundations: the same permission decorators, App ID scoping, CSV-injection protection on downloads, redirect checks,
and http(s)-only links. Their findings are counted in [Number of findings](#number-of-findings).

| Commit | Feature | Notes from the review |
|---|---|---|
| `dddf36c` | [Servers module](09-servers.md) | Partial MFS12 uploads ([D6](#finding-d6)), no retention for servers (L10), logged draft tables (L11) |
| `29243a6`, `c3c1b92` | Applications tabs, Cloud Accounts menu; search and paging on application pages | Both tabs read summary tables, so the page stays fast at 50,000 servers. `paginate()` takes a prefix so each list keeps its own paging |
| `0709832`, `b393611`, `7201b49` | Bulk sends as batches; pause, cancel, retry, emails per minute; queued single sends and escalations | Fixed [A3](#finding-a3) and [A4](#finding-a4): results are saved per row, a cut-off row is marked **check** rather than re-sent, and nothing is locked while an email is sent. Also fixed form hints being rendered as raw HTML |
| `2fbb8cf` | Resolver teams; settings pages redesigned | Team visibility follows team emails like application contacts. Hand-overs are recorded per finding. Rolling back needs the backup (L12) |
| `57b705e` | False positives and risk acceptances | Separation of duties is enforced on the server. Evidence is type- and size-checked, access-checked on download, and served with `nosniff` and CSP. Approvals expire by themselves |
| `d930909`, `7cb5169` | Routing rules; teams page redesign | Rules never override a person's choice (`team_locked`). Rules run after every import and daily; after an account assignment only from `db88440` (L13) |
| `63875c2` | Applications list fix | The list crashed when a resolver team had an open follow-up, because that follow-up has no application |
| `db88440` | Routing after account assignment | Fixed L13. Also stops a second `route` job being queued while one is waiting |

**Things to watch as these features grow:**

- **Approvals depend on the daily refresh.** Expiry, new matches and reminders run in the full summary rebuild, so a
  stopped worker also stops approvals expiring. The [daily health check](04-operations.md#43-daily-health-check) covers the worker.
- **Evidence is in the database.** It's simple and backed up with everything else, but makes backups bigger.
- **Rule order matters.** The first matching rule wins, so a broad rule placed early takes findings from narrower
  ones below it. The editor's preview shows this before saving.
