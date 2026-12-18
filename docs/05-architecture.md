# 5. Architecture

This document explains how Herald is designed and why. Each section starts in plain language, then adds technical
detail. The diagrams render on GitHub and in the PDF.

## 5.1 The big picture

Herald has four running parts:

- **Nginx** is the front door. It handles HTTPS and limits upload sizes.
- **Web** builds the pages people see.
- **Worker** does long jobs in the background.
- **Database** stores everything.

> **Restaurant analogy.** Nginx is the host at the door. Web is the waiter who takes orders and brings food quickly.
> Worker is the kitchen, doing slow preparation out of sight. The database is the pantry and the recipe book.

```mermaid
flowchart TB
    U[Users in a browser] -->|HTTPS 443| N[Nginx on the server]
    B[jsDelivr CDN] -.->|Bootstrap styling| U

    subgraph Server[Herald server]
        N -->|127.0.0.1:8000| W

        subgraph Docker[Docker Compose]
            W[Web: Django and Gunicorn<br/>2 workers, 4 threads]
            K[Worker: run_worker<br/>one job at a time]
            D[(PostgreSQL 16)]
            V[/uploads volume/]
            P[/pgdata volume/]

            W -->|Reads and writes| D
            K -->|Reads and writes| D
            W -->|Saves upload| V
            K -->|Reads upload| V
            D --- P
        end
    end

    W -->|SMTP| M[Company mail relay]
    K -->|SMTP| M
    M --> E[Team and owner inboxes]
```

## 5.2 Containers

| Service | Image | Purpose | Memory | Published port |
|---|---|---|---|---|
| `db` | `postgres:16-alpine` | Stores all data | 1 GB | None |
| `web` | Built from `Dockerfile` | Serves pages and runs migrations at startup | 384 MB | `HERALD_PORT` to 8000 |
| `worker` | Same image as web | Runs background jobs | 384 MB | None |
| `mailpit` | `axllent/mailpit:v1.21` | **Development only.** Catches emails instead of sending them | None | 8025 |

**Don't run `mailpit` in production.** Its page has no password, so anyone who can reach it can read every email,
including password reset links. Start production with `docker compose up -d db web worker`.

### Startup sequence

```mermaid
sequenceDiagram
    participant C as Docker Compose
    participant DB as PostgreSQL
    participant W as Web
    participant K as Worker
    C->>DB: Start
    DB-->>C: Healthy
    C->>W: Start
    C->>K: Start
    W->>DB: Wait until reachable
    W->>DB: Apply migrations
    W->>DB: Create roles, settings, first Superadmin
    W->>W: Start Gunicorn
    K->>DB: Wait until migrations are current
    K->>DB: Recover interrupted jobs
    K->>K: Poll for work
```

Only `web` runs migrations (`HERALD_RUN_MIGRATIONS=1`). The worker waits for them, so the two never race.

### Persistent data

| Docker volume | Mount | Holds | Back up? |
|---|---|---|---|
| `herald_pgdata` | `/var/lib/postgresql/data` | The whole database | **Yes**, using `pg_dump` |
| `herald_uploads` | `/data/uploads` | Files waiting to be read, then deleted | No |

The `.env` file also needs backing up. It holds the secret key that decrypts the stored SMTP password.

## 5.3 Application structure

Herald is one Django project made of four apps.

```mermaid
flowchart LR
    H[herald<br/>Project settings and URLs]
    H --> A[accounts<br/>Users, roles, sign-in]
    H --> C[core<br/>Settings, email, encryption]
    H --> V[vulns<br/>Alerts, apps, imports, notifications]
    H --> S[servers<br/>Server vulnerabilities and CMDB]
    V --> A
    V --> C
    C --> A
    S --> V
```

| Folder | Responsibility |
|---|---|
| `herald/` | Project settings, top-level URLs, and web server entry point |
| `accounts/` | Users, roles, permissions, password flows, and forced password change |
| `core/` | General and email settings, SMTP backend, and secret encryption |
| `vulns/` | Applications, contacts, notifications, container vulnerabilities, and the shared resolver teams, routing rules and false positives |
| `servers/` | Server vulnerabilities, the CMDB inventory, and server matching. See [9.9 How it is built](09-servers.md#99-how-it-is-built) |
| `templates/` | HTML pages and email layouts |

### Inside `vulns`

```mermaid
flowchart TB
    Views[views.py<br/>Handles each page]
    Views --> Queries[queries.py<br/>Filters, paging, totals]
    Views --> Lifecycle[lifecycle.py<br/>Import rules]
    Views --> Assignment[assignment.py<br/>Account to App ID]
    Views --> Followups[followups.py<br/>Follow-up rules]
    Views --> Contacts[contacts.py<br/>Bulk contacts]
    Views --> Jobs[jobs.py<br/>Queue]
    Lifecycle --> Parsing[parsing.py<br/>Reads CSV and Excel]
    Parsing --> Columns[columns.py<br/>46 column definitions]
    Followups --> Notify[notify.py<br/>Builds and sends emails]
    Jobs --> Lifecycle
    Jobs --> Summaries[summaries.py<br/>Prepared totals]
    Jobs --> Archive[archive.py<br/>Retention]
    Jobs --> Followups
    Worker[run_worker command] --> Jobs
    Queries --> Models[models.py<br/>Database tables]
    Lifecycle --> Models
    Summaries --> Models
```

The files added for resolver teams and false positives serve **both modules**. Each function takes a `module`
argument (`containers` or `servers`) and works on `Vulnerability` or `ServerFinding` accordingly.

| File | Responsibility |
|---|---|
| `teams.py` | Which teams a user sees (`scoped_teams`), handing findings over and back (`assign`, at most 500 per action), freeing them for the rules (`follow_rules`), releasing a deleted team's findings, and the team email (`send_team_notification`) |
| `team_views.py` | Resolver team pages, the reassign action, and team sends |
| `routing.py` | Rule conditions per module (`RoutingRule.FIELDS`), matching, the editor preview, `apply` and the `route` job |
| `routing_views.py` | Routing rule pages |
| `dispositions.py` | False positive and risk acceptance requests: create, approve, reject, renew, revoke, `sync`, reminders and emails |
| `disposition_views.py` | The **False positives** pages, evidence downloads and the export |
| `batches.py` | Queued sends: bulk, single and escalation batches, the throttle, and the summary email |

### How a page request works

```mermaid
sequenceDiagram
    participant B as Browser
    participant N as Nginx
    participant G as Gunicorn
    participant M as Django middleware
    participant V as View
    participant DB as PostgreSQL
    participant T as Template

    B->>N: GET /applications/
    N->>G: Forward request
    G->>M: Check session, CSRF, forced password change
    M->>V: Call app_list
    V->>V: Check role and visible App IDs
    V->>DB: Read prepared totals
    DB-->>V: Rows
    V->>T: Render HTML
    T-->>B: Finished page
```

## 5.4 Data model

### Main tables

```mermaid
erDiagram
    USER }o--o| ROLE : has
    APPLICATION ||--o{ CLOUD_ACCOUNT : "assigned to"
    CLOUD_ACCOUNT ||--o{ ASSET : contains
    CLOUD_ACCOUNT ||--o{ VULNERABILITY : contains
    CLOUD_ACCOUNT ||--o{ ACCOUNT_ASSIGNMENT : "history"
    ASSET ||--o{ VULNERABILITY : has
    CVE_RECORD ||--o{ VULNERABILITY : describes
    PACKAGE_RECORD ||--o{ VULNERABILITY : "found in"
    ALERT_CONTEXT ||--o{ VULNERABILITY : "runs in"
    APPLICATION ||--o{ FOLLOW_UP : has
    FOLLOW_UP ||--o{ FOLLOW_UP_EVENT : records
    FOLLOW_UP ||--o{ NOTIFICATION : sends
    APPLICATION ||--o{ NOTIFICATION : receives
    IMPORT_RUN ||--o{ IMPORT_FILE : contains
    IMPORT_RUN ||--o{ STAGED_ALERT : holds
    IMPORT_FILE ||--o{ REJECTED_ROW : reports
    CONTACT_IMPORT ||--o{ CONTACT_IMPORT_ROW : contains

    APPLICATION {
        string app_id UK
        string support_team
        text support_emails
        string owner_email
        text extra_emails
    }
    CLOUD_ACCOUNT {
        string account_id UK
        string account_name
        string provider
        bigint open_count
        bigint untagged_open
    }
    VULNERABILITY {
        string alert_id UK
        string app_id
        string owner_app_id
        string severity
        string status
        datetime slo_date
        datetime last_scan
        uuid fingerprint
    }
    ASSET {
        string asset_id
        datetime last_scan
    }
```

### Why the alert data is split into several tables

A scanner export repeats the same text millions of times. If 200,000 alerts mention the same CVE description, storing it
200,000 times wastes storage. Herald stores each repeated value **once** and points to it.

| Table | Stores | Shared by |
|---|---|---|
| `CveRecord` | CVE ID, description, link | Every alert with that CVE |
| `PackageRecord` | Package, versions, path, layer | Every alert with the same package details |
| `AlertContext` | Image, cluster, namespace, OS, business fields | Alerts from the same workload |
| `Asset` | Asset ID and newest scan | Alerts on the same asset |
| `Vulnerability` | Only what is specific to the alert | One row per Alert ID |

In the benchmark, this and the other changes reduced the database from **16 GB to about 6 GB** at 6 million alerts.

### Who owns an alert?

`owner_app_id` is stored on each alert, so pages can filter by owner instantly.

```mermaid
flowchart TD
    A[Alert] --> B{Has its own App ID?}
    B -->|Yes| C[Owner = alert's App ID]
    B -->|No| D{Is its cloud account assigned?}
    D -->|Yes| E[Owner = account's App ID]
    D -->|No| F[Unassigned]
```

**An alert's own App ID always wins.** Assigning an account only affects its untagged alerts.

### Accounts assigned by a Salus import

`apps/findings/salus.py` assigns an account when an import is applied, if the account has no App ID **and no
`assigned_at`**, all its open alerts with an App ID agree on one (`agreed_app_ids`, capitals ignored), and there are at
least `SiteSettings.auto_assign_min_alerts` of them (default 3). `SiteSettings.auto_assign_accounts` (default on) turns it
off.

- **Never overwrite, never undo a person.** `assigned_at` is set by every assignment and every clearing, so an account
  someone cleared (or whose App ID was deleted) is told apart from one that never had an App ID, with no extra state.
- **Open alerts only.** Remediated alerts show past ownership. Counting them would block accounts that changed hands for
  good, so only alerts open once the file is applied count: the file's rows, plus Herald's open findings the file
  neither lists nor closes.
- **The preview and apply use the same rule.** The preview works out that set from the staged rows
  (`_plan_auto_assign`); apply runs after the findings are written and reads them from the database
  (`_apply_auto_assign`), with the settings read again. An account assigned by hand between preview and apply is left
  alone.
- **One code path with manual assignment.** `auto_assign_cloud_account` and `assign_cloud_account` share
  `_set_account_application`, which moves the untagged findings, queues the dashboard refresh, routing and disposition
  sync, writes the `cloud_account.assigned` audit entry and sends the `ownership.changed` webhook. An import sets
  `assigned_import` instead of `assigned_by`, and the audit entry's actor is **Salus import N** with `import_id` and
  `alerts` in its details. Any later manual change clears `assigned_import`.

### Resolver teams and false positives

These tables serve both modules. `SERVER_FINDING` has the same links as `VULNERABILITY`.

```mermaid
erDiagram
    RESOLVER_TEAM ||--o{ VULNERABILITY : handles
    RESOLVER_TEAM ||--o{ ROUTING_RULE : "receives from"
    ROUTING_RULE ||--o{ VULNERABILITY : placed
    RESOLVER_TEAM ||--o{ FOLLOW_UP : has
    DISPOSITION }o--o{ VULNERABILITY : covers
    DISPOSITION ||--o{ DISPOSITION_EVIDENCE : has
    DISPOSITION ||--o{ DISPOSITION_EVENT : records

    RESOLVER_TEAM {
        string name UK
        text support_emails
        string owner_email
    }
    ROUTING_RULE {
        string module
        json conditions
        int position
        bool enabled
    }
    VULNERABILITY {
        bigint resolver_team FK
        bigint routing_rule FK
        bool team_locked
        bigint disposition FK
    }
    DISPOSITION {
        string kind
        string status
        string scope
        date review_by
    }
```

`TEAM_ASSIGNMENT` (not drawn) keeps every change of team for a finding, by module and finding id.

### Who handles an alert?

Ownership (the App ID) and who **handles** an alert are separate. `resolver_team` is empty while the application team
handles it.

| Column | Meaning |
|---|---|
| `resolver_team` | The resolver team handling it, or empty |
| `routing_rule` | The rule that placed it there; empty when a person did |
| `team_locked` | A person chose who handles it, so routing rules skip it |
| `disposition` | The approved false positive or risk acceptance it's under; such alerts aren't counted |

Imports never change these columns, except that a reopened alert loses its `disposition`. Every change of team is
written to `TeamAssignment`, with the person or `rule_name`, for the **Handled by** history. The `ServerFinding`
table has the same four columns.

A false positive request lists the findings it covers (`Disposition.vulns` or `server_findings`). When approved,
`dispositions.apply` sets `disposition` on those that are open. Its `scope` decides what else it covers:
`findings` (just those), `app` (the same QID or CVE anywhere in that application), or `everywhere` (that QID or CVE in
every application, for Administrators only). Evidence files are stored in `DispositionEvidence.data` as bytes, and
each step is a `DispositionEvent`.

### Application contacts decide access

For the **User** role, access comes from contact fields. If their email is in Team Email, Owner Email, or Additional
Emails for an application, they can view that application. **Editing contacts therefore also changes who can see data.**

Resolver teams work the same way: a User sees the teams whose emails include theirs (`teams.scoped_teams`), and the
vulnerabilities those teams handle, in any application. When **Show handed-over vulnerabilities to application teams**
is off (`AppSettings.show_handed_over`), a User doesn't see the vulnerabilities of their applications that other
teams handle (`teams.hides_handed_over`). Roles that see every App ID always see everything.

## 5.5 Import pipeline

An import has three stages: **stage**, **preview**, and **finalize**. Live alerts change only in the last stage.

```mermaid
flowchart TD
    A[Admin uploads a file] --> B[Web saves it to uploads volume]
    B --> C[Queue a parse job]
    C --> D[Worker streams 5,000 rows at a time]
    D --> E{Row valid?}
    E -->|No| F[Rejected row with reason]
    E -->|Yes| G[Store shared CVE, package, context]
    G --> H[Bulk copy to staging table]
    H --> I[Newest Last Scan wins per Alert ID]
    I --> J[Delete uploaded file]
    F --> J
    J --> K{More files queued?}
    K -->|Yes| D
    K -->|No| L[Build preview plan]
    L --> M[Admin reviews]
    M -->|Discard| N[Clear staging. Nothing changed]
    M -->|Finalize| O{Safety checks pass?}
    O -->|No| M
    O -->|Yes| P[One database transaction updates live data]
    P --> Q[Rebuild summaries]
```

### Why it stays fast and small

- **Streaming:** files are read a little at a time rather than loaded into memory.
- **PostgreSQL `COPY`:** rows enter the database in bulk, far faster than one at a time.
- **Unlogged staging table:** temporary rows skip crash logging, which saves disk writes.
- **Set-based SQL:** the database applies one instruction to millions of rows.
- **Fingerprints:** an unchanged alert isn't rewritten. Its asset records the newer scan.

### How dates are read

Dates decide which scan is newer, so Herald doesn't guess.

| Value | How it's read |
|---|---|
| Excel date cell, or ISO such as `2026-05-11` | Exactly as written |
| `25/05/2026` | Can only be day first, so it sets the file's order |
| `05/25/2026` | Can only be month first, so it sets the file's order |
| `11/05/2026` | Uses the order the file establishes. A row that contradicts that order is rejected |
| Every date in the file could be either | **The file is refused** until someone chooses **Date order** |

### Safety checks at finalize

Each check applies when the import would mark alerts as remediated.

| Check | Protects against |
|---|---|
| Unique alert count must match the Power BI total, or the admin gives a reason | Missing batches |
| If over **20%** of open alerts would close, the admin must type `REMEDIATE` | A badly incomplete upload |
| A failed file, or a row with no account and asset, blocks all remediation | Hidden data loss |
| A rejected row blocks remediation on its account or asset | Treating an unreadable row as "fixed" |
| **Apply new and changed alerts, but mark nothing remediated** option | Partial uploads |

> **Known gap:** these checks can't detect a *filtered* export whose total matches. See
> [finding D1](07-code-review.md#finding-d1).

## 5.6 Alert lifecycle

```mermaid
stateDiagram-v2
    [*] --> Open: First seen
    Open --> Open: Seen again
    Open --> NotSeen: Asset not scanned for 90 days
    NotSeen --> Open: Asset scanned again
    Open --> Remediated: Newer asset scan without this alert
    NotSeen --> Remediated: Newer asset scan without this alert
    Remediated --> Reopened: Seen in a scan after the fix
    Reopened --> Remediated: Newer asset scan without this alert
    Reopened --> NotSeen: Asset not scanned for 90 days
    Remediated --> Archived: Past retention
    Archived --> Reopened: Seen again
```

In the database, `status` holds only `open` or `remediated`. **Reopened** and **Not seen** are open alerts with extra
conditions, and **Archived** is a remediated alert with `archived_at` set.

### The remediation rule

An open alert is marked **Remediated** only when all of these are true:

1. The upload contains the **same Account ID and Asset ID**.
2. That asset has a **Last Scan newer** than Herald has stored for both the asset and the alert.
3. The upload **doesn't contain** this Alert ID.
4. No rejected row or failed file puts the asset in doubt.

```mermaid
flowchart TD
    A[Open alert not in this upload] --> B{Is its asset in this upload?}
    B -->|No| C[Stay open. Asset may not have been exported]
    B -->|Yes| D{Is the asset's scan newer?}
    D -->|No| E[Stay open]
    D -->|Yes| F{Any rejected row or failed file for it?}
    F -->|Yes| G[Stay open, protected]
    F -->|No| H[Mark Remediated]
```

**Example.** Asset `web-01` has alerts A, B, and C from a 1 October scan. A new upload has `web-01` scanned on 8 October
with A and C only. Herald marks **B remediated**. If `web-01` isn't in the upload at all, nothing changes.

## 5.7 Prepared totals

Counting 6 million rows on every page load took **48 seconds** in the first benchmark. Herald now counts once, stores
the answer in `AlertSummary`, and pages read the small table instead. The dashboard dropped to **0.25 seconds**.

```mermaid
flowchart LR
    A[Import finalized] --> R[Rebuild summaries]
    B[Account assigned, by hand or by an import] --> R
    C[New UTC day] --> R
    D[Retention run] --> R
    T[Hand-over or decision] --> R
    R --> S[(AlertSummary)]
    S --> E[Dashboard]
    S --> F[Applications]
    S --> G[Cloud Accounts]
```

`AlertSummary` has one row per combination of owner, account, provider, environment, severity, exception, status and
`handed_over`. `status` is `open`, `remediated`, or the kind of an approved disposition, so approved findings are
kept apart from the counted ones. `handed_over` separates the vulnerabilities another team handles, so an
application's page can show them apart, and so they can be hidden from application teams. The rebuild runs in one
transaction, so users keep seeing the old numbers until the new ones are ready.

A full rebuild (`summaries.refresh()` with no account list, and the server equivalent) first runs, in order:

1. `routing.apply`: the routing rules place new and changed findings.
2. `dispositions.sync`: approvals past their review date expire, app and everywhere approvals take in new matching
   findings, and approved findings that were fixed or came back are recorded.
3. The counting itself.

A hand-over or a decision rebuilds only the affected module's totals (for containers, only the affected accounts when
known).

"Counted" everywhere means `status = open` and no `disposition` (`COUNTED` in the code).

### Paging through millions of rows

Normal "page 5,000" paging makes the database walk past every earlier row. Herald uses **keyset paging**: it remembers
the last row shown and asks for the next rows after it. Page 1 and page 100,000 cost about the same.

- Sort order: `status`, `severity_rank`, `slo_sort`, `id`.
- Matching indexes: `vuln_owner_browse` and `vuln_account_browse`.
- Broad text searches stop after **10 seconds** instead of tying up the database.

## 5.8 Background jobs

The queue is a normal database table (`vulns_job`), so Herald needs no separate queue product such as Redis.

```mermaid
stateDiagram-v2
    [*] --> queued: Web creates job
    queued --> running: Worker claims it
    running --> done: Success
    running --> failed: Error
    running --> queued: Worker restarted (first time)
    running --> failed: Worker restarted (second time)
```

When a `parse` job fails this way, its file is marked **Failed** too, so the draft can still be discarded. A failed file
keeps none of its rows and blocks remediation for that whole import.

| Job | Created by | What it does |
|---|---|---|
| `parse` | File upload | Reads one file into staging |
| `plan` | All files read | Builds the import preview |
| `finalize` | Finalize button | Applies the import and rebuilds summaries |
| `assign` | Assignment of more than 20,000 alerts | Moves alerts to their new owner |
| `summaries` | Daily maintenance or settings change | Rebuilds totals |
| `send_batch` | Bulk send from the Applications page | Sends a batch's waiting rows for up to 60 seconds, at most **Emails per minute**, then queues itself again behind other jobs |
| `notify` | Bulk sends queued before batches existed | Emails many applications in one go. Kept only for jobs queued before an update |
| `archive` | Button or nightly maintenance | Applies retention |
| `server_parse`, `server_plan`, `server_final` | Server uploads and finalize | The same three steps for MFS12 and Qualys files |
| `cmdb_read`, `cmdb_apply` | CMDB upload and **Apply** | Reads the CMDB file into a preview, then saves it |
| `route` | Saving, turning on or off, reordering or deleting a routing rule, deleting a team with rules, and assigning a cloud account when a container rule has an App ID condition | Applies the module's rules (`routing.apply_and_refresh`), then rebuilds its totals |

The `summaries` and `archive` jobs also rebuild the server counts and send the false positive review-date reminders
(`dispositions.send_reminders`). A `route` job isn't added while one for that module is still waiting, because it
reads the rules when it starts; a running one doesn't count (from `db88440`). The rules page shows **Rules are
running** while one is waiting or running.

A bulk send is a `SendBatch` with one `SendItem` per application (`vulns/batches.py`). The worker claims the next
waiting row, sends that application's email, and saves the result on the row before moving on. If the worker stops,
a row left in **sending** is matched to its `Notification` if one was saved after it started; otherwise it becomes
**check** and is never re-sent automatically, because Herald can't know whether the mail server accepted it. If a
batch job fails twice, the row it was on becomes **check** and a new job continues with the rest.

Each slice opens one mail server connection and reuses it for every email, reopening it only after a failure. A
`Throttle` wraps the connection so emails are spaced by 60 ÷ **Emails per minute** seconds at the moment each goes to
the mail server; skipped rows send nothing and don't wait. Every slice handles at least one row, so a batch always
moves forward. Before each row the worker re-reads the batch, so **Pause** and **Cancel remaining** take effect after
the email in progress. A batch is never queued twice: actions only add a job when none is waiting or running for it.

`notify_support` locks the application twice, briefly: once to choose the recipients, and once to record the result
and open or update the follow-up. The email is built and sent in between with nothing locked. If another send opened
a follow-up meanwhile, the result is recorded as a reminder on it. `escalate` works the same way, with
`check_escalation` doing the checks.

Sends from an application's page are batches too. A batch's `source` is `bulk`, `single` (one application's
**Send to support** or **Send reminder**) or `escalation` (with its `follow_up`). The view checks the application
first (`check_single`, `check_escalation`) so the page can refuse at once, then queues the batch of one and returns.
The application's page polls `/applications/<app_id>/sends/` while one of its emails is waiting, and reloads once
it's done. The throttle's last-send time is shared by every batch, because one worker process sends them all, so a
single send between two slices of a bulk send still keeps to the limit.

When a bulk batch finishes with failed or **check** rows, `email_summary` emails whoever started it. A failure to send
that summary is only logged, because the batch page shows the same counts. A context processor adds the running (or
paused) bulk batch to every page for the top-bar badge.

**Run exactly one worker.** When a worker starts, it treats every `running` job as interrupted. A second worker would
restart jobs that are still in progress.

## 5.9 Notifications and follow-ups

```mermaid
stateDiagram-v2
    [*] --> Waiting: Sent to team
    Waiting --> Waiting: Reminder (doesn't reset the overdue clock)
    Waiting --> Responded: Response recorded
    Responded --> Waiting: New reminder
    Waiting --> Escalated: Escalate to owner
    Responded --> Escalated: Escalate, reason required
    Escalated --> Escalated: Reminder to owner
    Escalated --> Responded: Response recorded
    Waiting --> Closed
    Responded --> Closed
    Escalated --> Closed
    Closed --> [*]
```

| Situation | To | Copied |
|---|---|---|
| First notification | Team emails | Additional emails |
| Reminder | Team emails | Additional emails |
| Escalation | Owner email | Team and additional emails |
| Reminder after escalation | Owner email | Team and additional emails |

Resolver teams have the same contacts (team emails, escalation contact, additional emails), and their emails follow
the same table. A team's follow-up has `team` set and no `application`; it covers only what that team handles.
An application's email leaves out the findings other teams handle and approved findings, and lists the handed-over
ones in a **Handled by other teams** section.

False positive emails are separate and automatic: `notify_requester` emails the requester when their request is
approved, rejected or revoked, and once 14 days before its review date. A failed email never undoes the decision.

### How an email is built

```mermaid
flowchart TD
    A[Find open alerts] --> B[Top 10 by severity and SLO in the email]
    A --> C[Write all alerts to a CSV]
    C --> D{Under attachment limit?}
    D -->|Yes| E[Attach CSV]
    D -->|No| F[Zip it]
    F --> G{Under limit?}
    G -->|Yes| H[Attach ZIP]
    G -->|No| I[Link to download after sign-in]
    B --> J[Send through SMTP]
    E --> J
    H --> J
    I --> J
    J --> K{Sent?}
    K -->|Yes| L[Log it and update the follow-up]
    K -->|No| M[Log failure. Follow-up doesn't change]
```

An application, or a resolver team, can have **only one open follow-up** per module. Database rules enforce this.

<a id="10-security-design"></a>

## 5.10 Security design

### Protections in place

| Area | Protection |
|---|---|
| Passwords | Stored as salted PBKDF2 hashes, never in readable form |
| First sign-in | Temporary passwords must be changed |
| Forgot password | The page never reveals whether an account exists, and links expire in 24 hours |
| Permissions | Checked on the server for every protected page |
| Data scoping | The User role sees only App IDs and resolver teams tied to their email |
| Approvals | Nobody approves their own false positive request (`can_decide`), checked on the server |
| Evidence files | Only listed file types, up to 10 MB each and 5 per request; downloads check access to the request, send only images inline, and add `nosniff` and a strict `Content-Security-Policy` |
| Forms | CSRF tokens on every state-changing request |
| Clickjacking | Pages can't be embedded in frames |
| Page output | Django escapes values by default, and scanner links are limited to `http` and `https` |
| Redirects | Return addresses are limited to Herald itself |
| HTTPS | Secure cookies, HSTS, and HTTP redirects, controlled from `.env` |
| Secrets | Herald refuses to start with a missing or published secret key |
| SQL | Values are passed as parameters, not joined into queries |
| SMTP password | Encrypted at rest with Fernet |
| Container | The app runs as a non-root user |
| Database | Not published outside Docker |

The review found gaps too. See the [security findings](07-code-review.md#2-what-to-fix-first).

### Trust boundaries

```mermaid
flowchart LR
    I[Internet or corporate network] -->|Untrusted| N[Nginx]
    N -->|Authenticated sessions| A[Herald]
    S[Scanner and Power BI data] -->|Semi-trusted, must be validated| A
    A -->|Trusted network| D[(Database)]
    A -->|Sends data out| M[Mail relay]
```

Uploaded scan data must be treated as **untrusted input**, even when an administrator uploads it, because its values
come from another system and are shown to every user.

## 5.11 Why these technologies

| Decision | Why | Trade-off |
|---|---|---|
| **Django** | Mature sign-in, forms, migrations, and security defaults | Regular upgrades are required |
| **PostgreSQL** | Handles millions of rows, `COPY`, partial indexes, and locking | Herald can't run on SQLite |
| **Server-rendered pages** | Few moving parts, easy to maintain | Less app-like interactivity |
| **Database job queue** | No Redis or Celery to run | One worker, so jobs run one at a time |
| **Prepared summaries** | Instant pages | Numbers refresh after events rather than continuously |
| **Raw SQL for imports** | Needed for speed at this scale | Harder to read than Django queries |
| **Docker Compose** | Simple install on one server | No automatic failover |
| **Manual uploads** | Works with today's Power BI process | Depends on people exporting complete data |

## 5.12 Limits and future direction

| Limit today | Possible next step |
|---|---|
| One server, no failover | Managed PostgreSQL and two web servers |
| Manual Power BI export | A separate ETL service, as discussed for the future |
| One worker | Per-job locking, then several workers |
| No SSO or MFA | SAML or OIDC through your identity provider |
| Containers and servers only | Add more modules the same way as [Servers](09-servers.md) |
| Evidence stored in the database | Object storage, if requests grow large |
| No built-in monitoring | Health endpoint and alerting |
