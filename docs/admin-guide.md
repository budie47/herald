# Administrator guide

Running Herald for your organisation: users, data imports, ownership, emails and follow-ups, resolver teams, false
positives and settings. It is for Administrators and Superadmins; Operation staff will find the ownership sections
useful. Installing and hosting Herald is in [Installation](installation.md) and [Operations](operations.md); the ideas
behind all this are in [How Herald works](concepts.md); exhaustive columns and settings are in
[Technical reference](reference.md). Return to the [Documentation hub](README.md).

## First steps on a new Herald

1. Sign in as the first Superadmin (`SUPERADMIN_EMAIL` from `.env`) and choose a new password.
2. **Settings > Email**: enter the SMTP server and sender, save, and **Send a test email**.
3. **Settings > Findings policy**: check the server SLO days, Not seen and follow-up overdue days.
4. **Settings > Users**: add the people who will use Herald and give them roles.
5. **Imports**: upload CMDB first, then Qualys (its hosts are matched to CMDB servers), then Salus.
6. Look at the **Cloud** and **Servers** menu badges and fix what reaches nobody (see
   [Keeping ownership up to date](#keeping-ownership-up-to-date)).
7. Make sure the applications that matter have a **Support team** contact, then send the first emails.

## Users and roles

**Settings > Users** (Superadmin) lists users with their role and status; search and filter by role or active.

- **Add a user**: email, name, role and a temporary password. They must choose their own at first sign-in.
- On a user's page: change the name, role or active status, **set a new temporary password**, or **send a password
  reset link**.
- Users are never deleted: deactivate them instead. You can't change your own role or deactivate yourself, and Herald
  always keeps at least one active Superadmin.
- With single sign-on, people sign in with the company account and Herald matches them by email. Roles are still given
  here. If `HERALD_OIDC_CREATE_USERS=1`, people without a Herald user get one with the User role.

**Settings > Roles** shows what each role can do. The roles are fixed: User, Operation, Administrator, Superadmin (see
[Roles](concepts.md#7-roles)). A User sees an application when their email is one of its contacts, so adding someone as
a contact is how you give them access to it.

## Imports

**Imports** takes a CSV (or `.txt`), `.xlsx` or `.xlsm` file of up to 200 MB. For Excel, the first worksheet is read.
The **Upload** links in the Cloud and Servers menus open this page with the right kind already chosen.

1. Choose the kind (**Salus**, **Qualys** or **CMDB**) and the file, then **Upload and preview**.
2. The worker reads the file in the background. The import's page shows progress, then a preview: rows that are
   **New**, **Reopened**, **Updated** (with each change), **Remediated**, **Rejected** (with the reason), **Older than
   Herald's** and **Unchanged**. **Download rejected rows with reasons (CSV)** gives you the rows to fix.
3. Nothing is live yet. **Apply** makes the changes; **Discard** removes the file.

Rules:

- One import of each kind can be open at a time. A yellow banner on every page reminds you of an import waiting to
  be reviewed.
- A preview made before another import of the same kind was applied is out of date and must be uploaded again.
- Headers are found anywhere in the first 50 rows and matched ignoring capitals, spaces and punctuation, so small
  differences in exports don't matter.
- Applying an import sends the webhook `import.applied` and recounts the dashboard, the routing rules and the false
  positives.

### CMDB servers

One row per server, matched by **name** (capitals ignored). Required column: `name` (or `Asset Name`, `hostname`).

| Herald field | Accepted columns |
|---|---|
| App ID | `u_id`, `AppID`, `App ID` |
| CI ID | `u_ci_global_id`, `ci_id` |
| FQDN, IP addresses | `fqdn`; `ip_address`, `IP Address` (several, separated by commas, semicolons or spaces) |
| Environment, class | `u_environment`, `Environment`; `sys_class_name`, `class` |
| OS and version | `os`; `os_version` |
| Status | `operational_status`; `install_status` |
| Other | `u_hosting_model`, `location`, `assignment_group` (`support_group`), `owned_by`, `managed_by`, `company` |

Every column of the file is also kept and shown on the server's page.

- CMDB's App ID always wins. A server CMDB gives no App ID can be given one in Herald, and keeps it until CMDB gives
  it one.
- App IDs new to Herald are registered, without contacts.
- A row with more than one App ID (`/`, `,`, `;` or a space) is rejected. The same name twice counts once when the rows
  are identical; when they differ, both are rejected.
- Servers missing from the file are left as they are, so a partial file is safe. CMDB's status marks retired servers.
- Qualys hosts not matched by hand are matched again.

### Salus cloud findings

One row per Salus alert, matched by **Alert ID**. Required columns: `Alert ID`, `Account ID` (or `Subscription ID`),
`Asset ID`, `Severity`, `CVE ID` (or `CVE`, `Vulnerability ID`) and `Last Scan` (or `Last Seen`).

Herald also reads, when present: account name and cloud provider, asset type, alert opened, SLO date, CVE description
and link, cluster, instance, registry, repository, image, package, current and recommended versions, package path,
layer ID and instruction, OS, OS version and end of life, environment, App ID, application name, service portfolio,
service area, data classification, CSB ID, CMS, function, participating firm, country, and the OMNI Technical and
Group contacts. The OMNI Technical contact fills the application's **Support team** when Herald has none of its own;
the OMNI Group contact is kept as a **Group contact**. OMNI Business, CMS and Financial contacts are ignored.

- New App IDs and cloud accounts are registered.
- Salus contacts fill an application's contacts until someone edits them in Herald. After that, the preview only
  lists the differences.
- See [The life of a finding](concepts.md#4-the-life-of-a-finding) for what closes and reopens findings.

### Qualys server findings

The **Asset Vuln Datalist** report. Its header row comes after a few report lines; Herald finds it. Required columns:
`QID`, `Severity`, `Last Detected` and `Asset Id` (or `Host ID`).

Herald also reads: title, type detected, first detected, protocol and port, status, asset name, IPv4 and IPv6,
solution, asset tags, disabled, ignored, QDS, published date, patch released, category, RTI, operating system, last
fixed, last reopened, times detected, threat, vuln patchable, asset critical score, TruRisk score, results, and the
MITRE ATT&CK tactic and technique.

- One finding per Qualys host and QID. Rows for the same QID on other ports are combined ("443/TCP, 3389/TCP").
- **CISA known exploited** comes from the RTI column.
- Report times are read in Herald's time zone (`HERALD_TIME_ZONE`).
- Each host is matched to a CMDB server (see [Who owns a finding](concepts.md#2-who-owns-a-finding)).

## Keeping ownership up to date

Findings that reach nobody are counted by the **Cloud** and **Servers** menu badges and the dashboard's "Reaching
nobody" tile. Operation staff and Administrators fix them:

| Problem | Where | Fix |
|---|---|---|
| Cloud account without an App ID, with findings that have none of their own | **Cloud > Accounts that need an App ID** | Open the account and give it an App ID. **Use it** applies the App ID its findings carry. Its unassigned findings follow |
| Qualys host not matched to a CMDB server | **Servers > Unmatched Qualys hosts** | Type the CMDB server's name and **Match**. Herald keeps the match |
| CMDB server without an App ID, with open findings | **Servers > Servers without an App ID** | Open the server and give it an App ID (or fix it in CMDB) |
| Application without a Support team | **Applications**, filter **No support team** | **Edit** the application and fill in **Support team email** |

**Applications** (Administrators): **Add application** adds one by hand; **Edit** changes its details and
**Delete application** removes it. Its servers, cloud accounts and findings stay, without an App ID, and API clients
see them as changed.

The **Add application** and **Edit** forms have three sections:

| Section | Fields |
|---|---|
| **Application** | App ID (locked after adding), Name, Business service, Department |
| **Notification contacts** | Support team name, Support team email (receives the notifications; several allowed), Application owner, Application owner email (receives escalations), Additional emails (Also notify: copied on every email) |
| **Notes** | Notes (internal, never emailed) |

A Support team name or Application owner needs an email beside it (the name is kept on its emails), and every email
address can be at most 254 characters. An App ID that is already in Herald, in any capitals, is refused on the App ID
box. Emails are a set: the same addresses in another order are no change.

Service portfolio, service area and data classification come from Salus and are shown on the application's page.
Once someone changes an application's contacts in Herald, Salus stops changing them.

**Import** (left of **Add application**) adds or updates many applications and their contacts from a CSV or Excel
(.xlsx) file:

1. Download the **Excel template** or **CSV template**. Its columns match the form: App ID, Name, Business service,
   Department, Support team name, Support team email, Application owner, Application owner email, Additional emails
   (Also notify) and Notes. Only **App ID** is required, one row per App ID. Several emails in one cell are separated
   by commas or semicolons.
2. Choose what happens to **App IDs already in Herald**:
   - **Update them** (the default): a filled cell replaces the current value, an empty cell keeps it. A filled email
     cell replaces that role's emails (to remove a contact, edit the application). An email cell holding only commas
     or semicolons counts as empty. A Support team name or Application owner needs an email: in its own cell, or
     already on the application.
   - **Skip them**: only App IDs that aren't in Herald yet are added.
3. **Upload and check**. Herald checks every row the way the form does (App ID, lengths, email addresses, the same
   App ID twice in the file) and lists what each row would do: **New**, **Update** (with what changes), **No change**,
   **Skipped** or **Error** (with the reason). Nothing is saved yet. If any row has an error nothing can be imported:
   fix the file and upload it again.
4. **Import**. Each change is made as if by hand, so it is in the audit log and the application's history (plus one
   `applications.imported` event for the file), and contacts changed this way are managed in Herald from then on.
   If anything the file touches changed after the check (someone edited one of its applications, say), Herald shows
   the check again instead of importing, so nobody's edit is overwritten unseen. **Cancel** throws the check away.

Up to 5,000 rows and 10 MB per file: CSV (UTF-8, Windows-1252 or Excel's UTF-16 "Unicode text"), `.xlsx` or `.xlsm`.
For Excel, the first worksheet is read. The same emails in another order, or notes whose lines end differently, are
**No change**.

**Cloud accounts**: **Cloud > Cloud accounts > Add cloud account** adds one by hand (Salus adds them too).

Every change goes to the audit log, and to webhooks as `ownership.changed` or `application.changed`.

## Emails and follow-ups

Herald emails each application team about its open findings, then follows up until the team answers.

### What is sent

- One email per application and source (cloud or server), in HTML and plain text: the counts, the 10 most severe open
  findings, and every open finding in a CSV attachment (safe to open in Excel). A CSV larger than **Settings > Email >
  largest attachment** is zipped; if it is still too big, the email links to Herald instead.
- It counts only findings the application team must fix. Findings handed to resolver teams are mentioned as "Handled
  by other teams". Findings that don't count (approved false positives) are left out, and requests waiting for approval
  are mentioned. Server findings on retired servers are left out.
- **To** the **Support team** contacts; **copying** Also notify (Additional emails). Escalations go **to** the **Application owner**, copying the team.
- **Copy list**: every email to an application or resolver team (notices, reminders and escalations) also goes to
  **Settings > Email > Copy every notification to**, as Bcc (the default, hidden from the team) or Cc (visible, so
  replies to all reach it). Someone already on the email isn't added twice. **Sent emails** and the follow-up
  timelines show who got the copy. Password resets and false-positive updates, which go to one person, are not copied.

### Sending

- **One application**: on its page, under **Notifications**, **Notify the team** (or **Send a reminder**), with an
  optional message.
- **Many**: **Notifications > Send**: choose the source, which applications (not yet notified, overdue, or all with open
  findings) and the lowest severity, **Review** the list (untick any), then send.

Every email, single or bulk, is sent by the worker at most **Settings > Email > emails per minute** (20 by default),
so the mail server isn't flooded. **Notifications > Batches** shows progress live, with **Pause**, **Resume** and
**Cancel**. **Sent emails** lists every email with its status: Sent, Failed (with the error), Not sent (with the
reason, for example no Support team email), or Check (the worker stopped part-way: check the mail server before
sending again).

### Follow-ups

The first email to an application, for a source, opens a **follow-up** (**Waiting for the team**). Later emails are
reminders. On **Notifications > Follow-ups**, a follow-up's page, or the **Support follow-up** card on the
application's page, Administrators:

- **Record a response** from the team (who, when, what), which sets it to **Team responded**, optionally closing it.
- **Add a remark** (internal).
- **Send a reminder**.
- **Escalate** to the application owner. A reason is needed if the team already responded.
- **Close** it.

A follow-up waiting longer than **Settings > Findings policy > follow-up overdue after** (7 days by default) is shown
as **Overdue**. Reminders are never sent automatically. The page shows the open findings at the first email and now,
so you can see whether the team is making progress.

## Resolver teams and routing rules

**Teams** (Administrators) holds the teams that fix findings for many applications.

- **Add team** and **Edit** use a form in two sections, as in the first Herald:

  | Section | Fields |
  |---|---|
  | **Team details** | Team name (unique, ignoring capitals), Description (what the team handles; shown on the list and searchable) |
  | **Notification contacts** | Team email (receives the team's emails; several allowed, **needed before Herald can email the team**), Escalation contact name and Escalation contact email (receives escalations, with the team copied; one address), Also notify (additional emails copied on every email, as on applications) |

  People whose email is in any of these see the team's page and its findings. The team's page shows the same
  sections: the description under its name, and a **Notification contacts** card. The list shows each team's
  contacts (team email, escalation contact, how many are also notified) and flags a team with no team email. The
  list is in name order. When upgrading to this version, teams whose names differed only in capitals keep them except
  the newer ones, which get the first free " (2)", " (3)"... that no other team already uses: rename them as you like.
- **Import** (left of **Add team**) adds or updates many teams from a CSV or Excel (.xlsx) file, the same way as the
  application import:
  1. Download the **Excel template** or **CSV template**. Its columns match the form: Team name, Description, Team
     email, Escalation contact name, Escalation contact email and Also notify. Only **Team name** is required, one row
     per team. Several emails in one cell are separated by commas or semicolons.
  2. Choose what happens to **Teams already in Herald** (same name, ignoring capitals): **Update them** (a filled cell
     replaces the current value, an empty cell keeps it; an email cell holding only commas or semicolons counts as
     empty) or **Skip them**. An import never renames a team.
  3. **Upload and check**: every row is checked the way the form does (name length, email addresses, one escalation
     address, the same team twice in the file) and shown as **New**, **Update**, **No change**, **Skipped** or
     **Error**. If any row has an error nothing can be imported.
  4. **Import**: each change is made as if by hand (`team.created` / `team.updated` in the audit log, plus one
     `teams.imported` event for the file). Importing teams doesn't hand them any findings: add routing rules for that.
     As with applications, a team changed since the check means the check is shown again.

  Up to 5,000 rows and 10 MB per file. For Excel, the first worksheet is read.
- **Email the team** on its page sends its open findings from every application, grouped by application, with a CSV
  that includes the App ID. It goes **to** the team email, copying Also notify. It has its own follow-up, reminders and
  **Escalate** (**to** the escalation contact email, copying the team email and Also notify), on the same
  Notifications pages.
- **Deleting a team** sends its findings back to their application teams (with history), closes and keeps its
  follow-ups, and deletes its rules.

**Handing over by hand** (Operation and Administrators): tick findings on a list, or open one, choose **Hand to a
team…**, a team and a reason. See [Who fixes a finding](concepts.md#3-who-fixes-a-finding-resolver-teams).

**Routing rules** (**Teams > Routing rules**) hand matching open findings to a team automatically.

- A rule is for server or cloud findings, has up to 10 conditions and a team. All conditions must match; a condition
  matches when the field **is one of** or **contains any of** its values (capitals ignored).
- Server fields: QID, title, port, solution, server (CMDB or Qualys name), environment, operating system, App ID.
- Cloud fields: provider, cloud account (ID or name), environment, asset type, cluster, registry, repository, image,
  package, CVE, App ID.
- Rules are checked top to bottom; the first match wins. What matches no rule stays with the application team.
  Reorder rules and turn them on or off on the list.
- **Preview** shows how many open findings would move, and from where, before you save.
- Rules run in the worker after every import, after any change to a rule, an App ID, a host match or a team, and
  daily at 02:30 UTC. Turning a rule off or deleting it sends its findings back, unless a later rule takes them.
  Every move is in the finding's history with the rule's name.

**Settings > Findings policy > Application teams see findings handed to resolver teams** decides whether Users still
see handed-over findings on their pages (marked with the team), or only what their own team must fix. Staff always
see everything.

## Deciding false positives and risk acceptances

Requests wait under **False positives > Waiting for approval**; the menu badge counts them. Open one to see the
findings it covers, the reason, evidence or RITM, and the review date.

- **Approve**, or **Reject** with a comment. You can't decide your own request.
- An approved request stops its findings counting until the **review date** (90 days by default, 180 at most). The
  requester is reminded 14 days before; on the date it **expires** and the findings count again, unless you **Renew**
  it.
- **Revoke** ends an approval at any time, with a comment.
- A finding that is fixed and later found again counts again. When every finding of an "only these findings" request
  has come back, the request is **cleared**. Wider scopes keep covering new matches.
- **Export approved for the scanner team** downloads every approved finding, one per row, to suppress them in the
  scanner.
- Expiry, new matches and reminders are handled by the worker after every import and daily at 03:15 UTC. Every step is
  in the request's history, the audit log, and the `disposition.changed` webhook.

## Settings

**Settings** groups its pages in the side menu.

**General**

- **Findings policy**: server SLO days per severity (Critical 15, High 30, Medium 90, Low 180), **Not seen after** (90
  days), **follow-up overdue after** (7 days), and whether application teams see findings handed to resolver teams.
  Saving recounts the dashboard.
- **Email**: SMTP server, port, security (none, STARTTLS, SSL/TLS), username and password (stored encrypted),
  sender, timeout, **emails per minute** (20) and **largest attachment** (10 MB). **Copy every notification to** (up
  to 20 addresses) and **copy as** Bcc or Cc: see [What is sent](#what-is-sent). **Send a test email** checks the
  server.

**Access**

- **Users** and **Roles** (Superadmin): see [Users and roles](#users-and-roles).
- **Service accounts**: other systems that read Herald's API. Each has an owner email, a rate limit (requests per
  minute, 600 by default) and tokens with read-only scopes, valid for 30, 90 or 180 days, a year, or forever. A token
  is shown once. Revoke a token, or **Disable** the account, to stop it at once. See the [API guide](api/README.md).

**Integrations**

- **Webhooks**: tell other systems when something changes. Add the receiver's `https://` URL and the events it wants;
  copy the signing secret, shown once (rotate it to get a new one). **Send test event** sends a `ping`. Each delivery
  is listed with its response and can be sent again. Failed deliveries are retried after 1, 5 and 30 minutes, 2 and 12
  hours, then marked **Failed**. Deliveries are kept 30 days. See [Webhooks](api/README.md#7-webhooks).

**Records**

- **Audit log**: every sign-in, user, settings, token, ownership, import, notification and false-positive change, with
  who, when and from where. Filter by action, person and dates. Nothing in it can be changed or deleted, except by
  **Purge all data**.

**Danger zone** (Superadmin)

- **Purge all data**: see [Purging all data](#purging-all-data).

## Purging all data

**Settings > Purge all data** deletes every record Herald holds, so it is like a new install, but keeps what it needs
to work. Use it to clear out test or trial data before going live, or to start again from fresh reports. Only a
**Superadmin** sees the page; other roles get "403 Forbidden".

| Deleted | Kept |
|---|---|
| Applications and their contacts | Every user account, including yours, with its role and password (you stay signed in) |
| Cloud accounts and servers (CMDB inventory) | **Settings**: findings policy and email (SMTP server, stored password, sender, copy list) |
| Cloud findings, server findings, Qualys hosts and vulnerabilities | Service accounts and API tokens |
| Resolver teams, routing rules and hand-over history | Webhooks (receivers, events, signing secrets) |
| False positives and risk acceptances, with evidence files and history | Sign-in lockout records |
| Send batches, sent emails, follow-ups and their history | |
| Imports, staged rows and the uploaded files on disk | |
| Dashboard totals and weekly trends (recounted, empty) | |
| The webhook delivery log | |
| The whole audit log (one new entry records the purge) | |

The page shows how many records each group holds now, and warns if an import or a send is still running.

1. **Take a backup first** (see the [Operations runbook](operations.md#3-backups-restore-and-disaster-recovery)).
   Herald can't back itself up from the page, and a backup is the only way back.
2. Type **PURGE ALL DATA** (in capitals), enter your password (single sign-on users have none to enter), and tick
   **I have a recent backup**.
3. Choose **Purge all data** and confirm. The button works once: a second click, or the same page sent again, doesn't
   purge again (it would delete the first purge's audit entry). Load the page again to purge again.

Everything is deleted in one database transaction, so a purge either finishes or changes nothing. IDs start again
from 1. Queued jobs that point at deleted records (import reads and applies, sends, false-positive emails, webhook
deliveries) are cancelled. Afterwards the audit log holds a single `data.purged` entry with who purged, when, from
which address, and how many records of each kind were deleted. A wrong password is recorded as
`data.purge_refused` (an empty password box is just an unfinished form, and isn't). If another task holds the records for more than 15 seconds (a large import being applied, for
example), the purge gives up and nothing is deleted: wait and try again.

To fill Herald again, import CMDB, Salus and Qualys reports as usual, and the application and resolver team
spreadsheets.
