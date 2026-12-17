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
service area, data classification, CSB ID, CMS, function, participating firm, country, and the OMNI Technical,
Business, CMS, Group and Financial contacts.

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
| Application without a Support team | **Applications**, filter **No support team** | Add a Support team contact on the application's page |

**Applications** (Administrators): **Register application** adds one by hand; **Edit** changes its details and
**Delete application** removes it. Its servers, cloud accounts and findings stay, without an App ID, and API clients
see them as changed.

**Contacts**: add them on the application's page with a role and email. Once someone edits an application's contacts
in Herald, Salus stops changing them.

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
- **To** the **Support team** contacts, or the **Technical** contacts when there is no Support team; **copying** Also
  notify. Escalations go **to** the **Application owner**, copying the team.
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

- **Add team**: name, team email (several allowed), escalation contact and email, also notify, and what they fix.
  People whose email is on a team see its page and its findings.
- **Email the team** on its page sends its open findings from every application, grouped by application, with a CSV
  that includes the App ID. It has its own follow-up, reminders and **Escalate** (to the escalation email), on the same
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
  who, when and from where. Filter by action, person and dates. Nothing in it can be changed or deleted.
