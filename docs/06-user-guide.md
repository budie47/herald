# 6. User guide

This guide shows how to use Herald day to day. You don't need technical knowledge. All data in the screenshots is fake.

Two features have their own chapters, because they affect every page:

- [10. Resolver teams and routing rules](10-resolver-teams.md): handing vulnerabilities to the team that fixes them.
- [11. False positives and risk acceptances](11-false-positives.md): asking Herald to stop counting a finding.

## 6.1 Getting started

### Sign in

1. Open your Herald address in a browser.
2. Enter your email and password, then click **Sign in**.

![Herald sign-in page](images/login.png)

### First sign-in

Your Superadmin gives you a **temporary password**. Herald asks you to replace it before you can do anything else.

1. Sign in with the temporary password.
2. Enter the temporary password again, then your new password twice.
3. Click **Change password**. You'll go to the dashboard.

Passwords need at least **8 characters**, can't be all numbers, can't be too common, and can't resemble your email.

### Forgot your password

1. On the sign-in page, click **Forgot password?**
2. Enter your email.
3. If an account exists, you'll receive a link that works for **24 hours**.

The page looks the same whether or not the account exists. This is deliberate, for security. If nothing arrives, check
your junk folder, then ask your Superadmin.

### Finding your way around

| Menu | What it's for | Who sees it |
|---|---|---|
| **Dashboard** | The overall position, with a **Containers** and a **Servers** view | Everyone, limited by role |
| **Applications** | Each App ID, its contacts, and its vulnerabilities, with a **Containers** tab and a **Servers** tab | Everyone, limited by role |
| **Cloud Accounts** | A menu: **Cloud accounts**, **Needs assignment**, and **Upload Data** (container scan files) | Operation and above. Upload Data: Administrator and above |
| **Servers** | A menu: **Servers**, **Unassigned servers**, **Upload MFS12 / Qualys**, and **CMDB inventory**. See [9. Server vulnerabilities](09-servers.md) | Everyone, limited by role. Uploads: Administrator and above |
| **Resolver teams** | Teams that fix vulnerabilities across many applications, and (for Administrators) the **Routing rules** tab. See [chapter 10](10-resolver-teams.md) | Operation and above see every team. A User sees the teams whose emails include theirs |
| **False positives** | Requests to stop counting findings, the approval queue, and the register. See [chapter 11](11-false-positives.md) | Everyone, limited by role. Administrators see a yellow count of requests waiting for approval |
| **Notification log** | Every email Herald attempted, and the **Batches** tab | Everyone, limited by role |
| **Settings** | General, Users, Roles, and Email settings | Administrator and above |

The **Cloud Accounts** and **Servers** menus are laid out the same way: the lists first, then the uploads. Their labels
show a yellow count of items waiting for an App ID, and a **draft** badge while an import is waiting to be finalized.
While a draft exists, a yellow bar under the menu says so on every page, with a **Review & finalize** button for
Administrators.

![The Cloud Accounts menu, with a draft waiting](images/nav-menus.png)

While a bulk email send is running, Operation and above also see a **Sending 12 / 22** badge in the top bar. See
[Follow a bulk send](#send-batches).

> **All times are in UTC.** If you're in Malaysia or Singapore, for example, add 8 hours.

<a id="62-roles-and-permissions"></a>

## 6.2 Roles and permissions

Every user has one role. **Settings > Roles** shows this same table inside Herald.

| Permission | Superadmin | Administrator | Operation | User |
|---|:---:|:---:|:---:|:---:|
| **See** | | | | |
| Dashboard, applications and their vulnerabilities | Yes | Yes | Yes | Own apps |
| Export vulnerabilities to CSV | Yes | Yes | Yes | Own apps |
| Notification log | Yes | Yes | Yes | Own apps |
| Resolver team pages | Yes | Yes | Yes | Own teams |
| False positives and risk acceptances | Yes | Yes | Yes | Own apps and teams |
| Bulk send progress, internal remarks and responses | Yes | Yes | Yes | No |
| **Day-to-day work** | | | | |
| Assign cloud accounts and servers to App IDs | Yes | Yes | Yes | No |
| Hand vulnerabilities to a resolver team | Yes | Yes | Yes | No |
| Record support responses and remarks | Yes | Yes | Yes | No |
| Ask for a false positive or risk acceptance | Yes | Yes | Yes | Own apps and teams |
| Send emails, escalate and close follow-ups | Yes | Yes | No | No |
| Approve, reject, renew or revoke false positives (never their own request) | Yes | Yes | No | No |
| Pause, resume or cancel bulk sends | Yes | Yes | No | No |
| **Administration** | | | | |
| Upload scan, CMDB and contact files | Yes | Yes | No | No |
| Add, edit and delete applications | Yes | Yes | No | No |
| Manage resolver teams and routing rules | Yes | Yes | No | No |
| Change General and Email settings | Yes | Yes | No | No |
| See users and roles | Yes | Yes | No | No |
| **Add users, change roles and reset passwords** | **Yes** | No | No | No |

- **"Own apps"** means applications where your account's email is listed as a **Team Email**, **Owner Email**, or
  **Additional Email**. If you can't see an application you should, ask an Administrator to add your exact email.
- **"Own teams"** means resolver teams where your email is the team email, the escalation contact, or an additional
  email.
- **Settings > General > Show handed-over vulnerabilities to application teams** changes what a User sees. When it's
  off, their pages, counts, exports and emails show only what their own team must fix. See
  [10.6](10-resolver-teams.md#106-what-application-teams-see).

![The Roles page](images/settings-roles.png)

## 6.3 Understanding the dashboard

The dashboard has two views. **Containers** is the default; click **Servers** at the top for server vulnerabilities
(see [9.7](09-servers.md#97-the-pages)).

![Herald dashboard](images/dashboard.png)

| Card | What it tells you |
|---|---|
| **Open vulnerabilities** | Alerts still present and still counted |
| **Apps covered by this tool** | App IDs with contacts registered |
| **Apps with open vulnerabilities** | App IDs that have something to fix, registered and unregistered |
| **Critical + High** | The most urgent open alerts |
| **Past SLO date** | Open alerts past their target fix date |
| **Remediated, last 30 days** | Recent progress and average days to fix |
| **By severity, environment, cloud provider** | Where the open alerts are |
| **Coverage** | Unassigned alerts, App IDs without owners, App IDs with no team email, alerts not rescanned, and exceptions |
| **Support follow-ups** | Waiting, overdue, and escalated follow-ups |
| **Top 10 applications** | Where most of the work is |

**What "counted" means.** A finding covered by an **approved** false positive or risk acceptance isn't counted in any
of these numbers, in SLO figures, or in emails. Pages that show such findings say how many aren't counted. A request
that is only waiting for approval changes nothing. See [chapter 11](11-false-positives.md).

### What to look at first

1. **Unassigned alerts:** nobody owns these yet. Assign their accounts.
2. **No team email:** those applications can't be notified. Add contacts.
3. **Overdue follow-ups:** teams that haven't responded.
4. **Critical + High, past SLO:** the highest risk.

The numbers refresh after each import, assignment, hand-over, false positive decision, and new UTC day, so they aren't
live to the second.

## 6.4 What statuses and tags mean

| Status | Meaning | What to do |
|---|---|---|
| **Open** | Still found | Fix it |
| **Reopened** | It was fixed, then found again | Check why it came back |
| **Not seen** | Its asset hasn't been scanned for 90 days | Check whether the asset still exists |
| **Remediated** | A newer scan of its asset no longer contains it | Nothing |

Vulnerability tables can also show these tags:

| Tag | Meaning |
|---|---|
| **FP pending** | It's in a false positive or risk acceptance request waiting for approval. It still counts |
| **False positive** / **Risk accepted** | An approved request covers it, so it isn't counted until the review date. Hover for the request |
| **Handled by** column | Who fixes it: **App team**, or a resolver team's name with who handed it over, or **Rule:** and the routing rule's name. **why** opens its history |

## 6.5 Uploading scan data

*For Administrators.* This section covers container scans. Server reports are in
[9.3 and 9.4](09-servers.md#93-monthly-upload-the-cmdb-report).

An upload never changes live data until you click **Finalize import**. You can stop and discard at any point before that.

<a id="upload-rules"></a>

### Upload rules

> **Read this before your first real upload.** Breaking rule 1 can make Herald wrongly close real vulnerabilities.

1. **Every upload must contain all alerts for each asset it includes.** If you export only Critical alerts, Herald thinks
   the High, Medium, and Low alerts on those assets were fixed.
   - **Filtering by severity into batches is fine, as long as every severity goes into the same draft.**
   - For a deliberately partial upload, tick **Apply new and changed alerts, but mark nothing remediated**.
2. **Put all batches for one export into one draft.**
3. **Enter the total for the full, unfiltered export** as the Power BI total.
4. **Use real dates.** Export to Excel, or use `YYYY-MM-DD`. For other all-number dates, see [Date order](#date-order).
5. **Export Account ID as text**, so Excel can't drop leading zeros or round the number.
6. **App ID and Account ID can't contain `/`.** Herald rejects those rows, and their assets are protected from being
   marked remediated.
7. **Take a backup before finalizing**, or ask your support team to.

### Step 1: Export from Power BI

Power BI limits exports to about **150,000 rows**, so split large data using filters:

```mermaid
flowchart LR
    A[Choose Account ID] --> B{Over 150,000?}
    B -->|No| E[Export]
    B -->|Yes| C[Split by asset type]
    C --> D{Over 150,000?}
    D -->|No| E
    D -->|Yes| F[Split by days open, then severity]
    F --> E
```

Write down the **total alert count for the whole export**. You'll need it in Step 3.

### Step 2: Upload the files

1. Go to **Cloud Accounts > Upload Data**.
2. Choose your first file and click **Upload**.
3. On the import page, use **Add another batch** for each remaining file.

![Upload Data page](images/upload.png)

Leave **Date order for text dates** on **Detect from the file** unless Herald asks you to choose.

Herald reads files in the background, so you can leave the page and come back. Large files can take several minutes each.

| Column | Meaning |
|---|---|
| **Read** | Rows found in the file |
| **Accepted** | Valid rows |
| **Duplicates** | Rows also found in another batch. **This is normal** with overlapping exports |
| **Rejected** | Rows Herald couldn't read. Expand the file to see why |

<a id="date-order"></a>

#### Date order

A date like `11/05/2026` could mean 11 May or 5 November. Herald finds the right order from a date in the same file that
can only be read one way, such as `25/05/2026`.

| What happens | What to do |
|---|---|
| The file has a date that settles it | Nothing |
| A date contradicts the file's order | That row is rejected. Fix it and upload again |
| **Every date could be read either way** | The file shows **Failed**. Upload it again and choose **Day first** or **Month first** |

Choose the order that matches how Power BI wrote that file. If you're unsure, open it and look for a day above 12. Excel
date cells and `YYYY-MM-DD` dates never need this.

### Step 3: Check completeness

1. In **Completeness check**, enter the Power BI total.
2. Click **Save total**.
3. Look for **Matches Power BI**.

If the numbers differ, you're probably missing a batch. Upload it before going on.

![Import preview](images/import-draft.png)

### Step 4: Review what will change

| Line | Meaning | Check |
|---|---|---|
| **New vulnerabilities** | Not seen before | Is the number sensible? |
| **Still open** | Seen again | Should be most alerts |
| **Reopened** | Fixed before, now back | A spike may mean a bad earlier import |
| **Marked remediated** | Missing from a newer scan | **Check this carefully** |
| **Skipped** | Older than stored data | High numbers mean you uploaded an old file |

Before finalizing, open **Will be marked remediated** and use **Download full list** to spot-check a few alerts in Power
BI. If they still exist there, **don't finalize**.

### Step 5: Finalize or discard

- Click **Finalize import** to apply the changes.
- Click **Discard** to throw the draft away. Live data doesn't change.

Herald may ask for more before it finalizes:

| Message | What to do |
|---|---|
| A reason to continue without a matching total | Upload the missing batches, or explain why the difference is acceptable |
| **Type REMEDIATE to confirm** | More than 20% of open alerts would close. Be sure the upload is complete |
| A failed file or unreadable rows | Herald protects the affected assets, so they won't be marked remediated |

After finalizing, Herald also runs the [routing rules](10-resolver-teams.md#107-routing-rules) on new and changed
alerts, and a finding that was fixed and has now come back starts counting again even if a false positive covered it.

### If rows are rejected

| Reason | Fix |
|---|---|
| Alert ID, Account ID, or Account Name is missing | Fix the source data |
| Account ID was rounded by Excel | Export the column as text |
| A value isn't a valid date | Correct the format |
| A date doesn't match this file's order | Correct that date, or check the file wasn't combined from two formats |
| App ID or Account ID can't contain `/` | Correct the ID in the source data |
| A value is too long | Check the source data |

Rejected rows protect their asset, so nothing there is wrongly closed. Fix them and upload again in the same draft.

## 6.6 Assigning cloud accounts

*For Operation, Administrators, and Superadmin.*

Many alerts have no App ID. Assigning their **cloud account** to an App ID makes all of those untagged alerts belong to
that application. **An alert with its own App ID keeps it.**

Open it from **Cloud Accounts > Cloud accounts** (every account) or **Cloud Accounts > Needs assignment** (where to
start). Both open the same page on a different tab.

### Accounts the Salus import assigns for you

When a Salus import is applied, Herald assigns an account itself if **all** of these are true:

- the account has **never had an App ID**: it is new, or nobody has assigned or cleared it;
- every **open** alert in it that has an App ID has the **same** App ID (capitals don't matter);
- there are at least **3** such alerts (you can change the number in Settings).

Alerts without an App ID don't count, and don't stop it. Herald looks at the account's open alerts as they will be once
the file is applied: the ones in the file, plus the ones already in Herald that the file doesn't close. Fixed alerts
don't count, because they show who owned the account before, not now.

The import preview lists the accounts it **will assign** and to which App ID, and the finished import says how many it
assigned. The account's untagged alerts then follow the App ID, exactly as if you had assigned it.

Everything else stays for you: accounts with alerts for **more than one App ID**, accounts with **too few** alerts, and
accounts that someone assigned or cleared. Herald never changes an assignment a person made.

The account's page says **assigned automatically by Salus import N**, with a link to the import, and its history shows
the import instead of a person. If it's wrong, choose another App ID or clear it there. A cleared account is never
assigned by an import again.

![Cloud Accounts page](images/cloud-accounts.png)

| Tab | Shows |
|---|---|
| **Needs assignment** | Accounts with untagged alerts and no App ID. **Start here** |
| **One clear suggestion** | Other alerts in the account all point to one App ID |
| **Assigned** | Accounts already linked |
| **Multiple App IDs** | Accounts shared by several applications, so check carefully |
| **All** | Everything |

### Accept a suggestion

Click **Use APP-xxxx** beside the account, review the summary, and confirm.

### Assign one or many accounts

1. Tick the accounts. To select across pages, use the **select all** bar that appears.
2. In the search box, type part of an App ID, name, department, owner, or email.
3. Choose the App ID.
4. Click **Assign selected**.
5. Review the confirmation page, then confirm.

![App ID search](images/app-picker.png)

The picker shows if an application has contacts. You **can** assign to an App ID with no team email, but Herald can't
email it until one is added.

To undo an assignment, select the account, choose **Remove assignment**, and confirm. Each account's page shows who
changed its assignment and when, or which Salus import assigned it.

## 6.7 Managing applications

*Adding and editing is for Administrators and Superadmin.*

The **Applications** page has two tabs, so container and server vulnerabilities are never mixed in one list:

| Tab | Lists | Columns |
|---|---|---|
| **Containers** | App IDs with container vulnerabilities | Open, Critical / High / Medium / Low, past SLO, not seen, remediated, the container follow-up, and when container vulnerabilities were last sent |
| **Servers** | App IDs with servers | Servers (with open vulnerabilities, of all its servers), Open, Critical / High, KEV, past SLO, remediated, the server follow-up, and when server vulnerabilities were last sent |

Each tab shows its total open count. An App ID appears on the tab where it has data, so an application with servers but
no container vulnerabilities is listed only under **Servers**. An application you added that has no data yet appears on
both tabs, so you can still find it. The **Servers** tab's address ends in `?tab=servers`, so you can bookmark it.

![Applications page, Containers tab](images/applications.png)

![Applications page, Servers tab](images/applications-servers.png)

Use the search box and filters to narrow the list. **Status** can find applications with no contacts or no team email.
On the **Containers** tab it can also find assets that haven't been rescanned, and **Exception** filters by exception.
The **Servers** tab has a **CISA KEV** filter instead, and its **Environment** filter uses the server environments
from CMDB.

### Add or edit an application

1. Click **Add application**, or open an application and click **Edit**.
2. Fill in the sections.
3. Check **Email preview** on the right.
4. Click **Save changes**.

![Application form](images/app-form.png)

| Section | Field | Notes |
|---|---|---|
| **Application** | App ID | Saved in uppercase. **Locked after creation** |
| | Name, Business service, Department | Used in search and reports |
| **1. Team** | Team name, Team email | Receives the first notification. **An email is needed to notify** |
| **2. Owner** | Owner name, Owner email | Receives escalations. One email only |
| **3. Additional** | Additional emails | Copied on every email |
| **Notes** | Notes | Internal only, never emailed |

**To enter several emails:** type or paste them, separated by a comma, semicolon, space, or Enter. Each becomes a chip.
Click **×** to remove one. A **red chip** isn't a valid address.

> **Contacts also control access.** Anyone listed here with a Herald User account can see this application's alerts.

### Delete an application

Open it and click **Delete**. Alerts are kept, assigned accounts become unassigned, and any open follow-up is closed. If
an alert still has that App ID, the App ID returns at the next import.

## 6.8 Bulk importing contacts

*For Administrators and Superadmin.*

Use this to load contacts for many applications at once.

1. Go to **Applications** and click **Import contacts**.
2. Download a file:

| Download | Use it to |
|---|---|
| **Missing team email** | Fill the gaps. **Best place to start** |
| **All contacts** | Review or correct existing contacts |
| **Blank template** | Start from nothing |

![Import contacts page](images/contacts-home.png)

3. Fill it in, keeping all 10 columns:

| APP ID | Name | Team Name | Team Email | Owner Name | Owner Email | Additional Emails List | Business Service | Department | Notes |
|---|---|---|---|---|---|---|---|---|---|
| APP-1001 | Payments | Pay Support | pay@example.com | Alex Tan | alex@example.com | sec@example.com; ops@example.com | Payments | Finance | |

4. Upload it and click **Upload and preview**.
5. Check the preview. **Nothing is saved yet.**
6. Click **Apply**, or **Discard**.

![Contact import preview](images/contacts-preview.png)

### How cells are read

| You enter | Herald does |
|---|---|
| A value | Saves it |
| **Nothing** | **Keeps the existing value** |
| **`CLEAR`** | **Removes the existing value** |
| `-`, `n/a`, `na`, `none`, `null`, `nan`, or `unknown` | Treats it as blank, so **keeps the existing value** |

### What to check in the preview

| Warning | Meaning |
|---|---|
| **Will lose team email** | A `CLEAR` means that application can't be notified afterward |
| **Not seen in scans** | A new App ID no scan has reported. **It may be a typo** |
| **Rejected** | Download these rows, fix them, and upload that file again |

A row is rejected when it has an invalid email, more than one Owner Email, no App ID, a `/` in the App ID, or a value that's
too long. If one App ID appears on several rows with **different** values, all those rows are rejected. Exact repeats
count once.

If someone changes a contact after your preview, Herald stops and asks you to upload again, so newer edits aren't
overwritten.

## 6.9 Viewing an application

Open an application from the list. The **Containers** and **Servers** tabs at the top switch between its container
and server vulnerabilities, each with its own summary and follow-up.

![Application page](images/app-detail.png)

| Area | Shows |
|---|---|
| **Contacts** | Team, owner, and additional emails |
| **Summary** | Open, past SLO, remediated, and severity. Under it, how many findings **aren't counted** (approved false positives and risk acceptances) and how many **wait for approval**, each linked to the list |
| **Handled by other teams** | Shown when resolver teams handle some of this application's open vulnerabilities: each team and how many |
| **Recent notifications** | The 3 latest emails for this tab. **View all** opens the Notification log filtered to this application |
| **Support follow-up** | Current status and timeline |
| **Cloud accounts** (or **Servers**) | Linked accounts or servers, 10 per page, most open first |
| **Vulnerabilities** | Each finding, most urgent first, with the hand-over and false positive bar above the table |

### Find a cloud account or server

When an application has more than 10 cloud accounts (or servers), a search box appears above the list. Type part of an
**account name**, an **account ID**, or a **provider** such as `AWS` (for servers: name, FQDN, IP, environment, class or
OS), and click **Search**. Capitals don't matter. The heading then shows how many match, such as **(3 of 42)**. Click
**Clear** to show them all again.

Use the page numbers under the list, or **Per page** to show 10, 25, 50, 100 or all. Searching or paging this list
doesn't change the vulnerability list below it, and the page returns to the list rather than the top.

### Search and filter vulnerabilities

You can filter by status, severity, environment, SLO, exception, and **Handled by** (anyone, **App team**, **Other
teams**, or one team). **Open (all)**, the default status, leaves out findings an approved false positive or risk
acceptance covers; choose **False positive**, **Risk accepted**, **Waiting for FP approval**, or **All** to see those. The search box works best with:

- A **CVE**, such as `CVE-2026-1234`
- An exact **Alert ID**
- A package, image, asset, or account name

A broad search on a very large application stops after 10 seconds, and Herald asks you to narrow it. Add a filter, or
search by CVE.

![Filtering by Handled by: Other teams](images/handled-by.png)

### Act on ticked vulnerabilities

Tick findings in the table (or the box in the header for the whole page). The bar above the table then offers:

| Control | Who | What it does |
|---|---|---|
| **Hand to…**, a reason, and **Reassign** | Operation and above | Hands them to a resolver team, back to the **App team**, or to **Let the routing rules decide**. See [10.5](10-resolver-teams.md#105-hand-vulnerabilities-to-a-team) |
| **and make a routing rule** | Administrator | After reassigning, opens the rule editor filled in with these QIDs or CVEs |
| **Mark as false positive…** | Anyone who can see them | Opens the request form. See [11.3](11-false-positives.md#113-ask-for-a-false-positive-or-risk-acceptance) |

![The bar above the table, with three findings ticked](images/reassign.png)

### Export

**Export CSV** downloads the findings matching your current filters.

> Treat exported files as sensitive. If Excel shows a security warning when you open one, **don't enable content** unless
> you trust the data.

## 6.10 Notifying teams and following up

This section describes container vulnerabilities. **Server vulnerabilities work the same way** from an application's
**Servers** tab, with a **separate follow-up**. See [9.8](09-servers.md#98-notifying-teams-about-server-vulnerabilities).
Resolver teams get their own emails and follow-ups, described in [10.8](10-resolver-teams.md#108-emailing-a-team).

### How the process works

```mermaid
flowchart TD
    A[Send to support] --> B[Team receives email]
    B --> C{Response within 5 days?}
    C -->|Yes| D[Record response]
    C -->|No| E[Overdue flag]
    E --> F[Send reminder]
    F --> C
    E --> G[Escalate to owner]
    G --> H[Owner receives email, team copied]
    H --> D
    D --> I{Resolved?}
    I -->|Yes| J[Close]
    I -->|No| F
```

### What an application's email covers

The email to an application team lists only what **that team** must fix:

- Findings handed to a resolver team aren't listed. A **Handled by other teams** section counts them per team (unless
  **Show handed-over vulnerabilities to application teams** is off, when it's left out).
- Findings covered by an approved false positive or risk acceptance aren't listed or counted. A **Not included**
  section lists up to 10 of them with their review date, and says how many others wait for approval.
- If every open finding is with resolver teams, the application can't be emailed, and Herald says why.

### Send a notification

*Administrator and Superadmin.*

1. Open the application and click **Send to support** (or **Send reminder** if a follow-up is open).
2. Optionally write a **Remark**.
3. Tick **Include in email** if the team should see it. Otherwise, it stays internal.
4. Send it.

Herald checks the application straight away. If it can't be emailed, for example because it has no team email, you
see why at once and nothing is queued. Otherwise the email is **queued** and the page comes back immediately, without
waiting for the mail server. An **Emails sent from this page** card shows its progress:

![An email queued from an application's page while a bulk send runs](images/send-status.png)

The card goes from **Queued** to **Sending** to **Sent** (with who it went to, how many vulnerabilities it listed, and
what was attached), or **Failed** with the reason. Usually this takes a few seconds. Once it's done, the page reloads
once, so the follow-up and **Recent notifications** show the new email. The card stays for 5 minutes. If a bulk send
is running, the email waits for a gap in it, which can take up to a minute.

### Send to many applications

Open the **Containers** or **Servers** tab on the **Applications** page, tick the applications, and click **Send
container vulnerabilities to support** or **Send server vulnerabilities to support**. The tab decides which
vulnerabilities are sent and which follow-up gets a reminder. The envelope button on each row queues an email for that
one application, as **Send to support** does.

Before anything is sent, Herald shows a **check page**:

![The check before a bulk send](images/notify-check.png)

| Shows | Means |
|---|---|
| **First email to the support team** | Applications with no open follow-up for this module |
| **Reminders** | Applications with an open follow-up. If it was escalated, the reminder goes to the owner, and the page says how many |
| **Will be skipped** | Applications that can't be emailed, with the reason and their App IDs: not registered, no team email, or no open vulnerabilities for their own team |
| **Time** | Roughly how long the batch takes at the **Emails per minute** limit in Settings |
| **Largest lists** | The five applications with the most open vulnerabilities. A large file is zipped, or linked if it's still too large |

Click **Start sending** to begin, or **Cancel** to go back without sending anything. The counts come from the
dashboard figures, so the batch itself can differ slightly if data changes in between.

<a id="send-batches"></a>

### Follow a bulk send

A bulk send becomes a **batch**, and its page opens as soon as you click **Start sending**. Herald sends one email at a
time in the background, no faster than the **Emails per minute** limit (20 by default), so you can leave the page and
come back. Find it again under **Notification log > Batches**.

![A bulk send in progress](images/batch-progress.png)

The page refreshes itself every few seconds. It shows a progress bar, how many emails are done, roughly how long is
left, and a checklist with one row per application:

| Status | Means |
|---|---|
| **Waiting** | Not sent yet |
| **Sending** | Being prepared or sent now |
| **Sent** | The mail server accepted it. The row shows the type (to support, reminder, or escalation), who it went to, how many vulnerabilities it listed, and what was attached |
| **Failed** | The mail server refused it. The **Note** says why, as in the **Notification log** |
| **Skipped** | Nothing was sent, for example because the application has no team email or no open vulnerabilities. The **Note** says why |
| **Check** | Herald stopped while sending it, for example because the server restarted. It may or may not have gone out, so it is **not sent again automatically** |
| **Cancelled** | Not sent, because someone clicked **Cancel remaining**. The **Note** says who |

Administrators can control a batch from the buttons at the top of its page:

| Button | What it does |
|---|---|
| **Pause** | Stops after the email being sent now. Nothing is lost |
| **Resume** | Carries on from the next waiting application |
| **Cancel remaining** | Marks every application not sent yet as **Cancelled**. The email being sent at that moment still goes out |
| **Retry failed** | Sends the **Failed** rows again, once you've fixed the cause. Their earlier failed attempts stay in the **Notification log** |
| **Send again** (on a **Check** row) | Sends that one email again. Use it only after the team confirms the first one didn't arrive |

Use the buttons above the checklist to show only **Failed**, **Check**, and so on. The **Attachment** column shows
what each email carried, such as **CSV 34 KB**, **ZIP 3.1 MB**, or **Link only (24.0 MB)** when the file was too large
to attach.

**If the server restarts during a batch**, Herald carries on from the next waiting application once it is back. No
team gets the same email twice. For a row marked **Check**, ask the team whether it arrived, and use **Send again** if
it didn't. For **Failed** rows, fix the cause (see [Emails aren't arriving](04-operations.md#emails-arent-arriving)),
then click **Retry failed**.

A long batch doesn't hold up uploads: after a minute of sending, Herald lets any waiting import run, then continues
the batch. Emails sent from an application's or team's page also go out in those gaps, and every email, whether bulk or
single, keeps to the **Emails per minute** limit.

While a bulk send is running or paused, Operation, Administrators, and Superadmin see a **Sending 12 / 22** (or
**Paused**) badge in the top bar on every page. Click it to open the batch.

![The top bar during a bulk send](images/nav-sending.png)

**When a bulk send finishes with Failed or Check rows**, Herald emails whoever started it with the counts, what to do
next, and a link to the batch. A batch where everything went out sends no summary, and neither does one you cancel.

![Batch history](images/batches.png)

The **Batches** tab shows **Bulk sends** first. Use **Single sends** and **Escalations** to see emails sent from one
application's or team's page, which are kept as batches of one, or **All**.

### What the team receives

The email shows totals, the affected cloud accounts, and the **10 most urgent alerts**. All open alerts the team must
fix are in an attached CSV. Large files are zipped. If it's still too large, the email links to a download that
requires sign-in.

![Notification email](images/email.png)

### Track the response

![Follow-up timeline](images/follow-up.png)

| Button | Who | What it does |
|---|---|---|
| **Send reminder** | Administrator | Emails again. **Doesn't reset the overdue clock** unless they've already responded |
| **Record response** | Operation and above | Logs who replied, when, and what they said |
| **Add remark** | Operation and above | Adds an internal note |
| **Escalate to owner** | Administrator | Emails the owner and copies the team. **A reason is required if the team has responded**. Like a single send, it is checked at once, then queued, and the page shows its progress |
| **Close** | Administrator | Ends the follow-up |

A follow-up is **overdue** after **5 calendar days** without a response. You can change this in Settings.

If an email fails, the follow-up's status doesn't change, and the failure is shown in the **Notification log**.

### Notification log

![Notification log](images/notifications.png)

The **Emails** tab lists every email attempt, to applications and to resolver teams. Search by App ID, team, recipient,
or sender, and filter by module (containers or servers), status, type, or follow-up state. **Failed** entries show the
reason, and **Attachment** shows what was attached. Operation, Administrators, and Superadmin also see a **Batches** tab
with every bulk send, single send and escalation, and its counts (see [Follow a bulk send](#send-batches)).

## 6.11 Settings

*For Administrators and Superadmin.* Every settings page has the same layout: a menu on the left (**General**, **Users**,
**Roles**, **Email Setting**), settings grouped in cards, and a **Save changes** bar at the bottom of the window. The
button wakes up only when you change something, and the bar says **All changes saved** otherwise.

### General

![General settings](images/settings-general.png)

| Card | Setting | Default | Meaning |
|---|---|---|---|
| **Vulnerability tracking** | **Flag as Not seen after** | 90 days | When an unscanned asset's open alerts are flagged Not seen |
| | **Default SLO by severity** | 15, 30, 90, 180 days | Used **only** if the upload has no SLO Date. Counted from first seen |
| **Notifications and follow-ups** | **Flag a follow-up as Overdue after** | 5 days | Calendar days without a response |
| **Resolver teams** | **Show handed-over vulnerabilities to application teams** | On | Off: Users see only what their own team must fix. See [10.6](10-resolver-teams.md#106-what-application-teams-see) |
| **Cloud accounts** | **Salus imports assign cloud accounts** | On | A Salus import gives an account that never had an App ID the one App ID all its open alerts carry. See [6.6](#66-assigning-cloud-accounts) |
| | **Only with at least (alerts)** | 3 | Accounts with fewer open alerts carrying that App ID stay for you to assign |
| **Data retention** | **Keep full details of remediated alerts for** | 90 days | After this, fixed alerts keep a compact record |
| | **Archive automatically every night** | Off | Runs retention automatically. **Archive now** runs it once |

**Retention** keeps the alert, account, App ID, asset, CVE, package, severity, and dates. It removes image and runtime
details. **Archive** can't be undone, except by restoring a backup.

### Users

![Users page](images/settings-users.png)

The list has tabs for **All**, **Active**, **Must change password** and **Disabled**, a role filter, and a search box.
Administrators can see it; *only the Superadmin can make changes*.

- **Add a user:** click **Add user**, enter their email and (optionally) full name, pick a role card, and set a
  **Temporary password**. **Generate** makes a strong random one, and the eye button shows it so you can pass it on.
  They must choose their own password at first sign-in.
- **Change a role or disable a user:** click **Manage**, change it, and save. A disabled user can't sign in.
- **Reset a password:** on **Manage**, send a reset link by email, or set a new temporary password.

![Add user](images/settings-user-new.png)

Disable accounts when people leave. Herald keeps their history.

### Roles

**Settings > Roles** shows the four roles as cards with how many users have each, and the permission table from
[6.2](#62-roles-and-permissions). Roles are fixed; you change a user's role on their page.

### Email Setting

![Email settings](images/settings-email.png)

The card at the top says whether Herald is **Ready to send**, who it sends as and through which server, and has a
**Send a test email** box. The test uses the **saved** settings, so it waits while you have unsaved changes.

| Card | Setting | Notes |
|---|---|---|
| **Mail server** | **SMTP server**, **Security**, **Port** | STARTTLS on 587 is the usual choice; SSL/TLS normally uses 465; None only for an internal relay. Choosing a security option sets its usual port, unless you typed a custom one |
| **Sign-in** | **Username**, **Password** | Leave both blank if the server accepts mail without signing in. The password is stored encrypted and never shown; leave it blank to keep the current one |
| **Sender** | **From address** | For example `Herald <herald@example.com>` |
| **Sending limits** | **Emails per minute** | 1 to 600, default 20. Every email keeps to it |
| | **Largest attachment** | Default 10 MB. Larger CSVs are zipped, then linked if still too large |

Microsoft 365 allows about 30 emails a minute per mailbox, so 20 is safe for it. A relay you control can usually take
more. If bulk sends fail partway with errors such as `421` or `452 too many messages`, lower it.

## 6.12 Common questions

**Why is an alert still open after we fixed it?**
Herald closes it only after a newer scan of the same asset, uploaded to Herald, no longer contains it.

**Why did a fixed alert come back?**
A newer scan found it again, perhaps because an old image was redeployed. If a false positive covered it, it counts
again too.

**Why does the dashboard show alerts with no owner?**
They have no App ID, and their cloud account isn't assigned. See [Assigning cloud accounts](#66-assigning-cloud-accounts).

**Why did an import assign a cloud account, and how do I stop it?**
All its open alerts with an App ID carried the same one, and there were enough of them. See
[Accounts the Salus import assigns for you](#accounts-the-salus-import-assigns-for-you). To change it, assign another App
ID or clear it on the account's page; imports leave it alone after that. To stop it for every account, turn off
**Salus imports assign cloud accounts** in Settings.

**Can one cloud account belong to several App IDs?**
Its alerts can. Tagged alerts keep their own App ID. Untagged alerts follow the single App ID assigned to the account.

**Why can't I send to this application?**
It needs a **Team Email** and at least one open finding that its own team must fix. Findings handed to resolver teams,
or approved as false positives, don't count.

**Some vulnerabilities belong to another team, such as the agent or network team. What do I do?**
Hand them over. See [10.5](10-resolver-teams.md#105-hand-vulnerabilities-to-a-team). For a whole class, such as every
CrowdStrike QID, ask an Administrator for a [routing rule](10-resolver-teams.md#107-routing-rules).

**The scanner is wrong about a finding. How do I stop it counting?**
Tick it and choose **Mark as false positive…**. See [chapter 11](11-false-positives.md).

**Does Herald send emails on its own?**
Notifications, reminders and escalations: no, a person always chooses. Herald sends only a few automatic emails: the
bulk send summary, false positive decisions, and review-date reminders.

**I uploaded the wrong file. What now?**
If it's still a draft, click **Discard**. If it's finalized, ask your support team about
[restoring the backup](04-operations.md#restore).

**Why does a user see no applications?**
Their Herald email must exactly match a contact email on the application.

**Why do the times look wrong?**
Herald shows UTC.

**Why do the pages look unstyled?**
Your network may be blocking `cdn.jsdelivr.net`. Ask your IT team.
