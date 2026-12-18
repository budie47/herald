# 1. Overview

## 1.1 What Herald is

**Herald is an application ownership and vulnerability notification system.** It has two modules, kept separate:

- **Container vulnerabilities** found in AWS accounts and Azure subscriptions.
- **Server vulnerabilities** from the MFS12 and Qualys reports, matched to applications through CMDB. See
  [9. Server vulnerabilities](09-servers.md).

A scanner can tell you that a container has a security weakness. It often can't tell you who should fix it. Herald
fills that gap:

1. **Collects** vulnerability exports from your reporting tool, such as Power BI.
2. **Matches** each alert to the application responsible for it.
3. **Tracks** each alert over time: open, fixed, seen again, or no longer being scanned.
4. **Routes** vulnerabilities that another group fixes, such as the network or database team, to that **resolver
   team** instead, by hand or with routing rules.
5. **Notifies** each team by email, with the most urgent items and a full list.
6. **Follows up** by recording responses and escalating to the application owner when needed.
7. **Records exceptions**: false positives and accepted risks, approved by a second Administrator, with evidence and a
   review date.
8. **Reports** the current position on one dashboard.

> **Think of Herald as a dispatcher.** The scanner is the inspector who writes a list of problems. Herald reads the
> list, works out which building each problem belongs to, calls the right maintenance team, and keeps a record of
> whether they responded and whether the problem went away.

## 1.2 The problem it solves

| Without Herald | With Herald |
|---|---|
| Vulnerability lists live in large spreadsheets | One searchable system handles millions of alerts |
| Many alerts have no App ID, so nobody owns them | Cloud accounts are assigned to an App ID, and untagged alerts follow that assignment |
| Someone must work out who to email for each application | Team, owner, and copied contacts are stored per application |
| It's hard to tell which issues were fixed since last week | Herald compares each upload and updates every alert's status |
| Follow-ups are lost in email threads | Each notification, reminder, response, remark, and escalation is on a timeline |
| Application teams receive issues only another team can fix, such as agent or network findings | Those vulnerabilities go to the team that fixes them, and the application team sees who has them |
| False positives are argued over email and come back every scan | One request, with evidence, approved once; the finding stops counting until its review date |
| Management asks for numbers and someone builds a report | The dashboard shows totals, severity, SLO status, and contact gaps |

## 1.3 Who uses Herald

| Role | Typical person | What they can do |
|---|---|---|
| **Superadmin** | Herald system owner | Everything, including creating users and resetting passwords |
| **Administrator** | Vulnerability management lead | Upload data, manage applications, teams, routing rules and settings, send, escalate, close follow-ups, and approve other people's false positive requests |
| **Operation** | Security operations analyst | View everything, assign cloud accounts, hand vulnerabilities to resolver teams, record responses and remarks, and ask for false positives |
| **User** | Application or resolver team member | View only the applications and resolver teams where their email is listed as a contact, and ask for false positives on them |

The full permission table is in the [User guide](06-user-guide.md#62-roles-and-permissions).

## 1.4 How Herald works

```mermaid
flowchart TD
    A[Scanner findings] --> B[Power BI]
    B -->|Export in batches| C[Upload to Herald]
    C --> D{Preview}
    D -->|Looks right| E[Finalize]
    D -->|Something is wrong| F[Discard]
    E --> G[Alerts and dashboard updated]
    G --> H[Assign accounts to App IDs]
    H --> R[Routing rules hand some<br/>to resolver teams]
    R --> I[Email the application<br/>and resolver teams]
    I --> J{Did they respond?}
    J -->|Yes| K[Record response and close]
    J -->|No| L[Remind, then escalate to owner]
    L --> K
    I -.->|Not a real issue| FP[Ask for a false positive<br/>or risk acceptance]
    FP --> AP{Second Administrator}
    AP -->|Approved| NC[Stops counting<br/>until the review date]
```

### A typical week

1. An Administrator exports the latest alerts from Power BI in batches of up to about 150,000 rows.
2. They upload every batch into one **draft import** and enter the Power BI total.
3. Herald removes duplicates and previews what will change. **Nothing is live yet.**
4. The Administrator checks the preview and clicks **Finalize**.
5. Herald marks new, unchanged, fixed, and reopened alerts, applies the routing rules, then refreshes the dashboard.
6. Herald assigns new cloud accounts whose alerts all agree on one App ID. Operation assigns the rest.
7. Administrators notify application and resolver teams, and track their responses.
8. Teams ask for false positives or risk acceptances where a finding doesn't apply, and a second Administrator
   decides.

## 1.5 Main features

| Feature | What it does |
|---|---|
| **Dashboard** | Open alerts, Critical and High counts, past-SLO items, follow-ups, and missing contacts |
| **Batch imports** | Combines many CSV or Excel files, removes duplicates, and previews every change |
| **Completeness check** | Compares Herald's unique alert count with the Power BI total |
| **Alert lifecycle** | Tracks Open, Remediated, Reopened, and Not seen |
| **Cloud account assignment** | Assigns AWS accounts and Azure subscriptions to App IDs, with search and suggestions. A Salus import assigns new accounts whose alerts all agree on one App ID |
| **Application registry** | Stores team, owner, service, department, and notes for each App ID |
| **Bulk contact import** | Loads contacts for thousands of App IDs with a preview of each change |
| **Support-first notifications** | Emails the team first, with the top 10 alerts and the full list attached |
| **Bulk sending** | Emails many applications at once as a batch you can pause, cancel and retry, at a set rate |
| **Follow-up tracking** | Records reminders, responses, internal remarks, escalation, and closure |
| **Resolver teams** | Hands vulnerabilities to the group that fixes them, by hand or with routing rules, with their own emails and follow-ups. See [10](10-resolver-teams.md) |
| **Routing rules** | Moves matching vulnerabilities to a resolver team automatically, by title, QID, port, namespace or other fields, with a preview |
| **False positives and risk acceptances** | Requests with evidence, approved by a second Administrator, with review dates and reminders. See [11](11-false-positives.md) |
| **Retention** | Reduces old remediated alerts to a compact record |
| **Role-based access** | Limits what each user can see and do |
| **Scale design** | Designed and benchmarked for 6 million alerts on a small server |
| **Server vulnerabilities** | Weekly MFS12 and Qualys uploads, matched to App IDs through a monthly CMDB upload, with their own dashboard, follow-ups and emails |
| **Settings** | General, users and roles, and email pages, with a permission table and email status check |

## 1.6 What Herald doesn't do

Knowing the limits helps avoid wrong assumptions.

- **It isn't a scanner.** It relies on the data you upload.
- **It doesn't fix vulnerabilities.** It tells the right people and tracks progress.
- **It doesn't connect to Power BI, AWS, Azure, ServiceNow, or Qualys.** Uploads are manual today.
- **It doesn't send notifications automatically.** A person chooses when to notify or escalate. The only automatic
  emails are false positive decisions and review-date reminders to the requester.
- **It doesn't decide what is a false positive.** People ask and an Administrator approves; Herald keeps the record.
- **It doesn't yet have single sign-on or multi-factor authentication.**
- **It doesn't back itself up.** You must schedule backups, as described in [Operations](04-operations.md#42-backups).

## 1.7 How Herald was built

| Layer | Technology | Plain-language meaning |
|---|---|---|
| Web application | **Python 3.12** and **Django 5.2 LTS** | The program that builds pages and applies business rules |
| Database | **PostgreSQL 16** | Where all data is stored |
| Web pages | **Django templates** and **Bootstrap 5.3** | How pages are laid out and styled |
| Web server | **Gunicorn** | Handles requests from browsers |
| Background work | **Herald worker** | Does long tasks, such as imports, without freezing the website |
| Packaging | **Docker** and **Docker Compose** | Runs every part the same way on any server |
| Excel reading | **openpyxl** | Reads large spreadsheets a little at a time |
| Encryption | **cryptography (Fernet)** | Protects the stored SMTP password |
| Email | Any **SMTP** server | Your company's email relay |

The architecture is explained in detail in [5. Architecture](05-architecture.md).

### Key design choices

- **Preview before changing anything.** Imports and contact uploads show their effect first.
- **Never guess that something was fixed.** An alert closes only when its asset has a newer scan without that alert.
- **Never let one person approve their own exception.** False positives need a second Administrator.
- **People win over rules.** A hand-over made by a person is never changed by a routing rule.
- **Count once, read many times.** The dashboard reads prepared totals instead of counting millions of rows.
- **Do slow work in the background.** Uploads and imports run in a separate worker.
- **Stay small.** Herald is designed to run in about 2 GB of memory.

## 1.8 Tested scale

These figures come from a benchmark on a laptop limited to **1 CPU and about 2 GB of memory**, using **6 million fake
alerts**. Real data and slower disks will change them.

| Task | Result |
|---|---|
| Dashboard | 0.25 seconds |
| Applications page | 0.10 seconds |
| Cloud Accounts page | 0.05 seconds |
| Filtering the largest application | 0.07 seconds |
| CVE search | 0.6 to 1.2 seconds |
| App ID picker search | 0.02 seconds |
| Database size | About 6 GB |
| Reading a 145,518-row Excel file and preparing its preview | 196 seconds |
| Simulated full 6 million alert import | About 7 minutes to preview and 8 minutes to finalize |
| Contact import of 20,000 rows | About 7 seconds to preview and 9 seconds to apply |

Reading all of the roughly 41 Power BI batches is estimated at **more than 2 hours** on similar hardware.

<a id="glossary"></a>

## 1.9 Glossary

| Term | Meaning |
|---|---|
| **Alert** | One vulnerability found in one place. Each has a unique **Alert ID**. |
| **Vulnerability** | A known security weakness in software. Herald uses this interchangeably with "alert". |
| **CVE** | A public ID for a known vulnerability, such as `CVE-2026-12345`. |
| **Severity** | How serious an alert is: Critical, High, Medium, or Low. |
| **Container** | A packaged application that runs in isolation. |
| **Image** | The template a container is started from. |
| **Asset** | The specific scanned thing, identified by its **Asset ID**. |
| **Cloud account** | An AWS account or Azure subscription. |
| **App ID** | Your organization's identifier for an application. |
| **Tagged alert** | An alert with an App ID from the scanner. |
| **Untagged alert** | An alert with no App ID. It follows the App ID assigned to its cloud account. |
| **Unassigned account** | A cloud account with untagged alerts and no assigned App ID. |
| **Auto-assigned account** | A cloud account a Salus import assigned, because all its open alerts with an App ID carried the same one. |
| **Team** | The support group that receives the first notification. |
| **Owner** | The person who receives escalations for an application. |
| **SLO** | Service Level Objective: the date by which an alert should be fixed. |
| **Past SLO** | An open alert whose SLO date has passed. |
| **Open** | The alert is still present. |
| **Remediated** | A newer scan of the same asset no longer contains the alert. |
| **Reopened** | A remediated alert appeared again in a newer scan. |
| **Not seen** | An open alert whose asset hasn't been scanned for a set number of days (90 by default). |
| **Exception** | The scanner marks the alert as having an approved exception, usually with a RITM number. |
| **RITM** | A ServiceNow request number, used here for exceptions. |
| **Draft import** | Uploaded files waiting for review. Live data doesn't change until it's finalized. |
| **Finalize** | Apply a draft import to live data. |
| **Batch** | One exported file that is part of a larger upload. |
| **Follow-up** | One tracked notification cycle for an application. |
| **Escalation** | Emailing the application owner because the team needs attention from them. |
| **Retention** | How long full details of remediated alerts are kept. |
| **Worker** | The background program that runs long tasks. |
| **SMTP** | The standard protocol for sending email. |
| **Docker Compose** | The tool that starts Herald's services together. |
| **Migration** | A controlled update to the database structure. |
| **Server vulnerability** | One QID found on one server, from the MFS12 report. |
| **QID** | Qualys's number for a type of vulnerability. The same QID can be on many servers. |
| **MFS12** | The Power BI report of server vulnerabilities, fed by Qualys. |
| **CMDB** | The ServiceNow inventory of servers, including each server's App ID (`u_id`). |
| **CISA KEV** | The US CISA list of Known Exploited Vulnerabilities: ones attackers are actively using. |
| **Unassigned server** | A server with no App ID, because CMDB has none for it or doesn't have it. |
| **Application team** | The contacts stored for an App ID. They receive notifications by default. |
| **Resolver team** | A group, such as the network or database team, that fixes a type of vulnerability across many applications. |
| **Hand-over** | Moving vulnerabilities from the application team to a resolver team. They're **handled by** that team. |
| **Placed by hand** | A hand-over made by a person. Routing rules never change it. |
| **Routing rule** | Conditions that hand matching vulnerabilities to a resolver team automatically. The first matching rule wins. |
| **False positive** | A finding that isn't real: the scanner is wrong. Needs evidence. |
| **Risk acceptance** | A real finding the business accepts for now, usually with a reason and RITM. |
| **Disposition** | Herald's name for a false positive or risk acceptance decision. |
| **Review date** | When an approval ends unless renewed. Findings count again after it. |
| **Counted** | Included in the dashboard and totals: open, and not approved as a false positive or risk acceptance. |
