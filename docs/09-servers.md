# 9. Server vulnerabilities

Herald's second module tracks **vulnerabilities found on servers**, kept completely separate from container
vulnerabilities. It uses the same applications, contacts, users and SLO days, and the same support-first notification
flow. Its numbers are never added to the container numbers.

This chapter covers everything about it: the reports it reads, how to upload them, how servers are matched to
applications, what each page shows, how it is emailed, and how it is built. Two features that work across both modules
have their own chapters: [10. Resolver teams and routing rules](10-resolver-teams.md), used for example to send every
CrowdStrike or Splunk agent QID to the team that owns the agent, and [11. False positives and risk
acceptances](11-false-positives.md).

## 9.1 How it works

```mermaid
flowchart TB
    A[CMDB server report, monthly] -->|Preview, then apply| B[Servers and their App IDs]
    C[MFS12 report, weekly] --> D[Draft server import]
    E[Qualys report, optional] --> D
    D -->|Preview, then finalize| F[Server vulnerabilities]
    B -->|Server name matched| F
    F --> R{Routing rules}
    R -->|No rule matches| G[Email the App ID's support team]
    R -->|A rule matches| T[Email the resolver team]
    G --> H[Follow up, escalate to the owner]
    T --> TH[Team follow-up, escalate to its contact]
```

1. **Once a month**, an Administrator uploads the **CMDB** server report from ServiceNow. It tells Herald which App ID
   owns each server.
2. **Every week**, an Administrator uploads the **MFS12** report from Power BI, and optionally the **Qualys** report
   for the Solution and Results of each vulnerability. They wait in a **draft** until someone reviews and finalizes them.
3. Herald matches each server name to a CMDB server, so every vulnerability belongs to that server's App ID.
4. Routing rules, or a person, can hand some vulnerabilities to a **resolver team**, such as the security agents team.
5. The application's **support team** is emailed about the rest, followed up, and escalated to the **application owner**
   if needed, exactly like container vulnerabilities but in a **separate follow-up**.

> **One vulnerability is one server + QID.** A QID is Qualys's number for a type of vulnerability, so the same QID
> appears on many servers. Combined with the server, it is unique.

## 9.2 The three reports

| Report | Comes from | How often | What Herald uses it for | Needed? |
|---|---|---|---|---|
| **CMDB** | ServiceNow | Monthly, or when servers change | Which App ID owns each server, plus its details | Yes, before the first MFS12 upload |
| **MFS12** | Power BI dashboard (fed by Qualys) | Weekly | The vulnerabilities: server, QID, title, severity, dates, KEV | Yes |
| **Qualys** | Qualys dashboard | With MFS12, when wanted | Solution, Results, ports and CVEs for each MFS12 vulnerability | Optional |

All three can be **CSV**, **.xlsx** or **.xlsm**. For Excel the first worksheet is read, and the header row can be
anywhere in the first 50 rows. Column names are matched ignoring capitals, spaces and underscores.

### MFS12 columns

| Column | Used for | Required |
|---|---|---|
| `Asset Name` | The server's name, matched to CMDB | **Yes** |
| `QID` | The vulnerability's Qualys number | **Yes** |
| `Severity` | Critical or High. Sets the SLO date | **Yes** |
| `Title` | What the vulnerability is | Recommended |
| `First Detected` | Start of the SLO clock and of "days open" | Recommended |
| `Last Detected` | The latest scan that found it | Recommended |
| `CISA_KEV` | Yes when it is on the CISA Known Exploited Vulnerabilities list | Recommended |
| `CVSS3.1 Base` | A value such as `9.1 (AV:N/AC:L/...)` is split into the score and the vector | Optional |
| `Non-running Kernel` | Yes when it is in a kernel that isn't running. Shown as a flag | Optional |
| `OS` | Shown when CMDB has no OS for the server | Optional |

`Hostname` is also accepted for `Asset Name`.

### Qualys columns read

Herald reads only these columns. The rest of the Qualys export (QDS, RTI, MITRE ATT&CK and so on) is ignored.

| Column | Used for | Required |
|---|---|---|
| `Asset Name` | Matched to the MFS12 server | **Yes** |
| `QID` | Matched to the MFS12 QID | **Yes** |
| `Solution` | How to fix it | **Yes** |
| `Results` | What Qualys found. Kept to the first 4,000 characters | Optional |
| `Port`, `Protocol` | Shown as `443/TCP`. Several rows for one server + QID are combined | Optional |
| `CVE` or `CVE ID` | Listed with links, if the export has the column | Optional |

Herald tells MFS12 and Qualys files apart from their columns: a file with a `Solution` column is Qualys.

### CMDB columns

Herald keeps **every** CMDB column and shows them on the server's page. These are the ones it acts on:

| Column | Used for | Also accepted as |
|---|---|---|
| `name` | Identifies the server, ignoring capitals. **Required** | `Asset Name` |
| `u_id` | The App ID that owns the server. One App ID per server | `AppID`, `App ID` |
| `fqdn` | A second name to match scans against | |
| `u_environment` | Environment, for filters and email | `Environment` |
| `sys_class_name` | Class: Windows Server, Linux Server, ESX Server, Hyper-V, Storage Server, Load Balancer | |
| `ip_address`, `os`, `os_version` | Shown in lists and emails | |
| `owned_by`, `managed_by` | Shown for reference only. They are **not** emailed | |
| `operational_status`, `company`, `asset`, `location`, `support_group` | Shown on the server's page | |

### Dates

MFS12 exports dates month first, such as `1/8/2026 8:00:00 AM`. Herald works out the order from each file: one date
such as `1/15/2026` proves it. If every date in a file could be read either way, the file is refused until you choose
**Month first** when uploading. Qualys dates such as `Nov 11, 2026 09:07 AM` and CMDB dates are never ambiguous.

## 9.3 Monthly: upload the CMDB report

**Who:** Administrator or Superadmin. **Where:** **Servers > CMDB inventory**.

![The CMDB preview, one line per new server](images/servers-cmdb-preview.png)

1. Export the server report from ServiceNow with the columns in [9.2](#cmdb-columns).
2. Choose the file and click **Upload and preview**. Herald reads it in the background, which takes about 15 seconds
   for 50,000 servers. The page updates by itself.
3. Check the preview:

   | Tab | Means |
   |---|---|
   | **New** | Servers Herald doesn't have yet. A server first found in a scan says so, and will be linked |
   | **Updated** | Servers whose details changed. The changed columns are shown as old → new |
   | **Unchanged** | Nothing changed |
   | **Rejected** | Rows Herald can't use. **Rejected rows** downloads them with the reason |

   The cards also show how many servers **get a different App ID**, and an alert lists App IDs that are **new to
   Herald**. Those are added to **Applications** without contacts, so add their team emails before notifying.
4. Click **Apply**. About 17 seconds for 50,000 servers.

### Rules

- **Servers missing from the file are left as they are.** A partial file is safe. To retire a server, its
  vulnerabilities simply stop appearing in MFS12.
- **The same name twice** counts once if the rows are identical, even if only the capitals differ. If the rows differ,
  both are rejected: correct the duplicate in CMDB.
- A `u_id` with `/`, or with more than one App ID, is rejected.
- **CMDB's App ID always wins.** A server with a `u_id` can't be reassigned by hand. A server with an empty `u_id`
  keeps any App ID given to it by hand.
- If another CMDB file was applied after this preview was made, **Apply** is refused. Upload the file again.

## 9.4 Weekly: upload MFS12 and Qualys

**Who:** Administrator or Superadmin. **Where:** **Servers > Upload MFS12 / Qualys**.

<a id="server-upload-rules"></a>

### Upload rules

> **MFS12 is treated as the complete current list.** When you finalize, every open server vulnerability that isn't in
> the upload is marked **remediated**, including all vulnerabilities of servers missing from the upload. So:
>
> - **Upload every batch of the MFS12 export**, unfiltered. Never upload only Critical, or only one environment.
> - Enter the **Power BI row total**, so Herald can confirm every batch is in.
> - If you only want to add new vulnerabilities, tick **Apply new and changed vulnerabilities, but mark nothing
>   remediated** when finalizing.

### Step by step

![A draft server import with its preview](images/servers-import-draft.png)

1. **Upload the MFS12 file.** If the export is split into batches, add each one with **Add MFS12 batch or Qualys
   file**. Herald keeps the newest `Last Detected` when the same server + QID appears twice.
2. **Add the Qualys file** if you want Solution and Results in Herald. Without it, vulnerabilities keep the details
   they already have.
3. **Enter the Power BI total** of MFS12 rows and click **Save total**. Herald shows a green tick when it matches its
   count of unique server + QID rows.
4. **Review what will change:**

   | Line | Means |
   |---|---|
   | **New vulnerabilities** | Server + QID not in Herald yet |
   | **Still open** | Already open, and listed again |
   | **Reopened** | Was remediated, and is listed again |
   | **Marked remediated** | Open, but no longer in MFS12 |
   | **Servers missing from this import** | Servers whose open vulnerabilities will all be marked remediated |

   Below it, **How servers were matched to CMDB** counts each matching rule (see [9.5](#95-how-server-names-are-matched)),
   lists names that match more than one CMDB server, and **Qualys details** shows how many vulnerabilities get a
   Solution. **Will be marked remediated** lists them, and **Download full list** saves them all.
5. **Finalize** or **Discard**. Finalizing 100,000 vulnerabilities takes about 15 seconds.

### Safety checks

Herald won't mark anything remediated until these are satisfied:

| Check | What you do |
|---|---|
| The Power BI total doesn't match, or isn't entered | Upload the missing batches, or give a reason |
| The upload's newest `Last Detected` is older than Herald's | Check it is the latest export, or give a reason |
| More than 20% of open vulnerabilities would be remediated | Type `REMEDIATE` to confirm |

Herald also stops remediation by itself when it could be wrong:

- **A failed MFS12 file**, or **a row with no server name**, means nothing is remediated in this import.
- **A rejected row** (for example, a missing QID) means nothing is remediated **on that server**.
- An import with only a Qualys file can't be finalized.

After finalizing, Herald runs the [routing rules](10-resolver-teams.md#107-routing-rules) on the server
vulnerabilities, and a vulnerability that was remediated and is now **reopened** counts again, even if a false positive
covered it.

## 9.5 How server names are matched

Server names in MFS12 and CMDB don't always look the same: one may be `srv01`, the other `SRV01.corp.local`. Herald
ignores capitals and tries these, in order:

| Order | Rule | Example scan name | Matches CMDB server |
|---|---|---|---|
| 1 | The exact CMDB `name` | `LAB-WIN-001` | `lab-win-001` |
| 2 | The CMDB `fqdn` | `lab-win-001.example.internal` | `lab-win-001` with that FQDN |
| 3 | The short name (before the first dot), **only if one CMDB server has it** | `db01` or `db01.dmz.local` | `db01.corp.local` |

**Herald never guesses.** A name that matches no CMDB server, or more than one (such as `app01` when CMDB has
`app01.a.local` and `app01.b.local`), is added as its own server, marked **not in CMDB** and **unassigned**. The server's
page explains which CMDB servers it matched.

When a later CMDB upload adds a matching server, Herald **links the two automatically**: the vulnerabilities move to the
CMDB server, and the next weekly upload shows them as **still open**, not new.

## 9.6 Unassigned servers

**Who:** Operation and above. **Where:** **Servers > Unassigned servers**.

![Unassigned servers, ready to be given an App ID](images/servers-list.png)

A server is unassigned when CMDB has no `u_id` for it, or it isn't in CMDB. Its vulnerabilities can't be emailed until
it has an App ID.

1. Tick the servers. Servers with a CMDB App ID can't be ticked.
2. Search for the App ID in the box and choose it.
3. Click **Assign selected**.

To undo, choose **Remove assignment**. Every change is recorded in the server's **Assignment history**. The better fix
is usually to add the server, or its `u_id`, in CMDB: CMDB's value then takes over.

## 9.7 The pages

| Page | Where | What it shows |
|---|---|---|
| **Server dashboard** | **Dashboard**, then the **Servers** switch | Open, Critical, High, actively exploited (KEV), past SLO, remediated, by severity, class and environment, unassigned servers, follow-ups, top 10 applications |
| **Servers** | **Servers > Servers** | Every server you may see, with its App ID and open counts. Tabs: with open vulnerabilities, unassigned, not in CMDB, all |
| **Server page** | Click a server | Ownership, CMDB details, the full CMDB record, its vulnerabilities (with **Handled by**), assignment history |
| **Applications, Servers tab** | **Applications**, then the **Servers** tab | Every App ID with servers and its server counts, with bulk sending of server vulnerabilities |
| **Application, Servers tab** | **Applications**, then an App ID, then **Servers** | The app's servers (10 per page, with a search box), its server vulnerabilities, its server follow-up and the 3 latest server notifications |

![The Servers tab of an application](images/servers-app-tab.png)

![The server dashboard](images/servers-dashboard.png)

On an application's **Servers** tab, the server list shows 10 servers per page, those with KEV and Critical
vulnerabilities first. When there are more than 10, a search box appears: type part of a **server name**, **FQDN**,
**IP address**, **environment**, **class** or **OS**, and click **Search**. Capitals don't matter, and the heading shows
how many match, such as **(1 of 120)**. **Clear** shows them all again. Searching or paging the server list doesn't
change the vulnerability list below it. **Open in the Servers list** shows the same servers on the **Servers** page,
where you can filter further or assign servers.

In every vulnerability list, click a title to see its **CVEs**, **ports**, **CVSS vector**, **Solution** and
**Results**. Filters cover status (including **Waiting for FP approval**, **False positive** and **Risk accepted**),
severity, environment, KEV, past SLO and **Handled by**. **Export CSV** on the application's Servers tab downloads the
filtered list with the server's details.

On an application's **Servers** tab, the summary card says how many vulnerabilities **aren't counted** because of an
approved false positive or risk acceptance, and how many wait for approval. The **Handled by** column says whether the
application team or a resolver team fixes each one, and the bar above the table hands ticked ones to a team or asks
for a false positive (see [6.9](06-user-guide.md#act-on-ticked-vulnerabilities)).

The **Applications** page has a **Servers** tab (**Applications**, then **Servers**) with one row per App ID that has
servers: how many of its servers have open vulnerabilities, open Critical and High, KEV, past SLO, remediated, the
server follow-up and the last server email. It never mixes in container counts. See
[6.7](06-user-guide.md#67-managing-applications).

![The Servers tab of the Applications page](images/applications-servers.png)

Users with the **User** role see only the servers of applications where their email is a contact, as for containers.

## 9.8 Notifying teams about server vulnerabilities

The flow is the same as for containers ([6.10](06-user-guide.md#610-notifying-teams-and-following-up)): the
**support team** first, reminders, then **escalation to the application owner**. Server vulnerabilities have their
**own follow-up**, so an application can have a container follow-up and a server follow-up open at the same time.

- **One application:** open its **Servers** tab and click **Send to support** (or **Send reminder**). The email is
  queued and the page shows its progress (see [Send a notification](06-user-guide.md#send-a-notification)).
- **Several applications:** on **Applications**, open the **Servers** tab, tick them, and click **Send server
  vulnerabilities to support**. This starts a batch whose page shows each email as it goes out (see
  [Follow a bulk send](06-user-guide.md#send-batches)). The **Servers** tab can filter by follow-up status, KEV and past SLO first. The
  follow-up numbers on the server dashboard open this tab already filtered.

![A server vulnerability email (fake data)](images/servers-email.png)

The email lists:

- how many vulnerabilities and servers there are, and a highlighted box for any that are **actively exploited (KEV)**;
- counts by severity, and how many are past their SLO date;
- each server with its environment and number of vulnerabilities;
- the **10 most urgent**: KEV first, then by severity and SLO date;
- **Handled by other teams**: how many each resolver team handles (only when application teams see handed-over
  vulnerabilities, see [10.6](10-resolver-teams.md#106-what-application-teams-see));
- **Not included**: up to 10 vulnerabilities an approved false positive or risk acceptance covers, and how many others
  wait for approval;
- the full list of what the application team must fix as an attached CSV, with Solution for each vulnerability.

`owned_by` and `managed_by` from CMDB are never emailed: they are for reference.

The **Notification log** has a **Module** column and filter, so you can see container and server emails apart.

Resolver teams are emailed about their server vulnerabilities from **every** application in one email, grouped by QID
and by application, with an **App ID** column in the CSV. See [10.8](10-resolver-teams.md#108-emailing-a-team).

### Routing rules for servers

Server rules can match on **QID**, **Title**, **Port**, **Solution**, **Server**, **Environment**, **OS** and **App ID**.
Common examples:

| Rule | Condition | Team |
|---|---|---|
| CrowdStrike sensor | Title contains any of `CrowdStrike` | Security Agents |
| Qualys Cloud Agent | QID is one of `380002` | Security Agents |
| Splunk forwarder | Title contains any of `Splunk` | Splunk Team |
| Network devices | Title contains any of `Cisco IOS` | Network Team |

See [10.7](10-resolver-teams.md#107-routing-rules) for how rules are ordered, previewed and applied.

## 9.9 How it is built

This section is for developers. The module is a separate Django app, `servers`, that reuses Herald's foundations.

### Code

| File | What it does |
|---|---|
| `servers/columns.py` | The MFS12, Qualys and CMDB columns and their accepted names |
| `servers/models.py` | The tables below |
| `servers/parsing.py` | Reads MFS12 and Qualys with the container reader (`vulns.parsing.StreamParser`), and reads CMDB |
| `servers/matching.py` | The name-matching rules in [9.5](#95-how-server-names-are-matched) |
| `servers/inventory.py` | CMDB preview and apply, including linking scanned servers to CMDB |
| `servers/lifecycle.py` | Draft imports: staging, preview, safety checks and finalize |
| `servers/assignment.py` | Manual App IDs and the server list filters |
| `servers/summaries.py` | Precomputed counts for the dashboard and lists |
| `servers/notify.py` | The server email and its CSV attachment, leaving out handed-over and approved findings |
| `servers/views.py`, `servers/urls.py` | The pages |
| `templates/servers/`, `templates/emails/server_notification.*` | What users see |

The module shares code with containers: `vulns/parsing.py` (the reader takes any set of columns),
`vulns/followups.py` (each follow-up has a module), `vulns/jobs.py` (the job types), `vulns/batches.py` (queued
emails), and `vulns/teams.py`, `vulns/routing.py` and `vulns/dispositions.py`, which work on either module through
`teams.finding_model(module)`.

### Data model

```mermaid
erDiagram
    Application ||--o{ Server : "App ID"
    Server ||--o{ ServerFinding : has
    Server ||--o{ ServerAssignment : history
    ServerImport ||--o{ ServerImportFile : files
    ServerImport ||--o{ ServerFinding : "remediated by"
    InventoryImport ||--o{ InventoryRow : rows
    Application ||--o{ FollowUp : "one open per module"
    ResolverTeam ||--o{ ServerFinding : handles
    RoutingRule ||--o{ ServerFinding : "handed over by"
    Disposition ||--o{ ServerFinding : "stops counting"
```

| Table | Holds |
|---|---|
| `servers_server` | One row per server. `app_id` is CMDB's `u_id`, else the manual App ID. Every CMDB column is kept in `cmdb` (JSON); the useful ones are also columns. Open counts are precomputed |
| `servers_serverfinding` | One row per server + QID, unique. Status, dates, SLO, KEV, CVSS, Qualys details. `resolver_team`, `team_locked` (set by a hand-over by a person) and `routing_rule` say who fixes it; `disposition` points to the approved false positive or risk acceptance that stops it counting |
| `servers_serverassignment` | Who gave which server an App ID by hand |
| `servers_serverimport`, `servers_serverimportfile`, `servers_serverrejectedrow` | Weekly imports, their files and unreadable rows |
| `servers_stagedserverfinding`, `servers_stagedqualysrow`, `servers_serverplannedremediation` | Draft data. Emptied when a draft is finalized or discarded |
| `servers_serversummary` | Counts by App ID, environment, class, severity, KEV, status and `handed_over`. Status is `false_positive` or `risk_accepted` for open findings an approval covers |
| `servers_inventoryimport`, `servers_inventoryrow` | CMDB uploads and their preview rows |
| `vulns_followup.module`, `vulns_notification.module` | `containers` or `servers`. Existing rows are `containers` |

### Import pipeline

1. **Upload:** the file is saved, and a `server_parse` job is queued.
2. **Parse (worker):** the file type is detected from its header, then read in batches of 5,000 rows. MFS12 rows are
   bulk-copied into staging, keeping the newest `Last Detected` per server + QID. Qualys rows are copied as they are.
3. **Plan (worker):** every server name is matched in Python, then PostgreSQL temporary tables work out new, still
   open, reopened and remediated vulnerabilities, combine Qualys rows per server + QID, and apply the protections.
4. **Finalize (worker):** in one transaction, unmatched servers are created, vulnerabilities are inserted and updated,
   missing ones are remediated, and staging is emptied. Then the summaries are rebuilt.

CMDB uploads run as `cmdb_read` and `cmdb_apply` jobs. Reading uses two passes over the file, so 50,000 rows use
under 100 MB of memory. The daily summary refresh also rebuilds server counts, so past-SLO numbers stay current.

Every full rebuild of the server summaries (after a finalize, a CMDB apply, an assignment, and each day) first runs the
routing rules, then ends expired approvals and extends app-wide ones to new matches, then counts.

### Database migrations and rollback

- `servers/0001_initial` creates the server tables.
- `vulns/0009_follow_up_modules` adds `module` to follow-ups and notifications, with a **database default** of
  `containers`. So the previous Herald version can still write follow-ups if the code is rolled back without
  undoing this migration. Its server tables are simply unused.
- `servers/0002_resolver_teams` adds `resolver_team` and `team_locked`; `0003_summary_handed_over` adds the summary
  column; `0004_dispositions` adds `disposition`; `0005_routing_rules` adds `routing_rule`. All are additive, with
  defaults, so they don't need undoing to roll the code back. See [4.6](04-operations.md#46-updating-herald).

## 9.10 Tested scale

Measured on a laptop with the worker limited to **384 MB**, using fake data at the stated volumes:

| Task | Result |
|---|---|
| CMDB preview, 50,000 servers | 14 seconds, worker peak 87 MB |
| CMDB apply, 50,000 servers | 17 seconds, worker peak 73 MB |
| Read 100,000 MFS12 rows and 100,000 Qualys rows, then preview | About 24 seconds, worker peak 100 MB |
| Finalize, first week (100,000 new) | 14 seconds, worker peak 108 MB |
| Finalize, a following week (100,000 still open) | 11 seconds, worker peak 110 MB |
| Server dashboard, servers list, application Servers tab | 0.1 to 0.5 seconds |

## 9.11 Limits and known gaps

| Limit | What it means | Workaround |
|---|---|---|
| A filtered or partial MFS12 upload can wrongly close vulnerabilities | The same risk as **D1** for containers, but wider: whole servers missing from MFS12 are closed | Follow the [upload rules](#server-upload-rules). The Power BI total, the date check and the 20% confirmation guard it |
| Remediated server vulnerabilities are kept in full | **Retention** in Settings applies to containers only | At 100,000 rows a week this grows slowly. Add retention for servers if the database grows large |
| Renaming a server in CMDB creates a new server | The old one keeps its history until its vulnerabilities stop appearing | Rename in CMDB and MFS12 in the same week |
| Uploads are manual | There is no direct link to ServiceNow, Power BI or Qualys | Upload as described above |
| `owned_by` and `managed_by` aren't validated | They are shown as written in CMDB | — |
| Deleting an application doesn't change its servers | Its servers keep the App ID, and a later CMDB upload registers the App ID again | Correct the `u_id` in CMDB |
