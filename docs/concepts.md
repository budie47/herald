# How Herald Works

This page explains the core domain concepts the rest of the documentation relies on: where data comes from, how Herald resolves who owns and who fixes each finding, how findings move through their lifecycle, and how SLO, Not seen, exceptions, and roles work. For the engineering implementation behind these rules, see [Architecture](architecture.md).

---

## 1. The three data sources

Herald reads three file-based reports. There is no live connection to the scanners or to CMDB — nothing goes live until an Administrator previews and applies an import.

| Report | What it provides |
|---|---|
| **CMDB servers** (ServiceNow export) | Server inventory with App ID (`u_id`), CI ID (`u_ci_global_id`), FQDNs, IP addresses, OS and version, environment, and operational/install status |
| **Salus** (cloud vulnerabilities) | Cloud findings on deployed images, container images, cloud hosts, and serverless functions — including AWS account / Azure subscription, App ID, SLO date, OS end of life, and OMNI contacts |
| **Qualys** ("Asset Vuln Datalist") | Server findings per Qualys host (`Asset Id`) and `QID`, including severity, status, detection type, ports/protocols, QDS, TruRisk, CISA KEV (from RTI), solution, and results |

From these reports Herald maintains:
- **Applications**, identified by case-insensitive **App ID** (cannot contain `/`, `,`, `;`, or spaces), with **contacts** in 8 roles (`Support team`, `Application owner`, `Technical`, `Business`, `CMS`, `Group`, `Financial`, `Also notify`).
- **Servers** (from CMDB) and **Cloud accounts** (AWS, Azure, GCP, Other — from Salus or added manually).
- **Findings**: **Cloud findings** (one per Salus `Alert ID`) and **Server findings** (one per Qualys host + `QID`, combining multiple ports into a single row like `443/TCP, 3389/TCP`).

---

## 2. Who owns a finding

Ownership is the heart of Herald. Every finding belongs to **one application**, or is explicitly flagged as **reaching nobody**.

```mermaid
flowchart LR
    subgraph Cloud["Cloud Finding (Salus)"]
        CF[Salus Alert] --> C1{Has alert App ID?}
        C1 -->|Yes| AppC[Application]
        C1 -->|No| C2{Cloud account has App ID?}
        C2 -->|Yes| AppC
        C2 -->|No| UnC["Unassigned<br/>(Reaching nobody)"]
    end

    subgraph Server["Server Finding (Qualys)"]
        SF[Qualys Host + QID] --> S1{"Match to CMDB Server<br/>1. Manual match<br/>2. Hostname<br/>3. Unique IPv4"}
        S1 -->|No match / ambiguous| UnH["Unmatched Host<br/>(Reaching nobody)"]
        S1 -->|Matched| S2{"Server has App ID?<br/>(CMDB u_id or manual)"}
        S2 -->|Yes| AppS[Application]
        S2 -->|No| NoA["Server without App ID<br/>(Reaching nobody)"]
    end
```

- **Cloud finding rules:**
  1. Uses the App ID on the Salus alert (`finding`).
  2. Otherwise falls back to the App ID assigned to its cloud account in Herald (`account`).
  3. Otherwise **Unassigned** (reaches nobody). Assigning an App ID to the cloud account later moves all of its unassigned findings immediately.
- **Server finding rules:**
  1. Matches the Qualys host to a CMDB server: **manual match** in Herald always wins and survives later imports; otherwise matches by **name** (ignoring case and domain suffix); otherwise by **IPv4** when exactly one CMDB server holds that IP.
  2. Inherits that server's application. CMDB's `u_id` always wins; if CMDB has none, staff can assign an App ID manually and it stays until CMDB fills it in.
  3. Unmatched hosts and servers without an App ID reach nobody.

Yellow menu badges on **Cloud** and **Servers** count every gap where findings reach nobody so staff can close them quickly.

---

## 3. Who fixes a finding (Resolver teams)

By default, an application's own team fixes its findings. Some findings — such as security agents, OS patching, network appliances, or shared cloud platform components — are fixed by another specialist group (**resolver teams**).

A finding can be **handed to a resolver team** manually by staff or automatically by a **routing rule**. Its owning application (App ID) **does not change**, while:
- The **resolver team's** email lists the finding in full (across all applications it affects).
- The **application team's** email excludes it from their action count and mentions it under **"Handled by other teams"**.
- Every page and list tags the finding with the fixing team.

**Humans always win over rules:** imports never undo a hand-over, and routing rules never touch a finding placed by a person (`team_locked`) until someone explicitly selects **Let the routing rules decide**.

---

## 4. The life of a finding

A finding is always **Open** or **Remediated** — Herald never deletes findings.

```mermaid
stateDiagram-v2
    [*] --> Open : First seen in import
    Open --> Remediated : Newer scan omits alert/QID<br/>(or Qualys Status = FIXED)
    Remediated --> Open : Seen again in newer scan<br/>(Reopened; approved disposition cleared)
```

- **Cloud (Salus):** Remediated when a newer scan of the same `(account, asset_id)` no longer lists the alert; **reopened** if it returns later.
- **Server (Qualys):** Respects Qualys's own `Status` (`FIXED` closes; `NEW`, `ACTIVE`, `REOPENED` keep/reopen). A newer scan of the same host without the QID also closes it.

### Safe-closing rules (D1 protection)
Imports are designed so partial or bad exports never wipe out real findings:
1. **Filtered-export protection:** Only severities present in the uploaded file (and, for Qualys, only detection types present in the file) can be implicitly closed. Uploading a High-only export never closes Critical findings.
2. **Rejected rows never prove remediation:** If a row fails validation, neither that alert nor its asset (when the ID is unreadable) is closed.
3. **Older rows are skipped:** Rows older than what Herald already has are skipped, so re-uploading an older report changes nothing.

---

## 5. SLO, Not seen, retired servers, and counting

- **SLO (Service Level Objective):** The target fix date.
  - **Cloud findings** keep the `SLO Date` reported by Salus.
  - **Server findings** compute `First Detected + severity SLO days` from **Settings > Findings policy** (defaults: Critical **15**, High **30**, Medium **90**, Low **180** days; Info has no SLO).
  - An open, counted finding past its SLO date is **Past SLO**.
- **Not seen:** An open finding whose scanner `last_seen` date is older than **Not seen after** (default **90 days**), indicating the asset may be decommissioned or no longer scanned.
- **Counted vs Not counted:** Open findings count in dashboards, SLO metrics, API summaries, and emails **unless** they are covered by an **approved** false positive or risk acceptance. Pending requests still count; approved findings remain visible and tagged until their review date (or until a remediated finding reopens).
- **Retired servers:** Findings on servers CMDB marks `Retired` or `Non-Operational` are excluded from notification emails, while their pages display a warning if Qualys still detects them.

---

## 6. Severity

Both cloud and server findings use the same five normalized levels and colour palette everywhere:

| Level | Value | Meaning |
|---|---|---|
| **Critical** | `5` | Highest urgency (default server SLO: 15 days) |
| **High** | `4` | High urgency (default server SLO: 30 days) |
| **Medium** | `3` | Medium urgency (default server SLO: 90 days) |
| **Low** | `2` | Low urgency (default server SLO: 180 days) |
| **Info** | `1` | Informational (no SLO) |

---

## 7. Roles

| Role | Summary |
|---|---|
| **User** | Sees only applications where their email is a contact (plus their servers, cloud accounts, and findings) and resolver teams their email is on. Can request false positives / risk acceptances on those findings. |
| **Operation** | Sees everything across Herald. Fixes ownership gaps (adds/assigns cloud accounts, assigns servers, matches Qualys hosts), hands findings to resolver teams, and views notifications. |
| **Administrator** | Everything Operation can do, plus: registers/edits/deletes applications and contacts, uploads & applies imports, sends emails & manages follow-ups, manages resolver teams & routing rules, approves/rejects/renews/revokes other people's false positives, manages settings, service accounts, webhooks, and views the audit log. |
| **Superadmin** | Everything, including managing users and assigning roles. |

See [Technical reference — Roles and capabilities](reference.md#3-roles-and-capabilities) or **Settings > Roles** in Herald for the exact 15-capability matrix.

---

## 8. Prepared totals and history

- **Prepared totals:** The dashboard (web + API `/dashboard`) and finding counts on the Applications list read small summary tables (`FindingTotal`, `WeeklyFlow`) refreshed in the background after every import, ownership change, routing/disposition change, policy edit, and daily date rollover. This keeps them instantaneous at millions of rows. Detail pages and API `/summary` endpoints always count live.
- **Complete history:** Nothing important is lost — every sign-in, settings change, user edit, API refusal, ownership edit, and import is written to the append-only **Audit log**; findings keep their **Who fixes it** (`TeamChange`) history; dispositions keep every decision event and evidence file; follow-ups keep every email, response, and internal remark.
