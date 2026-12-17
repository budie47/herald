# How Herald works

This page explains the ideas the rest of the documentation relies on: where data comes from, how Herald decides who
owns a finding, how a finding lives and dies, and what counts. Read it once; the guides link back to it.

## The data

Herald reads three reports. Nothing reaches Herald any other way: there is no live connection to the scanners or to
CMDB.

| Report | What it gives Herald |
|---|---|
| **CMDB servers** (ServiceNow export) | Every server, with its App ID (`u_id`), OS, IPs, environment and status |
| **Salus** (cloud vulnerabilities) | Findings on cloud assets: container images, deployed images, hosts, serverless functions. Each alert names its AWS account or Azure subscription, and often its App ID and contacts |
| **Qualys** ("Asset Vuln Datalist") | Findings on servers, per Qualys host and QID |

From these Herald keeps:

- **Applications**, identified by **App ID** (capitals ignored; no `/`, `,`, `;` or spaces). An application has
  contacts, servers and cloud accounts.
- **Contacts**, each with a role: Support team, Application owner, Technical, Business, CMS, Group, Financial, and
  Also notify.
- **Servers** from CMDB, and **cloud accounts** (AWS accounts, Azure subscriptions) from Salus or added by hand.
- **Findings**: **cloud findings** (one per Salus alert) and **server findings** (one per Qualys host and QID).

## Who owns a finding

Ownership is the heart of Herald. A finding belongs to one application, or to nobody.

**Cloud finding:**

1. The App ID on the Salus alert, if it has one.
2. Else the App ID given to its cloud account in Herald.
3. Else nobody: the finding is **Unassigned** and reaches no one.

Giving a cloud account an App ID later moves its unassigned findings to that application at once.

**Server finding:**

1. Herald matches the Qualys host to a CMDB server: by name (capitals and any domain ignored), else by IPv4 when
   exactly one CMDB server has that address. A match made by hand in Herald always wins and is kept by later imports.
2. The finding belongs to that server's application. CMDB's App ID always wins; a server CMDB gives none can be given
   one in Herald, and keeps it until CMDB gives it one.
3. A host that matches no server is **Unmatched**; a server without an App ID has **No App ID**. Either way the finding
   reaches nobody.

The menu badges on **Cloud** and **Servers** count the places where findings reach nobody, so staff can fix them.

## Who fixes a finding

Usually the application's own team fixes its findings. Some findings are better fixed by another team, such as
security agents, network or a cloud platform team. These are **resolver teams**.

A finding can be **handed to a resolver team** by a person or by a **routing rule**. It still belongs to its
application (the App ID doesn't change), but:

- the resolver team's email lists it, and the application team's email only mentions it ("Handled by other teams");
- it shows the team on every page and list.

What a person decides always wins: imports never undo a hand-over, and rules never move a finding a person placed,
until someone chooses **Let the routing rules decide**.

## The life of a finding

A finding is **Open** or **Remediated**. Herald never deletes one.

- **Cloud**: a finding is remediated when a newer scan of the same account and asset no longer lists it. It is
  **reopened** if it comes back.
- **Server**: Qualys's own status is used (FIXED closes; NEW, ACTIVE and REOPENED are open). A host scanned again
  without the QID also closes it.

Imports are careful about what they close:

- Only severities (and, for Qualys, detection types) present in the file can be closed, so a High-only export never
  closes Critical findings.
- A rejected row is never taken as proof of a fix.
- Rows older than what Herald already has are skipped, so uploading an old file changes nothing.

## SLO, Not seen and counting

**SLO** is the date a finding should be fixed by.

- Cloud findings keep the SLO date Salus gives them.
- Qualys gives none, so a server finding is due a number of days after Qualys first detected it: Critical 15, High 30,
  Medium 90, Low 180 by default (**Settings > Findings policy**). Info findings have no SLO.
- An open finding whose SLO date has passed is **Past SLO**.

**Not seen** is an open finding the scanner hasn't reported for 90 days (configurable). Its asset may be gone or no
longer scanned.

**Counted or not.** Open findings count in emails, SLO figures, dashboards and summaries, unless an Administrator
approved them as a **false positive** or **risk accepted**. Those stay open and visible, tagged, but don't count
until their review date. Until a request is approved the findings still count.

**Retired servers.** Server findings on servers CMDB marks retired or non-operational are left out of emails (their
pages warn when Qualys still detects them).

## Severity

Herald uses five severities, the same for both sources and shown in the same colours everywhere: **Critical**, **High**,
**Medium**, **Low** and **Info**.

## Roles

| Role | Can |
|---|---|
| **User** | See only the applications where their email is a contact, with their servers, cloud accounts and findings, and the resolver teams their email is on. Ask for false positives on those findings |
| **Operation** | See everything. Keep ownership up to date: add cloud accounts, give accounts and servers an App ID, match Qualys hosts, hand findings to resolver teams. See notifications |
| **Administrator** | All Operation can, plus: register and edit applications and contacts, upload imports, send emails and manage follow-ups, resolver teams and routing rules, approve false positives and risk acceptances (not their own), email settings, findings policy, service accounts, webhooks, audit log |
| **Superadmin** | Everything, including users and roles |

**Settings > Roles** shows the exact list of capabilities per role.

## Prepared totals

The dashboard (on the page and in the API) and the finding counts on the applications list read **prepared totals**:
small tables counted in the background after every import, ownership change and policy change, and again when the
day changes. This keeps them fast with millions of findings. Both show when the totals were last counted;
Administrators can **Recount** on the dashboard. Everything else, including detail pages and the API's `/summary`
endpoints, counts live.

## History

Nothing important is lost:

- Every sign-in, user, settings, token, ownership and data change goes to the append-only **audit log**.
- Each finding keeps its **Who fixes it** history; each false-positive request keeps every decision; each follow-up
  keeps every email, response and remark.
