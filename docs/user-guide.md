# User guide

How to use Herald day to day: finding what your applications own, what is open, what is late, and who fixes it. What
you see depends on your role (see [Roles](concepts.md#7-roles)); everything here works for every role unless it says
otherwise. For the ideas behind the pages, read [How Herald works](concepts.md) first, or see the
[Documentation hub](README.md).

## Signing in

- Sign in with your email and password, or with **Sign in with \<company sign-in\>** when single sign-on is set up.
- Your first password is temporary: Herald asks you to choose a new one (at least 12 characters, not a common or
  all-numeric password).
- **Forgot password?** emails a link that works for one hour.
- Five failed attempts for one email from one address lock that pair for 15 minutes.
- You are signed out after 8 hours.

The round badge with your initials, at the top right, opens your menu: your email and role, **Change password**, the
**Theme** (Light, Dark or Match my device, remembered in this browser), and **Sign out**.

## Finding your way

The menu across the top:

| Item | What it opens |
|---|---|
| **Dashboard** | Totals and trends for cloud or server findings |
| **Applications** | Every application you can see, with its open findings |
| **Cloud** ▾ | Cloud findings, Cloud accounts, Accounts that need an App ID*, Upload a Salus report** |
| **Servers** ▾ | Server findings, Servers (CMDB), Unmatched Qualys hosts*, Servers without an App ID*, Upload a Qualys or CMDB report** |
| **Teams** | Resolver teams (and their routing rules, for Administrators) |
| **False positives** | False positives and risk acceptances, asked for or decided |
| **Notifications** | Follow-ups, sending, batches and sent emails (staff) |
| **Imports** | Uploading reports (Administrators) |
| **Settings** | Settings, users, service accounts, webhooks, audit log (Administrators) |

\* Staff only. \*\* Administrators only.

Yellow badges on the menu say something needs attention: false positives waiting for approval, imports waiting to be
applied, cloud accounts and servers whose findings reach nobody. On a phone, the menu folds into the ☰ button; your
initials badge stays next to it.

Pages inside **Cloud** and **Servers** repeat the group as tabs under the page title, with counts, so the sibling
pages are one click away.

## Dashboard

Choose **Cloud** or **Servers** at the top right. The dashboard shows:

- **Tiles**: open findings, Critical and High, past SLO, reaching nobody (or, for Users, how many of your applications
  have open findings), Not seen, and remediated in the last 30 days. Every tile links to the matching findings.
- **Open findings by severity**, with the findings that reach nobody underneath.
- **Found and remediated per week** for the last 13 weeks (**Show as a table** gives the numbers).
- **Top 10 applications** by Critical, then High, then all open findings.
- **Follow-ups with application teams** (staff).

Users see only their own applications. The time under the title says when the totals were counted (see
[Prepared totals](concepts.md#8-prepared-totals-and-history)).

## Applications

**Applications** lists every application you can see:

- **Open findings**: cloud and server together, with a bar showing the mix of severities.
- **Past SLO**, and whether it has a **Support** team and an **Owner** among its contacts.
- Its servers and cloud accounts, and where it came from (Added in Herald, CMDB or Salus).

Search by App ID, name, service or contact email. Filter by contacts, source or findings (**Has open findings**, **Has
past-SLO findings**). Sort by most Critical and High (the default), most past SLO, or App ID. The finding counts are
as fresh as the dashboard; the bottom of the list says when they were counted.

Administrators also have **Import** and **Add application** at the top of the list: see the
[Administrator guide](admin-guide.md).

### An application's page

- **Header**: App ID and name, where it came from, portfolio and data classification. Administrators have **Edit**
  and, under **⋯**, CSV downloads and **Delete application**.
- **Tiles**: open findings (cloud and server), Critical or High, past SLO (with how many fall due in the next 7 days),
  remediated in the last 30 days, and the follow-up state.
- **Tabs**:
  - **Cloud findings** and **Server findings**: the first 25 open findings, with the same columns and bulk actions as
    the main lists, and a link to all of them. Findings handed to resolver teams are summed up above the table
    ("Handled by other teams").
  - **Servers** and **Cloud accounts**: what the application owns.
  - **History**: changes to the application and its contacts.
- **Support follow-up** (staff), with **Cloud** and **Server** tabs: the open follow-up's state (Waiting, Team
  responded, Escalated, Overdue), when the team was first emailed, reminders, days waiting, and open findings then and
  now. Below it, a timeline of the latest 10 events: emails sent (with who they went to), reminders, responses,
  remarks, escalations and closes. Administrators have **Record response**, **Add remark**, **Escalate to owner** and
  **Close**.
- **Notifications** (staff), with the same tabs: whether the team was emailed, who the next email goes to (including
  the copy list from **Settings > Email**), and (Administrators) **Send a reminder** or **Notify the team**.
- The tabs move together: choosing **Cloud findings** or **Server findings** switches both cards to that source, and
  switching a card's tab switches the findings too. The page opens on cloud, or on server when only server findings
  are open.
- **Notification contacts**, laid out like the form: Support team (name and emails), Application owner (name and
  email), Additional emails (also notify), and any Group contact from Salus. Contacts that came from Salus are marked
  **Salus**. Administrators change them with **Edit**.
- **Details**: business service, department, portfolio, service area, data classification, source and notes.

## Findings lists

**Cloud > Cloud findings** and **Servers > Server findings** work the same way.

- The chips above the list count open findings by severity, past SLO and not counted; each one filters the list.
- **Search**, **Status** (open by default), **Severity** and **App ID** are always visible. **More filters** opens the
  rest:
  - Cloud: asset type, who fixes it, counted or not, assigned or not, SLO, last scan.
  - Server: detection type, who fixes it, counted or not, owner (host not matched, server without App ID), CISA known
    exploited, SLO, last scan.
- The list updates as you type or choose. **Filtered by** shows each active filter; click × to remove one, or **Clear
  all**.
- Each row shows severity, the vulnerability (with KEV, Reopened, Remediated, the resolver team and false-positive
  tags), the fix, the App ID, where it is, and the SLO date. Past SLO dates are red with an alarm; dates due in the next
  7 days are amber with "in N days".
- **Download these as CSV** downloads the whole filtered list, not only the page.
- Rows per page: 10, 25, 50 or 100.

**Bulk actions.** Tick open findings (or the box in the header for the whole page). A dark bar appears with:

- **Mark as false positive or risk accepted…** (see [Asking for a false positive](#asking-for-a-false-positive)).
- **Hand to a team…** (staff): choose a resolver team, the application team, or **Let the routing rules decide**, and
  give a reason. Tick **and make a routing rule** to open the rule editor filled in with these findings. At most 500 at
  a time.

On a phone, each row becomes a card with labelled values.

## A cloud finding's page

- **Header**: severity, CVE (the arrow opens the advisory), the package and asset type, and the Salus Alert ID (copy
  button). The chips say whether it is open and for how long, the SLO (due today, tomorrow, in N days, or past), and
  whether it counts.
- **Fact strip**: the **application** and where its App ID came from (the alert or its cloud account), **who fixes
  it**, the **cloud account**, and how many **other open findings** are on the same asset.
- **The fix**: the package, its current version and the recommended version, the package path and the image layer
  that added it.
- **Vulnerability**: the description and a link to the advisory.
- **Where it runs**: the image (registry, repository, layer, operating system with its end-of-life date) and the
  runtime (asset type, asset ID, cluster, instance, environment).
- **Timeline**: first seen, last seen, remediated and the SLO date, with the imports that saw them (Administrators).
- **False positive or risk accepted**: whether it counts, requests waiting, earlier requests, and **Ask to mark
  it…**.
- **Who fixes it**: the application team or a resolver team, the hand-over history, and (staff) **Hand to a resolver
  team…**.

## A server finding's page

- **Header**: severity, title, QID (copy button), detection type, category and server. Chips for open and how long,
  **CISA known exploited**, SLO, Ignored in Qualys, and whether it counts.
- **Fact strip**: the **server** (and whether CMDB says it is retired, and how the Qualys host was matched), the
  **application**, **who fixes it**, and the **Qualys risk** (QDS, TruRisk, times detected).
- A warning when the host is **unmatched** (with **Match it** for staff), or when CMDB says the server is **retired**
  but Qualys still detects the finding.
- **Threat**, with Qualys's threat indicators as tags. **Solution**, with the vendor link as a button, the patch
  release date and MITRE ATT&CK details. **What Qualys found**: the detection results, with **Copy**.
- **Detection timeline**: first detected, last fixed, last reopened, last detected, remediated and SLO due.
- **Who fixes it**, the **Qualys host** (name, ID, IPs, OS, ports) and **False positive or risk accepted**, as on a
  cloud finding.

## Cloud accounts

**Cloud > Cloud accounts** lists AWS accounts and Azure subscriptions with their App ID, open findings and **Reaching
nobody**: open findings with no App ID of their own in an account with no App ID. **Need an App ID** shows only the
accounts where that number is above zero, the ones that matter.

An account's page shows:

- **Tiles**: open findings, past SLO, how many open findings **rely on this account's App ID** (they have none of
  their own), and remediated.
- **App ID** (staff can change it). When the account has none, Herald suggests the App ID most of its findings carry
  ("All 33 open findings say APP-1004 · Use it").
- **Open findings by App ID**, the account's details from Salus, and its history.
- The first 15 open findings, with bulk actions.

## Servers

**Servers > Servers (CMDB)** lists CMDB servers with their App ID, environment, IP, status and open findings. A
warning sign marks retired servers that still have open findings. **Servers without an App ID** shows only those with
open findings.

A server's page shows its App ID and where it came from, its details, its open Qualys findings, every CMDB column, and
its history. Staff can give a server an App ID when CMDB gives it none.

**Servers > Unmatched Qualys hosts** (staff) lists Qualys hosts that match no CMDB server, with their open findings
and why they didn't match. Type a CMDB server name and **Match**; Herald keeps that match on later imports. Leave the
name empty to go back to automatic matching.

## Resolver teams

**Teams** lists the resolver teams you can see (Users: the teams whose team email, escalation contact email or Also
notify includes theirs), with each team's contacts. A team's page shows what it handles under its name, its
**Notification contacts** (team email, escalation contact, also notify), its open cloud and server findings from every
application, its follow-ups, and its routing rules.

## Asking for a false positive

When the scanner is wrong, or the business accepts a risk for now, ask for the findings to stop counting:

1. Tick the findings on a list, or open one, and choose **Mark as false positive…**.
2. Choose:
   - **False positive**: a reason and evidence, as up to 5 files of 10 MB (screenshots, PDF, text, Office, email,
     zip) or a link.
   - **Risk accepted**: the approved exception's RITM.
3. Choose what it **applies to**: only these findings, or this QID / CVE on every server or asset of the application,
   including ones found later. Administrators can also choose **everywhere**.
4. Choose a **review date**: 90 days by default, 180 at most.

An Administrator other than you approves or rejects it. You get an email when it is approved, rejected, revoked or
expires, and a reminder 14 days before the review date. Until it is approved, the findings still count.

**False positives** has tabs for **Waiting for approval**, **Approved**, **Expiring in 30 days** and **Rejected,
expired and closed**. A request's page shows what it covers, its evidence and every decision. You can withdraw your own
request while it waits.
