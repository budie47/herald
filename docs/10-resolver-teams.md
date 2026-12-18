# 10. Resolver teams and routing rules

Some vulnerabilities on an application aren't fixed by the application's own support team. An outdated CrowdStrike
sensor is fixed by the security agents team; TLS settings on a load balancer by the network team; system pods on an
AKS cluster by the cloud platform team. Emailing those to the application team wastes everyone's time.

A **resolver team** is a team that fixes vulnerabilities **across many applications**. Herald lets you hand findings to
such a team, by hand or automatically with **routing rules**. The team then gets one email covering all its
applications, with its own follow-up, while each application keeps every finding on its pages.

## 10.1 How it works

```mermaid
flowchart LR
    I[Import or daily refresh] --> R{Routing rules<br/>top to bottom}
    R -->|First rule that matches| T[Resolver team]
    R -->|No rule matches| A[Application team]
    P[Person ticks findings<br/>and gives a reason] -->|Hand to a team| T
    P -->|Back to App team| A
    T --> TE[Team email and follow-up<br/>across every application]
    A --> AE[Application email<br/>counts what teams handle]
```

- **A finding always stays on its application.** Its application page lists it, with **Handled by** saying who fixes it.
- **Only one team handles a finding at a time**: the application team or one resolver team.
- **A hand-over by a person always wins.** Rules never move a finding someone handed over or handed back. Imports never
  undo it either.
- **Every change is recorded** with who (or which rule) made it, when, and why.
- Hand-overs work the same way for **container** and **server** vulnerabilities.

## 10.2 Who can do what

| Action | Superadmin / Administrator | Operation | User |
|---|:---:|:---:|:---:|
| See every team and its page | Yes | Yes | Only teams whose emails include theirs |
| Hand findings to a team, or back | Yes | Yes | No |
| Add, edit and delete teams | Yes | No | No |
| Email a team, remind, escalate, close its follow-up | Yes | No | No |
| Record a team's response and add remarks | Yes | Yes | No |
| Add, change, reorder and delete routing rules | Yes | No | No |

A User whose email is on a team (team email, escalation contact, or additional email) sees that team's page, its
findings across every application, and can [ask for a false positive](11-false-positives.md) on them.

## 10.3 Add a team

*Administrators.* Go to **Resolver teams** and click **Add team**.

![Add resolver team](images/team-form.png)

| Section | Field | Notes |
|---|---|---|
| **Team** | **Team name** | Unique, ignoring capitals |
| | **Description** | What the team handles, for example "CrowdStrike, Qualys Cloud Agent and Tanium on all servers". Shown on the list and searchable |
| **1. Team** | **Team email** | Receives the team's notifications. **Needed before Herald can email the team** |
| **2. Escalation contact** | Name and email | Receives escalations, usually the team lead |
| **3. Additional** | **Additional emails** | Copied on every email |

Emails are entered as chips, as on the application form. The team's emails also decide which Users can see the team.

## 10.4 The Resolver teams page

![Resolver teams](images/teams.png)

The cards at the top cover every team you can see:

| Card | Shows |
|---|---|
| **Open with teams** | Open findings that resolver teams handle, split into server and container |
| **Past SLO** | How many of those are past their SLO date, and across how many teams |
| **Follow-ups overdue** | Team follow-ups with no response for 5 days, and the one waiting longest |
| **How work arrives** | How many findings routing rules handed over, and how many were handed over by hand |

The list has a search box (name, email, or what they handle) and two filters: **All** and **Needs attention**. A team
needs attention when it has findings past SLO, an overdue follow-up, or no team email.

| Column | Shows |
|---|---|
| **Team** | Name and description |
| **Contacts** | The team email and the escalation contact |
| **Gets work by** | **N rules** (enabled routing rules that send work to it) and **+ N by hand** |
| **Open** | Open server and container findings it handles, each linked to the team page |
| **Past SLO** | How many of them are past SLO |
| **Follow-up** | The next step: **Not emailed yet** with **Email team**, **Awaiting response**, **Overdue · N days** with **Escalate**, or **Nothing to send** |

The **⋯** menu on each row has **Open team**, **Emails sent** (the Notification log filtered to the team), and for
Administrators **Edit team**, **Add a routing rule**, and **Delete team**.

Administrators also see the **Routing rules** tab next to **Teams**, with how many rules are on.

## 10.5 Hand vulnerabilities to a team

*Operation, Administrators, and Superadmin.* On an application's page (either tab) or a team's page:

1. Tick the findings in the vulnerability table. You can tick up to **500** at a time.
2. In **Hand to…**, choose a team, **App team** (to hand them back), or **Let the routing rules decide**.
3. Give a **reason**, for example "Agent patched by the Security Agents team". It's required and kept in the history.
4. Click **Reassign**.

![Handing three findings to Security Agents](images/reassign.png)

- A finding handed over or back by hand is **fixed in place**: no routing rule moves it, and imports keep it.
- **Let the routing rules decide** removes that lock. The rules run on those findings at once, and the message says how
  many changed team.
- Administrators can tick **and make a routing rule** before reassigning. After the hand-over, the rule editor opens
  filled in with the ticked findings' QIDs (servers) or CVEs (containers) and the chosen team, so findings like these
  found later go to the team too. Nothing is saved until you click **Save and apply** there.
- Hand-overs change counts at once: the dashboards and lists are rebuilt straight after.

### A finding's history

In the **Handled by** column, **why** opens the finding's history: every hand-over, by whom or by which rule, and the
reason.

![Who handles this vulnerability](images/finding-history.png)

## 10.6 What application teams see

**Settings > General > Show handed-over vulnerabilities to application teams** decides what **Users** (application
team members) see. Administrators and Operation always see everything, because they manage the hand-overs.

| | **On** (default) | **Off** |
|---|---|---|
| Application pages | Every finding, including ones a team handles, read-only, with who handles them | Only findings their own team must fix |
| Dashboard, Applications list, counts | Count everything on their applications | Count only what their own team must fix |
| CSV exports | Everything | Only their own team's findings |
| Application email | Lists only their own team's findings, and counts the rest under **Handled by other teams** | Lists only their own team's findings, with no **Handled by other teams** section |

In both cases, the application **email** never lists findings a resolver team handles, and an application whose open
findings are all with resolver teams can't be emailed.

## 10.7 Routing rules

*Administrators.* A routing rule hands matching findings to a team automatically. Typical rules:

- Server QIDs whose title contains **CrowdStrike** go to **Security Agents**.
- Container findings on **Azure** in the **kube-system** namespace go to **Azure Platform**.

Open **Resolver teams > Routing rules** (the address is `/settings/routing/`).

![Routing rules](images/routing-rules.png)

| Column | Shows |
|---|---|
| **Order** | Its position. Use the arrows to move a rule up or down |
| **Rule** | Its name. Click to edit |
| **Applies to** | **Servers** or **Containers** |
| **When** | Its conditions, joined by **AND** |
| **Send to** | The team |
| **Open now** | Open findings it hands over today |
| **On** | Turn the rule on or off |

### How rules are applied

1. **Rules are checked top to bottom, and the first rule that matches wins.** Put specific rules above general ones.
2. **Every condition in a rule must match**; within a condition, **any one value** may match.
3. **What matches no rule stays with the application team.** A finding a rule handed over that no rule matches any more
   (for example after the rule changed) goes back to its application team.
4. **Findings handed over or back by hand are never moved** by a rule.
5. Rules only move **open** findings.

Rules run:

- after every import is finalized (container, server, and CMDB);
- in the daily refresh, so new findings and changes are picked up each day;
- whenever a rule is saved, turned on or off, moved, or deleted, and when a team with rules is deleted. This runs in the
  background, and a note on the rules page shows while it's running;
- after a cloud account is assigned to an App ID or cleared, when a container rule has an **App ID** condition (from
  `db88440`), because its untagged alerts change App ID. This includes accounts a Salus import assigns. A server's App
  ID change runs the server rules the same way.

### Add or edit a rule

Click **Add rule**, or a rule's name to edit it.

![Editing a rule, with its preview](images/routing-rule.png)

| Field | Notes |
|---|---|
| **Name** | For example "CrowdStrike sensor" |
| **Applies to** | **Server vulnerabilities** or **Container vulnerabilities** |
| **When all of these match** | One to 10 conditions: a field, how it must match, and up to 200 values (each up to 300 characters). Press Enter or comma after each value, or paste a list |
| **Send to** | The team |
| **Position** | **First**, or **After** another rule. The first rule that matches wins |
| **Note** | Optional, for example who agreed the rule |
| **On** | Off saves the rule without handing anything over |

| Applies to | Fields |
|---|---|
| **Servers** | QID, Title, Port, Solution, Server, Environment, OS, App ID |
| **Containers** | Provider, Cloud account (ID or name), Environment, Asset type, Namespace, Cluster, Registry, Image, Package, CVE, App ID |

| How it must match | Meaning |
|---|---|
| **is one of** | The whole value equals one of yours, ignoring capitals. For **Port**, a whole port number in the finding's port list |
| **contains any of** | Part of the value contains one of yours, ignoring capitals |

QID and Port values must be numbers.

The **Preview** on the right updates as you type. It shows how many open findings match now and on how many
applications, then where they are today:

| Line | Meaning |
|---|---|
| **Move from application teams** | Will be handed to this team |
| **Already with \<team>** | No change |
| **Taken by an earlier rule** | A rule above this one matches them first, so this rule won't move them |
| **Placed by hand: stay where they are** | Someone handed them over or back by hand, so no rule moves them |

It also lists up to 10 matching findings with who handles them now. Application teams aren't emailed about the move;
the team's next email includes the findings.

Click **Save and apply**. Herald saves the rule and moves the findings in the background. **Delete this rule** at the
bottom removes it.

### Turning a rule off or deleting it

Turning a rule off or deleting it sends the findings it handed over back to their application teams, unless a later
rule matches them. Findings someone handed over by hand stay where they are. Every move is in the findings' history,
with the rule's name.

## 10.8 Emailing a team

*Administrators.* A team's email covers its open findings from **every** application, for one module (servers or
containers) at a time. On the team's page, choose the **Servers** or **Containers** tab and click **Send to team**
(or **Send reminder**). On the teams list, **Email team** and **Escalate** open the team's page on the right tab.

Like an application's email, it's checked at once, queued, and sent in the background, with the **Emails sent from this
page** card showing its progress. It keeps to the **Emails per minute** limit and waits for gaps in a bulk send.

![A team's email](images/team-email.png)

The email has:

- the totals: open, Critical and High, past SLO, actively exploited (servers), and how many applications;
- **By vulnerability**: open findings grouped by QID (servers) or by CVE and package (containers), largest first, with
  how many servers or assets and applications each affects;
- **By application**: how many open findings each App ID has, and how many are past SLO;
- the 10 most urgent findings;
- a **Not included** section for findings an approved false positive or risk acceptance covers;
- every open finding in the attached CSV, with an **App ID** column.

The subject reads, for example, `[Herald] Security Agents: 149 open server vulnerabilities across 40 applications
(149 past SLO)`.

### The team's follow-up

A team has its own follow-up per module, which works like an application's (see
[6.10](06-user-guide.md#track-the-response)): reminders, **Record response**, remarks, **Overdue** after 5 days,
**Escalate to escalation contact** (the team's escalation email, with the team copied), and **Close**. Team emails and
follow-ups appear in the **Notification log**, where you can filter by team.

## 10.9 A team's page

![A resolver team's page](images/team-detail.png)

| Area | Shows |
|---|---|
| **Servers / Containers** tabs | Open counts for each module. Servers is shown first |
| **Contacts** | Team email, escalation contact, additional emails, and what they handle |
| **Summary** | Open, actively exploited (servers), past SLO, remediated, severity, and how many applications and servers or assets |
| **Recent notifications** | The 3 latest team emails, with **View all** |
| **Team follow-up** | Status, timeline, and the follow-up buttons |
| **By vulnerability** and **By application** | The 15 largest groups |
| **Vulnerabilities this team handles** | Every finding, with filters, **Export CSV**, the hand-over bar (to move findings to another team or back), and **Mark as false positive…** |

## 10.10 Delete a team

*Administrators.* Open the team (or use the **⋯** menu) and click **Delete**. Herald shows what will happen first:

- every finding the team handled, open or closed, goes back to its application team and appears in the next application
  email, with a history entry "Team … was deleted";
- its open follow-ups are closed;
- its routing rules are deleted, and the remaining rules run again, so another rule may take some findings.

Its notifications stay in the Notification log.

## 10.11 Common questions

**A rule hands over too much. How do I check before saving?**
The editor's preview shows the count and samples before anything changes. Narrow the rule with another condition, or
put a more specific rule above it.

**Why didn't my rule move a finding?**
Check the preview: a rule above may take it first, or someone handed it over by hand. Use **Let the routing rules
decide** on it to let the rules take it.

**Does handing over change the SLO date?**
No. The finding keeps its dates and status; only who fixes it changes.

**Can a finding be handled by two teams?**
No. One team at a time: the application team or one resolver team.

**What happens when a handed-over finding is fixed?**
It's marked **Remediated** as usual and stays recorded against the team.
