# 11. False positives and risk acceptances

Sometimes a finding shouldn't be fixed, or can't be yet:

- **False positive:** the scanner is wrong. The software isn't installed any more, the vendor backported the fix, or the
  version was detected wrongly.
- **Risk accepted:** the vulnerability is real, but the business has accepted the risk for a while, through the
  exception process (an approved exception **RITM**).

Herald lets anyone who can see a finding ask for it to **stop counting**. An Administrator approves or rejects the
request. Approved findings leave the counts, SLO figures, dashboards and emails until a **review date**, when they count
again unless someone renews the approval. Nothing is ever deleted.

## 11.1 How it works

```mermaid
stateDiagram-v2
    [*] --> Waiting: Someone asks
    Waiting --> Approved: Another Administrator approves
    Waiting --> Rejected: Administrator rejects, with a comment
    Waiting --> Withdrawn: Requester withdraws
    Approved --> Approved: Renewed with a new review date
    Approved --> Expired: Review date passes
    Approved --> Revoked: Administrator revokes, with a comment
    Approved --> Cleared: Every finding was fixed and came back
    Rejected --> [*]
    Withdrawn --> [*]
    Expired --> [*]
    Revoked --> [*]
    Cleared --> [*]
```

| Status | The findings | What happens next |
|---|---|---|
| **Waiting for approval** | **Still count.** Tables tag them **FP pending** | An Administrator decides |
| **Approved** | **Don't count** until the review date. Tables tag them **False positive** or **Risk accepted** | 14 days before the review date the requester gets a reminder; on it, the approval expires unless renewed |
| **Rejected** | Still count | The requester gets the comment by email |
| **Withdrawn** | Still count | Nothing |
| **Expired** | Count again | Ask again with a new request if it still applies |
| **Revoked** | Count again | The requester gets the comment by email |
| **Cleared** | Count again | Every finding of an "only these findings" request was fixed and then found again |

## 11.2 Who can do what

| Action | Superadmin / Administrator | Operation | User |
|---|:---:|:---:|:---:|
| Ask for a false positive or risk acceptance | Yes | Yes | On their applications and teams |
| Choose **every server** or **every image** as the scope | Yes | No | No |
| See requests | All | All | Their own, and those on their applications and teams |
| Approve, reject, renew | Yes, **never their own request** | No | No |
| Revoke | Yes | No | No |
| Withdraw a request waiting for approval | Only the person who asked | Only the person who asked | Only the person who asked |

Because nobody can approve their own request, you need **at least two Administrators** (or an Administrator and the
Superadmin) to use this feature.

## 11.3 Ask for a false positive or risk acceptance

1. On an application's page (either tab) or a team's page, tick the open findings in the vulnerability table (up to
   500).
2. Click **Mark as false positive…** above the table.
3. Fill in the form and click **Submit for approval**.

![Asking for three findings](images/fp-new.png)

| Field | Notes |
|---|---|
| **Type** | **False positive** (needs evidence) or **Risk accepted** (needs an approved exception RITM) |
| **Why is it a false positive?** | Software isn't installed (stale detection), Fix is backported by the vendor, Version detected wrongly, Service or port isn't reachable, or Other |
| **Exception RITM** | For a risk acceptance. Risk acceptance goes through the exception process first |
| **Explanation** | Required. What you checked and found. The approver reads this first |
| **Evidence files** | Up to 5 files of up to 10 MB each: screenshots, PDF, text or log, CSV, JSON, XML, Word, Excel, saved emails, or zip |
| **Link to evidence** | A vendor advisory, change record, or wiki page. A false positive needs a file or a link |
| **Applies to** | See below |
| **Review by** | Default 90 days from today, at most 180 |

### Applies to

| Choice | Covers | Who |
|---|---|---|
| **Only these findings** | Just the ticked findings | Everyone |
| **QID … on every server of APP-…** (or **CVE … on every container of APP-…**) | Every finding with that QID or CVE on that application, **including ones found later** | Everyone, when the ticked findings share one QID or CVE and one application |
| **QID … on every server** (or **CVE … on every container**) | Every finding with that QID or CVE on **every** application, including ones found later | **Administrators only** |

Each choice shows how many open findings it covers now.

When you submit, Herald confirms the request number. **Until an Administrator approves it, the findings still count**
and still go in emails.

## 11.4 The False positives page

![False positives](images/fp-list.png)

| Tab | Shows |
|---|---|
| **Waiting for approval** | Requests to decide, oldest first. The page opens here when there are any |
| **Approved** | Approvals in force, soonest review date first |
| **Expiring in 30 days** | Approvals whose review date is within 30 days |
| **Rejected & expired** | Closed requests: rejected, withdrawn, revoked, expired, and cleared |

Filter by type, by servers or containers, and by scope, or search by QID, CVE, App ID, RITM, requester, or request
number (such as `#12`). Administrators see the number waiting for approval in the top menu.

**Export for scanner team** downloads every finding an **approved** request covers now, as CSV, so the scanner owners
can fix the detection at its source. It follows your filters. Columns: Request, Type, Module, QID / CVE, Title,
Server / asset, App ID, Reason, Explanation, Evidence link, Exception RITM, Requested by, Approved by, Approved on,
Review by.

## 11.5 Decide a request

*Administrators.* Open the request from **Waiting for approval**.

![A request waiting for approval](images/fp-detail.png)

The page shows what it applies to, the reason, explanation, evidence (images open in the browser, other files
download), the review date, who asked, every finding it covers, and its history. A **Wide scope** warning appears when
it covers every server or image, or more than one application.

- **Approve until \<date>**: the findings stop counting at once. A comment is optional. You can't approve a request whose
  review date has already passed; ask for a new request.
- **Reject**: a comment is required, and the requester gets it by email.

The requester gets an email for every decision (approved, rejected, revoked) with a link to the request. A failed email
never undoes the decision.

### Renew or revoke an approval

![An approved risk acceptance](images/fp-approved.png)

- **Renew**: pick a new review date (at most 180 days from today) and, optionally, a comment. The reminder is sent again
  before the new date. Only another Administrator can renew, as with approval.
- **Revoke: count them again**: the findings count again at once. A comment is required and emailed to the requester.

## 11.6 What "not counted" means

Approved findings:

- don't count in the dashboards, the Applications list, application and team summaries, or past-SLO figures;
- aren't listed in application or team emails, nor in their CSV. A **Not included** section lists up to 10 of them, with
  their type and review date, and says how many others wait for approval;
- leave the default **Open (all)** list of vulnerability tables. Set **Status** to **False positive**, **Risk accepted**
  or **All** to see them, tagged; **Waiting for FP approval** lists the ones in a request. Exports follow the filter;
- don't count for routing rules' **Open now** figures or the rule preview.

Application and team pages show **Not counted: N** under the summary, and **N wait for approval and still count**, each
linked to the list.

## 11.7 Review dates, expiry and findings that come back

- **Every approval has a review date**: 90 days by default, at most 180.
- **14 days before**, the requester gets one reminder email per review date.
- **On the review date** the approval expires (checked in the daily refresh): the findings count again and the history
  says so. To continue, an Administrator must renew it before then; afterwards, ask again.
- **A finding that is fixed and later found again counts again**, even while the approval is in force. The import clears
  it, and the request's history notes "found again".
- When **every** finding of an **only these findings** request has come back, the request is **Cleared**.
- **App-wide and everywhere** approvals keep covering matching findings, including new ones that appear later, until
  they expire or are revoked. If a server moves to another application, an app-wide approval stops covering its
  findings.

## 11.8 Common questions

**I asked, but the findings still show in the email. Why?**
The request is waiting for approval. Only an approved request stops them counting.

**Can I approve my own request?**
No. Another Administrator must decide it, so the decision always has two people.

**Can a request be edited?**
No. Withdraw it (while it waits) and ask again, or ask an Administrator to reject it with a comment.

**Where is the evidence stored?**
In the database, with the request, so it is in every backup. Plan for it when you size the database (see
[2.1](02-requirements.md#21-server-size)).

**Does a false positive fix anything in the scanner?**
No. Use **Export for scanner team** so the scanner owners can correct the detection.
