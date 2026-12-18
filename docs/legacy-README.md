# Herald documentation

Herald tracks container and server vulnerabilities, works out which application owns each one, hands the ones another
group fixes to that resolver team, and helps your team notify the right people, record false positives and accepted
risks, and follow up until the issue is fixed.

This documentation is written so your team can understand, install, run, review, and change Herald without help from
the person or tool that built it.

| Documentation version | Applies to | Written |
|---|---|---|
| 2.2 | Herald commit `db88440`. Adds the guide to updating a server that runs an older version ([4.6](04-operations.md#46-updating-herald)) | 10 December 2026 |
| 2.1 | Herald commit `db88440` (routing rules run after a cloud account is assigned) | 10 December 2026 |
| 2.0 | Herald commit `69f2cdd` (resolver teams, routing rules, false positives and risk acceptances, redesigned settings pages) | 8 December 2026 |

Version 2.0 is a full refresh: every chapter and screenshot was checked against the code at `69f2cdd`, and chapters 10
and 11 are new.

## Where to start

| If you are... | Read this first | Then read |
|---|---|---|
| **New to Herald** | [1. Overview](01-overview.md) | [6. User guide](06-user-guide.md) |
| **A daily user** | [6. User guide](06-user-guide.md) | The glossary in [1. Overview](01-overview.md#glossary) |
| **Installing Herald** | [2. Requirements](02-requirements.md) | [3. Manual installation](03-installation.md) |
| **Running Herald in production** | [4. Operations](04-operations.md) | [7. Code base review](07-code-review.md#2-what-to-fix-first) |
| **Updating a server that runs an older version** | [4.6 Updating Herald](04-operations.md#46-updating-herald) | [What to check for your starting version](04-operations.md#what-to-check-for-your-starting-version) |
| **A developer** | [5. Architecture](05-architecture.md) | [7. Code base review](07-code-review.md) and [8. Reference](08-reference.md) |
| **A security reviewer** | [7. Code base review](07-code-review.md) | [5. Architecture](05-architecture.md#10-security-design) |
| **Working with server vulnerabilities** | [9. Server vulnerabilities](09-servers.md) | [6. User guide](06-user-guide.md) |
| **In a resolver team, or setting them up** | [10. Resolver teams](10-resolver-teams.md) | [Routing rules](10-resolver-teams.md#107-routing-rules) |
| **Asking for or approving false positives** | [11. False positives and risk acceptances](11-false-positives.md) | [6. User guide](06-user-guide.md#act-on-ticked-vulnerabilities) |
| **A manager or decision maker** | [1. Overview](01-overview.md) | [Summary of the code review](07-code-review.md#1-summary) |

## The documents

1. [**Overview**](01-overview.md): what Herald is, the problem it solves, who uses it, how it was built, and a glossary.
2. [**Requirements**](02-requirements.md): the server, software, network, email, storage, and information you need.
3. [**Manual installation**](03-installation.md): every step from a blank server to a working Herald.
4. [**Operations**](04-operations.md): backups, restores, updates, rollbacks, health checks, and troubleshooting.
5. [**Architecture**](05-architecture.md): how Herald is designed, with diagrams and the reasons behind each decision.
6. [**User guide**](06-user-guide.md): step-by-step tasks for every role.
7. [**Code base review**](07-code-review.md): what each part of the code does, what is good, what is risky, and what to
   fix first. Written for non-developers, developers, and experts.
8. [**Reference**](08-reference.md): settings, import columns, pages, commands, and database tables.
9. [**Server vulnerabilities**](09-servers.md): the Servers module. The three reports, CMDB and weekly uploads,
   server matching, pages, notifications, how it is built, and its limits.
10. [**Resolver teams**](10-resolver-teams.md): handing vulnerabilities to the team that fixes them, routing rules,
    team emails and follow-ups.
11. [**False positives and risk acceptances**](11-false-positives.md): asking, approving, review dates, and what
    stops counting.

A single PDF of all eleven documents is available as [Herald-Handbook.pdf](Herald-Handbook.pdf).

## Important before production

> **Read [What to fix first](07-code-review.md#2-what-to-fix-first) before you load real data.** Eight of the twelve High
> findings are fixed and two are mitigated. The most important one still open is that **a filtered upload can wrongly
> close real alerts**, so follow the [upload rules](06-user-guide.md#upload-rules).

> **Rolling back past `2fbb8cf` needs the database backup.** See [Upgrade notes by version](04-operations.md#upgrade-notes-by-version).

## Conventions

- `<HERALD_SERVER>` means your server's DNS name, such as `herald.company.com`. Replace every value in angle brackets.
  **Replace the angle brackets too.** If you leave them in, bash shows `syntax error near unexpected token 'newline'`.
- Copy commands from the Markdown files rather than the PDF. The PDF wraps long commands onto several lines.
- A grey block is a command or file. Commands that start with `sudo` run on the Herald server.
- **Expected result** tells you what you should see, so you know a step worked before moving on.
- All names, emails, and data in examples and screenshots are fake.
- Times in Herald are shown in **UTC**.

## Keeping this documentation current

When Herald changes, update the matching document in the same change. Update the version table above, and rebuild the
PDF if your team uses it. Use [8. Reference](08-reference.md) as the checklist for new settings, columns, and pages.
