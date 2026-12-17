# Herald

Herald tells you who owns every vulnerability, and makes sure they hear about it.

It reads three reports: **CMDB** (servers and their App IDs), **Salus** (cloud findings) and **Qualys** (server
findings). It works out which application owns each finding, emails the application's team, follows up until they
answer, and shows everyone what is open, what is late and what reaches nobody. Other systems read the same ownership
data through a REST API and webhooks.

This is **Herald 2**, rebuilt from scratch on the `rebuild` branch. The old app is kept at the tag `legacy-final`.

## What it does

- **Ownership**: applications with their contacts, servers and cloud accounts. Every finding belongs to an
  application, through its Salus App ID, its cloud account or its CMDB server, or is flagged as reaching nobody.
- **Findings**: cloud and server findings with their lifecycle (open, remediated, reopened), SLO dates, Not seen,
  filters, CSV downloads, and detail pages that show the fix.
- **Imports**: upload a report, review exactly what will change, then apply it.
- **Dashboard**: open findings, past SLO, trends and the applications most at risk.
- **Emails and follow-ups**: per-application and bulk emails at a safe rate, reminders, responses and escalation.
- **Resolver teams and routing rules**: hand findings to the teams that actually fix them, by hand or by rule.
- **False positives and risk acceptances**: requested with evidence, approved by another Administrator, reviewed on a
  date, and not counted meanwhile.
- **Integrations**: REST API v1 with scoped tokens or identity provider tokens, signed webhooks, single sign-on.

## Quick start

```bash
cp .env.example .env
sed -i "s/^DJANGO_SECRET_KEY=.*/DJANGO_SECRET_KEY=$(openssl rand -hex 32)/; s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/; s/^SUPERADMIN_PASSWORD=.*/SUPERADMIN_PASSWORD=$(openssl rand -hex 16)/" .env
docker compose up -d --build
```

Open http://localhost:8000 and sign in with `SUPERADMIN_EMAIL` and `SUPERADMIN_PASSWORD` from `.env`. Mailpit, which
catches every email in development, is on http://localhost:8025.

## Documentation

| Read | If you want to |
|---|---|
| [How Herald works](concepts.md) | Understand ownership, the life of a finding, SLO, what counts, and the roles |
| [User guide](user-guide.md) | Use Herald: the dashboard, applications, findings, cloud accounts, servers, false positives |
| [Administrator guide](admin-guide.md) | Run it: users, imports, ownership, emails and follow-ups, resolver teams, settings |
| [Operations](operations.md) | Install, configure, secure, back up, upgrade and troubleshoot it |
| [API guide](api/README.md) | Read Herald's data from another system, or receive its webhooks |
| [Development](development.md) | Change Herald: layout, conventions, the UI kit, tests |

## Stack

Python 3.12, Django 5.2 LTS, PostgreSQL 16, Django Ninja, Procrastinate (background jobs in PostgreSQL), Bootstrap 5.3
and htmx served by Herald itself, Docker Compose.

## Status

| Done | |
|---|---|
| Phases 0 to 9 | Foundation, applications and CMDB, Salus, Qualys, dashboards, notifications, API v1, integrations, resolver teams, false positives |
| Redesign | Grouped menu, detail pages, lists, dark mode, phone layouts |

**Next**: cut-over. Deploy to the test host, compare with the old app, and retire `legacy-final`.
