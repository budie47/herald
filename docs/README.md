# Herald 2 Documentation

Herald tells you who owns every vulnerability, and makes sure they hear about it.

It reads three reports — **CMDB** (servers and their App IDs), **Salus** (cloud vulnerabilities), and **Qualys** (server vulnerabilities) — works out which application owns each finding, hands findings another group fixes to that **resolver team**, emails the right people at a safe rate, tracks follow-ups and approved exceptions, and exposes the same ownership and vulnerability data to other systems through a **versioned REST API** and **signed webhooks**.

This documentation is written so your team can understand, install, operate, integrate with, audit, and extend **Herald 2** without help from the person or tool that built it.

| Documentation version | Applies to | Notes |
|---|---|---|
| **Herald 2.0** | Branch `rebuild` (Phases 0–9 + UI redesign + notification copy lists) | Full documentation suite for the Herald 2 rebuild. The legacy Herald 1 application is preserved at git tag `legacy-final` on `main`. |

---

## Where to start

Pick the path that matches your role:

| If you are… | Read this first | Then read |
|---|---|---|
| **New to Herald 2** | [Overview](overview.md) | [How Herald works](concepts.md) |
| **A daily user (Application or Resolver team)** | [User guide](user-guide.md) | [How Herald works](concepts.md) and the [Glossary](overview.md#glossary) |
| **A Herald Administrator or Operation analyst** | [Administrator guide](admin-guide.md) | [How Herald works](concepts.md) |
| **Installing Herald 2 on a server** | [Requirements](requirements.md) | [Installation guide](installation.md) |
| **Running Herald 2 in production** | [Operations runbook](operations.md) | [Technical reference](reference.md) |
| **Integrating another system (e.g. EoL app)** | [API v1 & Webhooks guide](api/README.md) | [Architecture — API, SSO & Webhooks](architecture.md#12-api-v1-sso-and-webhooks) |
| **A developer changing Herald 2** | [Architecture](architecture.md) | [Development guide](development.md) and [Technical reference](reference.md) |
| **A security or architecture reviewer** | [Architecture — Security design](architecture.md#13-security-design) | [Technical reference](reference.md) and [Operations — Security](operations.md#10-security-operations) |
| **Migrating from Herald 1 (`legacy-final`)** | [Overview — What changed in Herald 2](overview.md#what-changed-from-herald-1) | [Installation — Cut-over from Herald 1](installation.md#11-cut-over-from-herald-1-legacy-final) |

---

## All documents

### Understanding Herald
1. [**Overview**](overview.md) — What Herald 2 is, the problem it solves, who uses it, what changed from Herald 1, key design decisions, and a plain-language glossary.
2. [**How Herald works**](concepts.md) — Core domain concepts: the three reports, ownership resolution, resolver teams, finding lifecycle, SLO & Not seen rules, counting & exceptions, roles, and prepared totals.

### Using and administering Herald
3. [**User guide**](user-guide.md) — Day-to-day workflows for every role: signing in, navigation, dashboard, applications, cloud & server findings, cloud accounts, servers, resolver teams, and requesting false positives or risk acceptances.
4. [**Administrator guide**](admin-guide.md) — Running Herald for your organisation: first-day setup, users & roles, uploading and applying imports, fixing ownership gaps, emails & follow-ups, resolver teams & routing rules, deciding false positives, and settings.

### Installing and operating Herald
5. [**Requirements**](requirements.md) — Server sizing, disk planning, memory limits, software versions, firewall & network ports, DNS/TLS, SMTP, SSO/OAuth2 IdP details, data formats, and pre-install checklist.
6. [**Installation guide**](installation.md) — Step-by-step installation from a blank Ubuntu server to production HTTPS with Nginx, automated backups, offline/restricted-network install, and cut-over from Herald 1.
7. [**Operations runbook**](operations.md) — Routine tasks, backups & disaster recovery, health checks, logs, zero-race upgrades & rollbacks, CLI admin tasks, secrets rotation, background jobs, scaling/tuning, security operations, and troubleshooting.

### Technical deep-dive and integrations
8. [**Architecture**](architecture.md) — System topology, containers & startup sequence, 12-app modular layout, data model & indexing strategy, import pipeline internals, finding lifecycle, prepared totals & keyset pagination, Procrastinate jobs, notifications, routing engine, dispositions, API/SSO/webhooks, and security architecture.
9. [**API v1 & Webhooks guide**](api/README.md) — Service account tokens, OAuth2 client credentials, every endpoint & filter, keyset pagination & incremental `updated_since` sync, error codes, and HMAC-signed webhooks (with [`openapi.json`](api/openapi.json)).
10. [**Development guide**](development.md) — Local development loop, coding conventions, UI kit & CSP rules, adding features, running tests, regenerating OpenAPI schemas, and CI pipeline.
11. [**Technical reference**](reference.md) — Exhaustive lookup tables: environment variables, database settings & limits, accepted import columns & date formats, role × capability matrix, database tables & status enums, URL routes, management commands, background queues & cron schedules, webhook events, audit actions, and pinned dependencies.

---

## Conventions used in this documentation

- **`<HERALD_HOST>`** (or any value in `<angle brackets>`) is a placeholder such as `herald.company.com`. Replace both the text **and** the angle brackets.
- **Commands starting with `sudo`** run on the Linux host running Herald. Commands starting with `docker compose exec` run inside Herald's containers.
- **Expected result** callouts show what success looks like so you can verify each step before continuing.
- **Time zones:** Herald stores timestamps in **UTC** in PostgreSQL and the REST API (ISO 8601). Web pages and Qualys report dates use `HERALD_TIME_ZONE` (default `Asia/Kuala_Lumpur`). Scheduled background cron jobs run in **UTC**.
- **Sample data:** All hostnames, App IDs, IP addresses (`192.0.2.x` RFC 5737 documentation range), emails, and account IDs in examples are fake.

## Keeping this documentation current

When Herald 2 changes, update the matching document in the same pull request:

- New environment variable, database field, import column alias, URL, capability, task, or audit action → update [**Technical reference**](reference.md) (and [**Operations**](operations.md) if operator-facing).
- API endpoint or response field change → run `python manage.py export_openapi`, commit `docs/api/openapi.json`, and update [**API v1 & Webhooks guide**](api/README.md).
- Workflow or UI change → update [**User guide**](user-guide.md) or [**Administrator guide**](admin-guide.md).
