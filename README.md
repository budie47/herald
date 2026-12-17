# Herald 2

Herald tells you who owns every vulnerability, and makes sure they hear about it.

It reads three reports — **CMDB** (servers and their App IDs), **Salus** (cloud findings), and **Qualys** (server findings) — works out which application owns each finding, routes specialist findings to **resolver teams**, emails the right people at a safe rate, tracks follow-ups and approved exceptions, and exposes the same ownership and vulnerability data to other systems through a **REST API v1** and **HMAC-signed webhooks**.

This is **Herald 2**, rebuilt from scratch on the `rebuild` branch. The legacy Herald 1 app is preserved at tag `legacy-final` on `main`.

## What it does

- **Ownership**: applications with contacts, CMDB servers, and cloud accounts. Every finding resolves to an App ID — through its Salus App ID, its cloud account, or its matched CMDB server — or is flagged as reaching nobody.
- **Findings**: cloud and server findings with full lifecycle tracking (`Open`, `Remediated`, `Reopened`), SLO dates, `Not seen`, live htmx filters, formula-safe CSV downloads, and fix-oriented detail pages.
- **Safe imports**: upload CSV or Excel reports (up to 200 MB), preview every change before going live, then apply atomically with built-in filtered-export (D1) protection.
- **Dashboard**: instant KPIs, past-SLO counts, 13-week trends, and top at-risk applications powered by prepared totals.
- **Emails and follow-ups**: single and bulk rate-limited sending, global Cc/Bcc copy lists, reminders, team responses, internal remarks, and owner escalations.
- **Resolver teams and routing rules**: hand findings to the teams that fix them — manually or via priority-ordered rules — while preserving human overrides.
- **False positives and risk acceptances**: evidence/RITM-backed requests, four-eyes Administrator approval, automatic expiry, 14-day review reminders, and scanner-team CSV export.
- **Integrations & SSO**: versioned REST API v1 (`/api/v1/`) with scoped service-account tokens or OAuth2 client credentials, keyset incremental sync, signed webhooks, and OpenID Connect SSO (PKCE).

## Quick start (local development)

```bash
cp .env.example .env
sed -i "s/^DJANGO_SECRET_KEY=.*/DJANGO_SECRET_KEY=$(openssl rand -hex 32)/; s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/; s/^SUPERADMIN_PASSWORD=.*/SUPERADMIN_PASSWORD=$(openssl rand -hex 16)/" .env
docker compose up -d --build
```

Open http://localhost:8000 and sign in with `SUPERADMIN_EMAIL` and `SUPERADMIN_PASSWORD` from `.env`. Mailpit (dev profile only) catches every email at http://localhost:8025. For production HTTPS deployment, follow the [Installation guide](docs/installation.md).

## Documentation

Start at the [**Documentation hub**](docs/README.md) for a role-based reading guide, or jump straight to a guide:

| Document | Audience & Contents |
|---|---|
| [**Overview**](docs/overview.md) | What Herald 2 is, what changed from Herald 1 (`legacy-final`), workflow diagram, design choices, glossary |
| [**How Herald works**](docs/concepts.md) | Core domain concepts: ownership resolution, resolver teams, finding lifecycle, SLO, counting, roles |
| [**User guide**](docs/user-guide.md) | Daily usage: dashboard, applications, findings, cloud accounts, servers, teams, false positives |
| [**Administrator guide**](docs/admin-guide.md) | Running Herald: first steps, users, imports, ownership gaps, emails & follow-ups, routing rules, settings |
| [**Requirements**](docs/requirements.md) | Server sizing, disk/RAM limits, host & container software versions, ports, SMTP, IdP, data specs |
| [**Installation guide**](docs/installation.md) | Blank Ubuntu server to production HTTPS (Nginx), automated backups, offline install, Herald 1 cut-over |
| [**Operations runbook**](docs/operations.md) | Backups & DR, health checks, logs, upgrades & rollbacks, CLI tasks, secrets, tuning, troubleshooting |
| [**Architecture**](docs/architecture.md) | System topology, containers, 12-app layout, data model & indexes, import/routing/notification engines, security design |
| [**API v1 & Webhooks**](docs/api/README.md) | Tokens, OAuth2 client credentials, endpoints, keyset `updated_since` sync, signed webhooks, [`openapi.json`](docs/api/openapi.json) |
| [**Development guide**](docs/development.md) | Local dev loop, `services.py`/`selectors.py` conventions, UI kit & CSP rules, tests, CI |
| [**Technical reference**](docs/reference.md) | Complete lookup tables: env vars, DB settings & limits, import columns, capabilities, tables, URLs, jobs, audit actions |

## Stack

Python 3.12 · Django 5.2 LTS · PostgreSQL 16 · Django Ninja · Procrastinate (PostgreSQL job queue) · Bootstrap 5.3 + Bootstrap Icons + htmx (self-hosted via WhiteNoise, zero CDN) · Gunicorn · Docker Compose.

## Status

| Milestone | Scope |
|---|---|
| **Phases 0 – 9** | Foundation & security, applications & CMDB, Salus cloud findings, Qualys server findings, prepared-totals dashboard, rate-limited notifications & follow-ups, REST API v1, webhooks/SSO/OAuth2, resolver teams & routing rules, false positives & risk acceptances |
| **Redesign & polish** | Grouped navigation, detail pages, mobile card layouts, dark mode, global notification copy list, inline app follow-up controls |

**Next:** Production cut-over — deploy to the test/staging host, validate against `legacy-final`, and retire Herald 1.
