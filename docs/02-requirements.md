# 2. Requirements

Use this page as a checklist before installation. Most delays come from waiting on DNS, certificates, firewall rules,
or SMTP access, so request those first.

## 2.1 Server size

| Environment | CPU | Memory | Disk | Suitable for |
|---|---|---|---|---|
| **Test or pilot** | 1 vCPU | 2 GB | 30 GB | Up to about 100,000 alerts |
| **Minimum production** | 2 vCPU | 4 GB | 100 GB SSD | Up to 6 million alerts, with slower imports |
| **Recommended production** | 4 vCPU | 8 GB | 200 GB SSD | 6 million alerts, with room to grow |

Herald has been benchmarked at 6 million fake alerts on **1 CPU and about 2 GB**, so that size can work. For production,
use at least the minimum above so the operating system, Nginx, backups, and imports have room.

### Why disk matters

- **Use SSD storage.** Weekly imports write heavily to the database, and slow disks make them much longer.
- The benchmark database was **about 6 GB** at 6 million alerts. Your size depends on how varied the data is.
- During imports, PostgreSQL temporarily needs extra space. Keep at least **twice the database size free**.
- **False positive evidence files are stored in the database**, up to 5 files of 10 MB per request. Allow for them if
  teams attach many screenshots or logs.
- Keep backups on **different storage** from the server.

### Default memory limits

These limits stop one service from taking down the whole server. They can be raised in `.env`.

| Service | Default limit | Setting |
|---|---|---|
| Database | 1 GB | `DB_MEMORY` |
| Web | 384 MB | `WEB_MEMORY` |
| Worker | 384 MB | `WORKER_MEMORY` |

On larger servers, tune PostgreSQL too. See [Tuning for a larger server](04-operations.md#49-tuning-for-a-larger-server).

## 2.2 Software

| Software | Version | Notes |
|---|---|---|
| **Operating system** | **Ubuntu 24.04 LTS** | This is the tested install path |
| **Docker Engine** | 25 or newer | Installed in the guide |
| **Docker Compose plugin** | 2.24 or newer | Installed in the guide |
| **Git** | Any current version | Downloads and updates Herald |
| **Nginx** | 1.24 or newer | Provides HTTPS, and is installed in the guide |
| **OpenSSL** | Any current version | Generates secrets |

Python, PostgreSQL, Gunicorn, and every Python package run **inside containers**, so you don't install them on the
server.

Other Linux distributions that run Docker should work, but package commands differ and they weren't tested. Herald's
current test server runs Ubuntu 26.04 with Docker 29.

### Versions used inside the containers

| Component | Version |
|---|---|
| Python | 3.12 |
| PostgreSQL | 16 (Alpine) |
| Django | 5.2.19 (LTS) |
| psycopg | 3.2.3 |
| Gunicorn | 23.0.0 |
| openpyxl | 3.1.5 |
| python-dateutil | 2.9.0.post0 |
| cryptography | 50.0.2 |
| WhiteNoise | 6.8.2 |
| Bootstrap and Bootstrap Icons | 5.3.3 and 1.11.3, loaded from a CDN |

## 2.3 Network

### Ports

| Direction | Port | Protocol | From or to | Purpose |
|---|---|---|---|---|
| Inbound | 443 | HTTPS | User networks | Herald website |
| Inbound | 80 | HTTP | User networks | Redirects to HTTPS |
| Inbound | 22 | SSH | Admin network only | Server administration |
| Outbound | 25, 465, or 587 | SMTP | Your mail relay | Sending notifications |
| Outbound | 443 | HTTPS | See below | Installing and updating |

Port 8000 is used only inside the server, between Nginx and Herald. **Don't open it on the firewall.** The database
isn't published outside Docker.

> **Docker and firewalls:** Docker can bypass `ufw` rules for published ports. The installation guide binds Herald to
> `127.0.0.1` so it can only be reached through Nginx.

### Internet access

| Destination | Needed when | Purpose |
|---|---|---|
| `download.docker.com` | Installing | Docker packages |
| `archive.ubuntu.com`, `security.ubuntu.com` | Installing and patching | Ubuntu packages |
| `github.com` | Installing and updating | Herald source code |
| `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com` | Building | Base images |
| `pypi.org`, `files.pythonhosted.org` | Building | Python packages |
| `deb.debian.org` | Possibly while building | Base image packages, if needed |
| **`cdn.jsdelivr.net`** | **Every user's browser, every day** | Page styling and icons |

> **The last row affects daily use.** Herald's pages load Bootstrap from `cdn.jsdelivr.net`. If users' browsers can't
> reach it, Herald still works but its pages appear unstyled, and pop-up dialogs stop working.

If your server has no internet access, follow [Installing on a restricted network](03-installation.md#316-installing-on-a-restricted-network).

## 2.4 DNS and certificate

| Item | Example | Who usually provides it |
|---|---|---|
| DNS name | `herald.company.com` | Network or DNS team |
| TLS certificate | `herald.crt` with the full chain | PKI or security team |
| Private key | `herald.key` | Generated with the certificate |

The certificate must include the DNS name in its **Subject Alternative Name**, or browsers will show a warning.

## 2.5 Email

| Information | Example |
|---|---|
| SMTP server | `smtp.company.com` |
| Port | `587` |
| Security | STARTTLS, SSL/TLS, or None |
| Username and password | Only if the relay requires them |
| Sender address | `Herald <herald@company.com>` |
| Maximum message size | Often 10 to 25 MB |

Ask your email team to:

- Allow the Herald server's IP address to relay mail.
- Approve the sender address, including SPF or DKIM if external delivery is needed.
- Confirm the largest allowed attachment. Set Herald's limit below it in **Settings > Email Setting**.
- Confirm any **rate limit** on the relay, such as messages per minute. Set **Emails per minute** to stay under it,
  so a bulk send isn't refused part-way.

## 2.6 Accounts and access

| Need | Why |
|---|---|
| A Linux account with `sudo` on the server | To run the installation |
| Read access to the Herald Git repository | To download and update it |
| A named person for the Superadmin email | To own the first Herald account |
| **At least two people who can approve** (Administrators or the Superadmin) | Nobody approves their own false positive or risk acceptance request |
| A list of resolver teams and their email addresses, if you'll use them | Network, database, platform or agent teams that fix vulnerabilities across many applications |
| Backup storage outside the server | To survive a server or disk failure |

If the repository is private, the server needs a **read-only deploy key** or token. See
[Download Herald](03-installation.md#34-step-3-download-herald).

## 2.7 Browsers

Use a current version of Chrome, Edge, Firefox, or Safari. JavaScript must be enabled for email chips, the App ID
picker, and pop-up dialogs.

## 2.8 Data requirements

Your upload must be **CSV**, **.xlsx**, or **.xlsm**, up to **512 MB per file**. Only the first worksheet is read.

| Requirement | Detail |
|---|---|
| Required columns | `Alert ID`, `Account ID`, `Account Name` |
| Strongly recommended | `Last Scan`, `Asset ID`, `Severity`, `App ID`, `CVE ID` |
| Header row | Within the first 50 rows |
| Dates | **Use real Excel dates or ISO dates such as `2026-11-05`.** Other all-number dates need a date the file can settle, or a chosen date order |
| App ID and Account ID | Can't contain `/`. Those rows are rejected |
| Account IDs | Export as text, so Excel doesn't remove zeros or round them |

> **Upload all alerts for every asset you include.** A filtered export, such as Critical only, can make Herald wrongly
> mark the other alerts on those assets as remediated. See [Upload rules](06-user-guide.md#upload-rules).

All 46 columns are listed in the [Reference](08-reference.md#82-scan-import-columns).

### Server reports

The Servers module reads three reports, described in [9.2](09-servers.md#92-the-three-reports):

| Report | Required columns | Size tested |
|---|---|---|
| **CMDB** (ServiceNow), monthly | `name`, and `u_id` for the App ID | 50,000 rows, up to 100 MB per file |
| **MFS12** (Power BI), weekly | `Asset Name`, `QID`, `Severity` | 100,000 rows |
| **Qualys**, optional | `Asset Name`, `QID`, `Solution` | 100,000 rows |

> **Upload the complete MFS12 export every week.** Herald treats it as the full current list, so a vulnerability or
> server missing from it is marked remediated. See [Server upload rules](09-servers.md#server-upload-rules).

## 2.9 Pre-installation checklist

- [ ] Server created with Ubuntu 24.04, correct size, and SSD storage
- [ ] `sudo` access works
- [ ] DNS name points to the server
- [ ] TLS certificate and key received
- [ ] Firewall allows 443 and 80 from users, and 22 from administrators only
- [ ] Server can reach the required internet addresses or an internal mirror
- [ ] User browsers can reach `cdn.jsdelivr.net`
- [ ] SMTP host, port, security, sender, and any credentials received
- [ ] SMTP relay allows the server's IP address
- [ ] Superadmin email chosen, and a second approver for false positives agreed
- [ ] Resolver teams and their contacts listed, if you'll use them
- [ ] For the Servers module: CMDB server report and MFS12 export available, with the columns in [9.2](09-servers.md#92-the-three-reports)
- [ ] Off-server backup location agreed
- [ ] [What to fix first](07-code-review.md#2-what-to-fix-first) reviewed
