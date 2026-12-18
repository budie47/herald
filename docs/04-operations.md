# 4. Operations

This guide is for the people who keep Herald running. Run all commands from `/opt/herald` unless stated otherwise:

```bash
cd /opt/herald
```

## 4.1 Routine tasks

| How often | Task | Who |
|---|---|---|
| Daily | [Health check](#43-daily-health-check), confirm the backup ran | Support |
| Weekly | Upload and finalize scan data | Administrator |
| Weekly | Upload and finalize the MFS12 report, and Qualys if wanted. See [9.4](09-servers.md#94-weekly-upload-mfs12-and-qualys) | Administrator |
| Weekly | Give unassigned servers an App ID | Operation |
| Monthly | Upload and apply the CMDB server report. See [9.3](09-servers.md#93-monthly-upload-the-cmdb-report) | Administrator |
| Weekly | Assign new cloud accounts the Salus import didn't (mixed App IDs or too few alerts), and check the ones it did on the import page | Operation |
| Weekly | Review overdue follow-ups, for applications and resolver teams | Administrator, Operation |
| Weekly | Decide false positive and risk acceptance requests waiting for approval. See [11.5](11-false-positives.md#115-decide-a-request) | Administrators (two are needed) |
| Monthly | Renew or let expire the approvals on **False positives > Expiring in 30 days** | Administrator |
| Monthly | Check the routing rules' **Open now** counts still make sense. See [10.7](10-resolver-teams.md#107-routing-rules) | Administrator |
| Monthly | Patch the server and review disk growth | Infrastructure |
| Monthly | Review users and remove leavers | Superadmin |
| Quarterly | **Test a full restore** | Support |
| Quarterly | Check Herald's dependencies for security updates | Developer |

<a id="42-backups"></a>

## 4.2 Backups

### What needs backing up

| Item | Why | Included in the script |
|---|---|---|
| **PostgreSQL database** | All of Herald's data, including false positive evidence files | Yes |
| **`/opt/herald/.env`** | Secrets, including the key that decrypts the SMTP password | Yes |
| **Git commit** | Shows which code version matches the backup | Yes |
| Nginx config and certificate | Needed to rebuild the server | No, keep them in your secrets process |
| Upload volume | Temporary files only | Not needed |

<a id="scheduled-backups"></a>

### Scheduled backups

The installation creates `/usr/local/sbin/herald-backup`, scheduled by `/etc/cron.d/herald-backup`. It keeps the newest
**14** backups in `/var/backups/herald`. See [Step 12](03-installation.md#313-step-12-set-up-backups).

Run one by hand before any risky change:

```bash
sudo /usr/local/sbin/herald-backup
```

Check recent backups:

```bash
sudo ls -lt /var/backups/herald | head
```

```bash
sudo tail -5 /var/log/herald-backup.log
```

Verify a backup's checksums. Replace `<BACKUP>` with a folder name:

```bash
sudo sh -c 'cd /var/backups/herald/<BACKUP> && sha256sum -c SHA256SUMS'
```

**Expected result:** every line ends in `OK`.

> **Copy backups off the server** using your organization's tool. The backup includes secrets, so keep it encrypted.

<a id="restore"></a>

### Restore

> **This replaces all current data.** Take a fresh backup first unless the database is already lost.

Set the backup to restore:

```bash
BK=/var/backups/herald/<BACKUP>
```

Check it:

```bash
sudo sh -c "cd $BK && sha256sum -c SHA256SUMS"
```

Stop the application:

```bash
sudo docker compose stop web worker
```

Replace the database:

```bash
sudo docker compose exec -T db sh -c 'dropdb -U "$POSTGRES_USER" --force "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
```

```bash
sudo cat "$BK/herald.dump" | sudo docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner'
```

Start the application:

```bash
sudo docker compose up -d web worker
```

Check that the data is back:

```bash
sudo docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select count(*) from vulns_vulnerability"'
```

**Expected result:** the alert count matches what you expect, and you can sign in.

**If the code version differs from the backup**, compare `$BK/commit.txt` with `git rev-parse HEAD`. A backup from older
code is brought up to date automatically when `web` starts. A backup from *newer* code needs that newer code first.

### Rebuilding on a new server

1. Follow [Manual installation](03-installation.md) through Step 3.
2. Copy `env.backup` to `/opt/herald/.env` and run `sudo chmod 600 /opt/herald/.env`.
3. Change the Git checkout to the version in `commit.txt`: `sudo git -C /opt/herald checkout <COMMIT>`.
4. Start only the database: `sudo docker compose up -d db`.
5. Run the restore commands above.
6. Run `sudo docker compose up -d --build db web worker`.
7. Set up Nginx and backups again.

<a id="43-daily-health-check"></a>

## 4.3 Daily health check

Herald has no built-in monitoring yet, so use this check, or automate it with your monitoring tool.

```bash
sudo docker compose ps
```

**Expected result:** `db` is healthy, and `web` and `worker` are up.

```bash
curl -s -o /dev/null -w "%{http_code}\n" https://<HERALD_SERVER>/login/
```

**Expected result:** `200`.

Check background jobs:

```bash
sudo docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select status, count(*) from vulns_job group by 1"'
```

**Expected result:** mainly `done`. A few `queued` or one `running` is normal during imports. Investigate any recent
`failed` jobs:

```bash
sudo docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select id, kind, finished_at, left(message, 100) from vulns_job where status = '"'"'failed'"'"' order by id desc limit 10"'
```

Check resources:

```bash
df -h /
```

```bash
free -h
```

```bash
sudo docker stats --no-stream
```

| Check | Warning level | Action |
|---|---|---|
| Disk used | Over 75% | Plan more storage and review retention |
| Memory available | Under 200 MB | Check imports, and consider a larger server |
| A container restarting | Any | Read its logs |
| A job running for hours | Depends on import size | Check the worker logs |

Check whether a container ran out of memory:

```bash
sudo docker inspect -f '{{.Name}} restarts={{.RestartCount}} oom={{.State.OOMKilled}}' herald-db-1 herald-web-1 herald-worker-1
```

## 4.4 Logs

```bash
sudo docker compose logs --tail 100 web
```

```bash
sudo docker compose logs --tail 100 worker
```

```bash
sudo docker compose logs --tail 100 db
```

Follow live, and press `Ctrl+C` to stop:

```bash
sudo docker compose logs -f worker
```

Nginx logs are in `/var/log/nginx/`.

Docker keeps logs without a size limit by default. Limit them in `/etc/docker/daemon.json`:

```json
{ "log-driver": "json-file", "log-opts": { "max-size": "50m", "max-file": "5" } }
```

Apply it by restarting Docker in a maintenance window with `sudo systemctl restart docker`. It affects containers created
after the change.

## 4.5 Starting and stopping

| Task | Command |
|---|---|
| Start | `sudo docker compose up -d db web worker` |
| Stop, keeping data | `sudo docker compose stop` |
| Restart web | `sudo docker compose restart web` |
| Restart worker | `sudo docker compose restart worker` |
| See status | `sudo docker compose ps` |

> **Never run `docker compose down -v`.** The `-v` **permanently deletes the database**.
>
> **Avoid restarting the worker during an import.** It retries an interrupted job once, then marks it failed.

## 4.6 Updating Herald

These steps update a server running **any earlier version** of Herald to the latest one. You never need to step
through the versions in between: Herald applies every missing database change itself when it starts. What depends on
the starting version is a few extra checks, listed in [What to check for your starting version](#what-to-check-for-your-starting-version).

### Before you start

Find out which version the server runs:

```bash
cd /opt/herald
```

```bash
sudo git log --oneline -1
```

Note the commit (for example `7201b49`) and look it up in
[What to check for your starting version](#what-to-check-for-your-starting-version). If the server has no `.git`
folder because it was installed from an archive, use the version recorded with your last release or backup.

Then check that nothing is in progress:

- **No import:** no **draft** badge on **Cloud Accounts > Upload Data** or **Servers > Upload MFS12 / Qualys**.
- **No bulk send:** nothing running on **Notification log > Batches**. If you update during one, it carries on
  afterwards, but the email being sent at that moment is marked **Check**.

### Update steps

1. Make sure nothing is in progress, as above.

2. Take a backup:

   ```bash
   sudo /usr/local/sbin/herald-backup
   ```

3. Tag the current version for rollback:

   ```bash
   sudo docker tag herald-web:latest herald-web:rollback
   ```

   ```bash
   sudo docker tag herald-worker:latest herald-worker:rollback
   ```

4. Download the new code. If the server can't reach GitHub, see
   [Updating a server that can't reach GitHub](#updating-a-server-that-cant-reach-github) instead.

   ```bash
   sudo git pull --ff-only
   ```

5. **Optional but recommended.** Run the tests against the new code before switching. The current version keeps
   serving while they run, which takes about 5 minutes on a small server:

   ```bash
   sudo docker compose build web worker
   ```

   ```bash
   sudo docker compose run --rm --no-deps --entrypoint "" web python manage.py test --noinput
   ```

6. Switch to the new version. Database migrations run automatically:

   ```bash
   sudo docker compose up -d --build db web worker
   ```

7. Confirm it's healthy:

   ```bash
   sudo docker compose ps
   ```

   ```bash
   sudo docker compose logs web | grep -E "Applying|Error"
   ```

   **Expected result:** `db`, `web` and `worker` are up, and each `Applying ...` line ends in `OK`.

8. Sign in and open the Dashboard, both tabs of Applications, **Resolver teams**, **False positives**, and **Cloud
   Accounts > Upload Data**.

If anything goes wrong, see [Rolling back](#rolling-back).

<a id="what-to-check-for-your-starting-version"></a>

### What to check for your starting version

Find the row for the version the server runs now, and do what it says **and every row below it**.

| If the server runs a version older than | Before updating | After updating |
|---|---|---|
| `37e2a32` | Check `.env` has `DJANGO_SECRET_KEY` and `POSTGRES_PASSWORD`. See [below](#upgrading-from-a-version-before-37e2a32) | Add the HTTPS settings if Herald is behind HTTPS |
| `dddf36c` | Nothing | Upload the CMDB report before the first MFS12 report. See [below](#upgrading-to-the-servers-module-dddf36c) |
| `7201b49` | Nothing | The **worker** must run for any email to go out. Send one test notification, and check **Emails per minute** |
| `2fbb8cf` | Nothing extra: the backup in step 2 is what makes a rollback possible | If Nginx is in front, add the new upload locations. Add a second Administrator, and decide **Show handed-over vulnerabilities**. See [below](#resolver-teams-false-positives-and-routing-rules-2fbb8cf-to-7cb5169) |
| Any version | Take the backup in step 2 | Check the [upgrade notes](#upgrade-notes-by-version) for whether a rollback needs the backup |

For example, a server on `7201b49` needs only the `2fbb8cf` row: after updating, check Nginx, add a second
Administrator, and choose the setting. Rolling it back would need the backup.

<a id="updating-a-server-that-cant-reach-github"></a>

### Updating a server that can't reach GitHub

Prepare the new version on a machine that can, such as your laptop, and copy it across with your approved transfer
process. Run the commands on that machine from your Herald folder, up to date with `main`.

**If the server has a `.git` folder** (it was installed with `git clone`), send a Git bundle. It keeps the server's
history, so later updates and `git log` still work:

```bash
git bundle create herald-$(git rev-parse --short HEAD).bundle main
```

On the server, after steps 1 to 3, use the bundle instead of step 4:

```bash
sudo git pull --ff-only /path/to/herald-<COMMIT>.bundle main
```

**If the server has no `.git` folder** (it was installed from an archive), send the source as an archive. It contains
only tracked files, so the server's `.env` is left alone:

```bash
git archive --format=tar.gz -o herald-$(git rev-parse --short HEAD).tar.gz HEAD
```

On the server, after steps 1 to 3, unpack it over the existing folder instead of step 4:

```bash
sudo tar -xzf /path/to/herald-<COMMIT>.tar.gz -C /opt/herald
```

Then continue from step 5. Both ways still build the images on the server, which needs Docker Hub and PyPI. **If the
server can't reach those either**, build and save the images on the connected machine as in
[Installing on a restricted network](03-installation.md#316-installing-on-a-restricted-network), load them on the
server with `docker load`, and switch with `sudo docker compose up -d --no-build db web worker` instead of step 6.
Skip step 5's tests there, or run them on the connected machine.

### Upgrade notes by version

Every database migration so far only adds tables or columns, so updating never changes existing data. What differs is
whether **rolling back** needs the backup.

| Version | What it adds | Migrations | Roll back needs the backup? |
|---|---|---|---|
| `37e2a32` | Security and data-safety fixes, Django upgrade, required secrets | `vulns.0008` | **Yes**. See below |
| `dddf36c` | Servers module | `servers.0001`, `vulns.0009` | No |
| `29243a6` | Applications tabs, Cloud Accounts menu | None | No |
| `c3c1b92` | Search and paging on application pages | None | No |
| `0709832` | Bulk sends as batches | `vulns.0010` | No |
| `b393611` | Pause, cancel, retry; emails per minute; check page | `core.0004`, `vulns.0011` | No. Resume or cancel paused batches first |
| `7201b49` | Queued single sends and escalations, sending badge, summary email | `vulns.0012` | No. Let queued single sends finish first |
| `2fbb8cf` | Resolver teams, redesigned settings pages | `vulns.0013`, `vulns.0014`, `servers.0002`, `servers.0003`, `core.0005` | **Yes**. See below |
| `57b705e` | False positives and risk acceptances | `vulns.0015`, `servers.0004` | **Yes**, as for `2fbb8cf` |
| `d930909` | Routing rules | `vulns.0016`, `servers.0005` | **Yes**, as for `2fbb8cf` |
| `63875c2`, `7cb5169` | Applications list fix; teams page redesign, routing rules tab | None | No (to `d930909`) |
| `db88440` | Container routing rules run after a cloud account is assigned | None | No |

Check which migrations ran after an update:

```bash
sudo docker compose logs web | grep -E "Applying"
```

### Upgrading from a version before `37e2a32`

This release upgrades Django, adds migration `0008`, and stops using built-in default secrets. The upgrade from
`a67f567` was tested and kept all data.

1. **Check `.env` first.** `DJANGO_SECRET_KEY` and `POSTGRES_PASSWORD` must be present. These commands show only whether
   each one is set:

   ```bash
   sudo grep -cE '^DJANGO_SECRET_KEY=.+' /opt/herald/.env
   ```

   ```bash
   sudo grep -cE '^POSTGRES_PASSWORD=.+' /opt/herald/.env
   ```

   **Expected result:** `1` for each.

2. **If either is missing, keep the existing values.** Set `POSTGRES_PASSWORD` to the database's *current* password,
   which was `herald` if it was never changed. A new `DJANGO_SECRET_KEY` signs everyone out, and you'd need to enter the
   SMTP password again in **Settings > Email**.
3. Follow the [update steps](#46-updating-herald).
4. If Herald is behind HTTPS, add the five HTTPS settings from
   [Step 4](03-installation.md#35-step-4-create-the-configuration), and remove any `proxy_cookie_flags` and
   `Strict-Transport-Security` lines from Nginx.

> **Rolling back past this release needs the backup.** The older code can't save uploads once migration `0008` has run,
> so restore the database backup from before the upgrade as well as the older images.

### Upgrading to the Servers module (`dddf36c`)

This release adds the Servers module. Its migrations only add tables (`servers.0001`) and a `module` column to
follow-ups and notifications (`vulns.0009`), so no existing data changes. The upgrade from `37e2a32` was tested on the
live host on 26 November 2026 and kept all data.

1. Follow the [update steps](#46-updating-herald). No `.env` change is needed.
2. Confirm both migrations ran:

   ```bash
   sudo docker compose logs web | grep -E "Applying (servers|vulns)"
   ```

   **Expected result:** `Applying servers.0001_initial... OK` and `Applying vulns.0009_follow_up_modules... OK`.
3. Start using the module in this order: upload the **CMDB** report first, add team emails for any new App IDs, then
   upload **MFS12**. See [9. Server vulnerabilities](09-servers.md).

> **Rolling back this release doesn't need the backup.** The `module` column has a database default, so the older
> code keeps working with the new tables in place. Use the
> [steps below for an update with no database migration](#rolling-back). Server data stays in its tables, unused, and
> appears again if you upgrade later.

### Bulk sends and queued single sends (`0709832` to `7201b49`)

From `7201b49`, **the worker must be running for any email to go out**, including sends from an application's page
and escalations. After updating, send a test notification from one application's page and check its card turns to
**Sent**. Then check **Settings > Email Setting > Emails per minute** suits your mail server.

### Resolver teams, false positives and routing rules (`2fbb8cf` to `7cb5169`)

These arrive together (merged as `69f2cdd`). They add the **Resolver teams** and **False positives** menus, the
**Routing rules** tab, and redesigned settings pages. The upgrade needs no `.env` change.

1. Follow the [update steps](#46-updating-herald). The migrations add the team, hand-over history, routing rule and
   false positive tables, and nullable columns on the finding tables. Existing data doesn't change.
2. Open **Settings > General** and decide **Show handed-over vulnerabilities to application teams** (on by default).
   See [10.6](10-resolver-teams.md#106-what-application-teams-see).
3. Check that you have **two Administrators** (or an Administrator and the Superadmin): nobody can approve their own
   false positive request.
4. If Herald is behind Nginx, add the **CMDB**, **server scan** and **false positive evidence** upload locations from
   [Step 7](03-installation.md#38-step-7-set-up-https-with-nginx) (if they aren't there yet), then
   `sudo nginx -t && sudo systemctl reload nginx`. Without them, evidence files over 1 MB fail with **413 Request
   Entity Too Large**.
5. Add the resolver teams, then their routing rules. Use each rule's preview before saving.

The database grows with false positive **evidence files** (up to 5 files of 10 MB per request), which are stored in
the database and backed up with it.

> **Rolling back past `2fbb8cf` needs the backup.** The new `handed_over` column on the dashboard summary tables has no
> database default, so the older code can't rebuild the dashboard numbers once these migrations have run. Team
> follow-ups also have no application, which older code doesn't expect. Restore the database backup from before the
> upgrade as well as the older images. Hand-overs, rules and requests made since then are lost.

### Rolling back

**If the update had no database migration:**

```bash
sudo docker tag herald-web:rollback herald-web:latest
```

```bash
sudo docker tag herald-worker:rollback herald-worker:latest
```

```bash
sudo docker compose up -d --no-build web worker
```

**If the update's migrations need it** (see [the table above](#upgrade-notes-by-version)), restore the backup taken in
step 2 after rolling back the images, using [Restore](#restore). Any data entered since that backup is lost. Otherwise
the older code runs on the newer database, and the new tables are simply unused until you upgrade again.

Put the code back too, so a later build doesn't bring the new version back:

```bash
sudo git checkout <PREVIOUS_COMMIT>
```

When the fix is ready, return to the main branch with `sudo git checkout main`, then follow the update steps.

## 4.7 Common admin tasks

### Reset a password from the command line

Use this if nobody can sign in. It prompts you for the new password.

```bash
sudo docker compose exec web python manage.py changepassword <USER_EMAIL>
```

### List users

```bash
sudo docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select email, is_superuser, is_active, last_login from accounts_user order by email"'
```

### Rebuild dashboard numbers

Normally automatic. Use this if totals look stale:

```bash
sudo docker compose exec web python manage.py shell -c "from vulns import jobs; print(jobs.enqueue(jobs.SUMMARIES).pk)"
```

The rebuild also runs the routing rules, ends false positive approvals past their review date, and sends review-date
reminders, exactly as the daily refresh does.

### Run the routing rules now

Normally they run after imports, each day, and when a rule changes. To run them by hand for one module (`servers` or
`containers`):

```bash
sudo docker compose exec web python manage.py shell -c "from vulns import jobs; print(jobs.enqueue(jobs.ROUTE, {'module': 'servers'}).pk)"
```

### Changing the secret key

> Changing `DJANGO_SECRET_KEY` signs everyone out, invalidates reset links, and **makes the stored SMTP password
> unreadable**. Re-enter it in **Settings > Email** right after the change.

### Check database size

```bash
sudo docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select pg_size_pretty(pg_database_size(current_database()))"'
```

### Largest tables

```bash
sudo docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select relname, pg_size_pretty(pg_total_relation_size(oid)) from pg_class where relkind = '"'"'r'"'"' order by pg_total_relation_size(oid) desc limit 10"'
```

### Retention

Under **Settings > General**, **Keep full remediated details** defaults to **90 days**. Automatic archiving is **off**
by default. You can run it from that page.

After a very large archive, PostgreSQL reuses the free space for future data, but the files on disk don't shrink. A
`VACUUM FULL` would shrink them, but it **locks tables** and needs free disk equal to the table size. Use it only in a
maintenance window, with a backup.

<a id="48-troubleshooting"></a>

## 4.8 Troubleshooting

### Quick guide

| Symptom | Where to look |
|---|---|
| Website unavailable | `docker compose ps`, `docker compose logs web`, Nginx logs |
| Uploaded file stays Queued | Is the worker running? `docker compose logs worker` |
| File failed with "could be day/month or month/day" | Upload it again and choose **Date order** |
| Draft stuck on Reading | [Stuck draft](#stuck-draft) |
| Dashboard or Applications shows Server Error | [Pages show a server error](#pages-show-a-server-error) |
| Emails fail | **Notification log**, then Settings > Email test |
| Bulk send stays on "Waiting to start" | Is the worker running? `docker compose logs worker`. See [Bulk send stuck](#bulk-send-stuck) |
| A send from an application's page stays "Queued" | Is the worker running? See [Bulk send stuck](#bulk-send-stuck) |
| Batch rows marked **Check** | The worker stopped mid-send. See [Bulk send stuck](#bulk-send-stuck) |
| Dashboard numbers look old | Check the worker, then rebuild summaries |
| A routing rule didn't move findings | [Routing rules and hand-overs](#routing-rules-and-hand-overs) |
| A false positive is approved but still counts, or no reminder came | [False positives](#false-positives-troubleshooting) |
| The applications list shows Server Error after a team was emailed | Update to `63875c2` or later |
| Too many alerts became Remediated | [Wrong remediations](#wrong-remediations) |
| Users can't see an application | Their email must be in that application's contacts |
| Everything is slow | `docker stats`, disk space, and whether an import is running |

<a id="stuck-draft"></a>

### Stuck draft

**Symptom:** a file stays on **Reading** or **Queued**, and **Finalize** and **Discard** don't work.

Herald now handles the usual cause, [finding A2](07-code-review.md#finding-a2): when the worker crashes twice on a file, it
marks that file **Failed** so you can discard the draft. First check that the worker is running. Use the steps below only
if the file still doesn't change.

1. Check that the worker isn't actually busy:

   ```bash
   sudo docker compose logs --tail 20 worker
   ```

   ```bash
   sudo docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select id, kind, status, started_at, attempts from vulns_job where status in ('"'"'queued'"'"','"'"'running'"'"') order by id"'
   ```

   **Stop here if any job is `queued` or `running`.** Give it time to finish.

2. If no job is active, mark the stuck file as failed:

   ```bash
   sudo docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "update vulns_importfile set status = '"'"'failed'"'"', error = '"'"'Worker stopped before finishing'"'"' where status in ('"'"'queued'"'"','"'"'processing'"'"')"'
   ```

3. Open the import in Herald and click **Discard import**. Then upload the batches again.

If it crashed from lack of memory, raise `WORKER_MEMORY` in `.env` and run `sudo docker compose up -d worker`.

**A stuck server import** is handled the same way. In step 2, use the server files table instead, then click
**Discard** on the server import:

```bash
sudo docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "update servers_serverimportfile set status = '"'"'failed'"'"', error = '"'"'Worker stopped before finishing'"'"' where status in ('"'"'queued'"'"','"'"'processing'"'"')"'
```

**A CMDB upload stuck on Reading or Applying** with no active job: a failed read shows **Failed** and can be discarded.
A failed apply returns to **Preview**, with nothing saved, so it can be applied again.

<a id="pages-show-a-server-error"></a>

### Pages show a server error

**Symptom:** a page shows **Server Error (500)**.

1. Read the error:

   ```bash
   sudo docker compose logs --tail 80 web | grep -E "Error|Traceback"
   ```

2. **IDs containing `/`** no longer break pages or enter through imports, as described in
   [finding A1](07-code-review.md#finding-a1). If an older import stored one, it appears without a link and can't be
   emailed. To find any:

   ```bash
   sudo docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select app_id from vulns_application where app_id like '"'"'%/%'"'"'" -c "select distinct owner_app_id from vulns_vulnerability where owner_app_id like '"'"'%/%'"'"'" -c "select account_id from vulns_cloudaccount where account_id like '"'"'%/%'"'"'"'
   ```

3. **Take a backup, then ask a developer to correct the values.** The right fix depends on what the ID should be.
   Correct the source data too, because rows with `/` are now rejected.

<a id="wrong-remediations"></a>

### Wrong remediations

**Symptom:** after a finalize, many alerts that are still present are shown as Remediated.

- **The next complete upload corrects it.** Alerts seen in a newer scan are automatically marked **Reopened**.
- If the upload that follows has the *same* scan date, those alerts stay remediated, because Herald only reopens on a
  **newer** scan.
- To undo it fully, restore the backup taken before that import. Anything entered since then is lost.

**Prevent it** by following the [upload rules](06-user-guide.md#upload-rules).

**For server vulnerabilities,** a partial or filtered MFS12 upload is the usual cause. The next **complete** MFS12
upload corrects it: every remediated vulnerability that is listed again is marked **Reopened**, whatever its
`Last Detected` date. Prevent it with the [server upload rules](09-servers.md#server-upload-rules).

### Emails aren't arriving

1. Open **Notification log**, and read the error on the failed entry.
2. Send a **test email** from **Settings > Email Setting**.
3. Check that the server can reach the relay:

   ```bash
   nc -vz <SMTP_HOST> <SMTP_PORT>
   ```

| Error | Meaning |
|---|---|
| `Connection refused` or `timed out` | Firewall, wrong host, or wrong port |
| `Authentication failed` | Wrong username or password |
| `Relay access denied` | The relay doesn't allow this server or sender |
| `Message size exceeds` | Lower **Largest email attachment** |
| `421` or `452` with "too many" during a bulk send | The server's sending limit. Lower **Emails per minute**, then **Retry failed** |
| SMTP login fails after a key change | Re-enter the SMTP password |

<a id="bulk-send-stuck"></a>

### Bulk send stuck or rows marked Check

A batch is sent by the worker, one application at a time.

- **"Waiting to start" for more than a minute:** the worker isn't running, or another job is ahead of it. Check
  `sudo docker compose ps` and `sudo docker compose logs --tail 50 worker`. A long import runs first; the batch starts
  after it.
- **It stopped part way:** start the worker if it's down. It resumes the batch from the next waiting application, and
  never re-sends one marked **Sent**.
- **Rows marked Check:** the worker stopped while sending those emails, for example during a restart or an update.
  Herald can't know whether the mail server accepted them, so it doesn't send them again. Ask those teams, and click
  **Send again** on a row if its email didn't arrive.
- **"Paused" and nothing happens:** someone paused it. Click **Resume** on the batch page.
- **A send from an application's page stays "Queued":** the worker isn't running, or a bulk send is in its minute of
  sending (wait up to a minute). Check `sudo docker compose ps`.
- **No summary email after a bulk send with failures:** the summary goes to the email of whoever started the batch,
  through the same mail server. If it fails, it's only logged in `sudo docker compose logs worker`; the batch page
  shows the same counts.
- **Many rows failed partway through** with errors such as `421` or `452`: the mail server is limiting how fast
  Herald sends. Lower **Settings > Email setting > Emails per minute**, then click **Retry failed**.

To see what the worker is doing:

```bash
sudo docker compose logs --tail 20 worker
```

Each batch run shows as `Job <id>: send_batch`. A batch longer than a minute shows several, because it lets waiting
imports run in between.

<a id="routing-rules-and-hand-overs"></a>

### Routing rules and hand-overs

- **The rules page says rules are running for a long time:** the `route` job runs in the worker after other jobs. Check
  `sudo docker compose ps` and `sudo docker compose logs --tail 50 worker`.
- **A rule didn't move a finding:** open the rule's editor and read the preview. The finding may be taken by an earlier
  rule, or **Placed by hand** (someone handed it over or back), which rules never change. Tick it and choose **Let the
  routing rules decide** to free it.
- **A container rule with an App ID condition missed newly assigned accounts:** before `db88440`, it caught up only
  at the next import or daily refresh. Update, or [run the rules now](#run-the-routing-rules-now).
- **Who moved this finding?** **why** in the **Handled by** column shows every move, by person or rule.

<a id="false-positives-troubleshooting"></a>

### False positives

- **Approved, but the findings still count:** the dashboard numbers update right after the decision. If a finding was
  fixed and has come back, it counts again by design; the request's history says "found again".
- **"Another Administrator must approve this":** nobody approves their own request. Ask a second Administrator.
- **No reminder email:** reminders go to the requester 14 days before the review date, once, from the daily refresh.
  Check the worker ran today's `summaries` (or `archive`) job and the **Notification log**'s mail settings. A
  requester without an email gets none.
- **An evidence file won't upload:** only the listed file types are accepted, up to 10 MB each and 5 per request. The
  web server's upload limit must also allow it (`client_max_body_size` in Nginx).

### After a database crash

Draft rows are held in a table PostgreSQL clears after a crash, as described in
[finding D3](07-code-review.md#finding-d3). **Discard any open draft and upload it again.** Finalized data isn't affected.

### Out of disk space

1. See what's using it:

   ```bash
   sudo docker system df
   ```

   ```bash
   sudo du -sh /var/backups/herald /var/lib/docker
   ```

2. Remove unused build layers:

   ```bash
   sudo docker builder prune
   ```

3. Move older backups off the server.

> **Don't delete Docker volumes** or use `docker system prune --volumes`. That can delete the database.

<a id="49-tuning-for-a-larger-server"></a>

## 4.9 Tuning for a larger server

Add these to `.env`, then run `sudo docker compose up -d db web worker`.

| Setting | Default | 4 GB server | 8 GB server |
|---|---|---|---|
| `DB_MEMORY` | `1g` | `2g` | `4g` |
| `PG_SHARED_BUFFERS` | `256MB` | `512MB` | `1GB` |
| `PG_CACHE_SIZE` | `768MB` | `1500MB` | `3GB` |
| `PG_WORK_MEM` | `16MB` | `32MB` | `64MB` |
| `PG_MAINTENANCE_MEM` | `128MB` | `256MB` | `512MB` |
| `WEB_MEMORY` | `384m` | `512m` | `768m` |
| `WORKER_MEMORY` | `384m` | `768m` | `1g` |

These are starting points and weren't benchmarked. Test with your data and watch memory use. **Keep one worker.** See
[Background jobs](05-architecture.md#58-background-jobs).

## 4.10 Security operations

- Keep Herald on an internal network until the open High findings in the [code review](07-code-review.md#2-what-to-fix-first) are resolved.
- Apply Ubuntu security updates monthly, or enable `unattended-upgrades`.
- Don't run Mailpit in production. It shows all emails, including password reset links, to anyone who can reach it.
- Limit SSH to administrators and use keys rather than passwords.
- Remove or disable users when they leave.
- Keep `.env` and backups readable only by administrators.
- Remember that **contact emails grant access**: adding an email to an application lets that person's User account view it.
- Review [dependency advisories](07-code-review.md#finding-s1) at least quarterly.

## 4.11 Disaster recovery summary

| Situation | Action | Data lost |
|---|---|---|
| Bad update | Roll back | None, unless its migrations need the backup (see [4.6](#upgrade-notes-by-version)) |
| Bad import | Restore the pre-import backup | Work since that backup |
| Container crash | Docker restarts it | None |
| Database crash | PostgreSQL recovers on restart | Open draft only |
| Server lost | Rebuild, then restore from off-server backup | Work since the last backup |

Decide your acceptable data loss and recovery time. With daily backups, you can lose up to one day of work. Take a manual
backup right before each weekly import, so a bad import is easy to undo.
