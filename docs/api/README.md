# Herald API v1

Herald knows who owns what: which application (App ID) owns each server, cloud account and vulnerability finding, and
who its contacts are. The API lets other systems read that, in bulk or one item at a time. Its first user is the End of
Life (EoL) application.

- **Base URL**: `https://<herald-host>/api/v1/` (locally `http://localhost:8000/api/v1/`)
- **Interactive documentation**: `/api/v1/docs` (sign in to Herald, or send a token)
- **OpenAPI schema**: `/api/v1/openapi.json` (needs a token or a sign-in), and the same file in this repository,
  [`openapi.json`](openapi.json). Generate a client from it, for example
  `npx @openapitools/openapi-generator-cli generate -i openapi.json -g typescript-fetch -o herald-client`.
- **Read-only**: there are no write endpoints yet.
- **Stable**: field names don't change within v1. New fields may be added, so ignore fields you don't know.

## 1. Get a token

A Herald Superadmin or Administrator does this, then sends the token to your team over a secure channel.

1. **Settings > Service accounts > Add a service account**: a name (`EoL application`), your team's mailbox as owner
   email, and how many requests per minute it may make (600 by default, shared by all its tokens).
2. On the account's page, **Create a token**: a name (`production sync`), the scopes it needs, and how long it is
   valid (30, 90 or 180 days, a year, or never).
3. Copy the token (`hrd_...`). It is shown **once**; Herald keeps only a SHA-256 hash of it.

| Scope | Gives |
|---|---|
| `applications:read` | Applications, cloud accounts, resolver teams, and `/lookup` |
| `contacts:read` | Contact names and emails on applications and teams (without it, `contacts` is `null`) |
| `servers:read` | CMDB servers with OS, version, CI ID, IPs and matched Qualys hosts; look-ups by hostname and CI ID |
| `findings:read` | Cloud and server findings, summaries, dashboard totals, false positives |

Revoking a token, or **disabling** the service account, stops it at once. Herald shows each token's last use, and
writes token changes, refused calls with dead tokens and rate-limit hits to its audit log.

## 2. Or use your identity provider (OAuth2 client credentials)

If your services already get tokens from the company identity provider (Entra ID, Cognito, Okta…), Herald can accept
those instead of an `hrd_` token, when its operators have set it up (`HERALD_OAUTH_*`, see
[Technical reference — API OAuth2 Client Credentials](../reference.md#api-oauth2-client-credentials)). An Administrator
puts your app's **client ID** and the scopes it may use on your service account.

```bash
# Entra ID: an app registration for your service, granted access to Herald's app registration.
TOKEN=$(curl -s https://login.microsoftonline.com/$TENANT/oauth2/v2.0/token \
  -d grant_type=client_credentials -d client_id=$CLIENT_ID -d client_secret=$CLIENT_SECRET \
  -d scope=api://herald/.default | jq -r .access_token)

# Cognito: an app client with client credentials enabled.
TOKEN=$(curl -s -u $CLIENT_ID:$CLIENT_SECRET https://$DOMAIN.auth.$REGION.amazoncognito.com/oauth2/token \
  -d grant_type=client_credentials | jq -r .access_token)

curl -H "Authorization: Bearer $TOKEN" https://herald.example.com/api/v1/me     # "kind": "oauth"
```

Herald checks the token's signature against the provider's keys, its issuer, expiry and audience, then finds the
service account by the `azp`, `client_id` or `appid` claim. Scopes come from Herald, not from the token. The
account's rate limit covers both kinds of token, and disabling the account refuses both.

People signed in to Herald can also call the API from their browser. They see what their role allows and have no rate
limit.

## 3. First calls

```bash
export HERALD=https://herald.example.com/api/v1
export TOKEN=hrd_...
alias h='curl -sS -H "Authorization: Bearer $TOKEN"'

h $HERALD/me        # which account and token, scopes, rate limit, expiry
```

### Who owns this?

```bash
h "$HERALD/lookup?hostname=web01.corp.example.com"   # CMDB name, FQDN, name without domain, or Qualys name
h "$HERALD/lookup?ci_id=CI-100"                      # CMDB CI ID (u_ci_global_id)
h "$HERALD/lookup?account_id=111122223333"           # AWS account or Azure subscription (&provider=aws|azure)
h "$HERALD/lookup?app_id=APP-0001"
```

```json
{
  "matched_by": "hostname",
  "application": {"app_id": "APP-0001", "name": "Portal", "contacts": [{"role": "support", "email": "team@example.com", "name": "", "source": "manual"}], "...": "..."},
  "server": {"name": "WEB01", "ci_id": "CI-100", "os": "Windows Server 2012 R2", "os_version": "6.3", "...": "..."},
  "cloud_account": null
}
```

Pass exactly one ID. `application` is `null` when the server or account has no owner yet. 404 means nothing matched;
409 `ambiguous` means several did, and `error.details` lists them (for example two `web02` in different domains).

### One item

```bash
h $HERALD/applications/APP-0001              # with contacts, cloud accounts and server count
h $HERALD/applications/APP-0001/contacts
h $HERALD/servers/web01.corp.example.com     # every CMDB column under "attributes"
h $HERALD/servers/by-ci-id/CI-100
h $HERALD/cloud-accounts/111122223333
h $HERALD/cloud-findings/<alert-id>          # with the vulnerability's description
h $HERALD/server-findings/<id>               # with threat, solution, results and SLO due date
```

### Lists, filters and summaries

```bash
h "$HERALD/servers?os=Windows%20Server%202012&status=active"
h "$HERALD/servers?ip=192.0.2.10"
h "$HERALD/cloud-findings?eol_before=2026-12-31&os=Ubuntu"   # cloud assets on an OS past end of life
h "$HERALD/server-findings?ci_id=CI-100&severity=5"
h "$HERALD/cloud-findings/summary?app_id=APP-0001"
h "$HERALD/server-findings/summary?hostname=web01"
h "$HERALD/dashboard?source=server&app_id=APP-0001"
```

## 4. Endpoints

| Endpoint | Scope | Returns |
|---|---|---|
| `GET /health` | none | `{"status": "ok"}` |
| `GET /me` | any | The calling account or user, token, scopes and rate limit |
| `GET /lookup?app_id=\|hostname=\|ci_id=\|account_id=` (`&provider=`) | applications (+ servers for hostname and CI ID) | Who owns it: the application with contacts, and the server or cloud account |
| `GET /applications?q=&contact=` | applications | Applications with their contacts |
| `GET /applications/{app_id}` | applications | One application (capitals ignored), its cloud accounts and server count |
| `GET /applications/{app_id}/contacts` | contacts | Its contacts |
| `GET /servers?q=&app_id=&hostname=&ci_id=&ip=&os=&os_version=&environment=&status=active\|retired&assigned=true\|false` | servers | CMDB servers with OS, version and matched Qualys hosts |
| `GET /servers/{hostname}` | servers | One server by CMDB name, FQDN, name without domain or Qualys name, with every CMDB column |
| `GET /servers/by-ci-id/{ci_id}` | servers | One server by CI ID |
| `GET /cloud-accounts?app_id=&provider=&assigned=` | applications | Cloud accounts |
| `GET /cloud-accounts/{account_id}?provider=` | applications | One AWS account or Azure subscription |
| `GET /cloud-findings?…` | findings | Cloud findings (filters below), with the asset's OS and end-of-life date |
| `GET /cloud-findings/summary?app_id=&account=&asset_id=` | findings | Open cloud findings by severity, and how many are past SLO |
| `GET /cloud-findings/{alert_id}` | findings | One cloud finding |
| `GET /server-findings?…` | findings | Server findings (filters below) |
| `GET /server-findings/summary?app_id=&server=&hostname=&ci_id=` | findings | Open server findings by severity, and how many are past SLO |
| `GET /server-findings/{id}` | findings | One server finding |
| `GET /dashboard?source=cloud\|server&app_id=` | findings | Dashboard totals: open, past SLO, Not seen, by severity, top applications, weekly flow |
| `GET /dispositions?status=&kind=&source=`, `GET /dispositions/{id}` | findings | False positives and risk acceptances |
| `GET /resolver-teams` | applications (+ contacts for emails) | Resolver teams and how many open findings each fixes |

Every list also takes `updated_since`, `limit` and `cursor` (see [Paging](#5-paging-and-incremental-sync)).

**Finding filters**

| Filter | Cloud | Server | Values |
|---|---|---|---|
| `status` | ✓ | ✓ | `open` (default), `remediated` or `all` |
| `severity` | ✓ | ✓ | `5` Critical, `4` High, `3` Medium, `2` Low, `1` Info |
| `app_id`, `q` | ✓ | ✓ | App ID; free-text search |
| `account`, `provider`, `asset_type`, `asset_id`, `os`, `eol_before` | ✓ | | Cloud account ID, `aws`/`azure`/…, asset, OS, end of life before a date |
| `server`, `hostname`, `ci_id`, `os`, `detection_type`, `kev` | | ✓ | CMDB server, any hostname, CI ID, OS, `confirmed`, `potential` or `information`, `true` for CISA known exploited |
| `owner` | ✓ | ✓ | Cloud: `unassigned`, `assigned`. Server: `unmatched`, `no_app` |
| `slo` | ✓ | ✓ | `overdue`: open and past SLO |
| `seen` | ✓ | ✓ | `not_seen`: open but not reported recently |
| `team` | ✓ | ✓ | `app` (the application team fixes it), `any` (a resolver team does) or a team's id |
| `disposition` | ✓ | ✓ | `counted`, `excluded`, `false_positive`, `risk_accepted`, `pending` or a request's id |

**What the fields mean**

- `severity` in responses is the label: `Critical`, `High`, `Medium`, `Low` or `Info`.
- `app_id` is the owner, `null` when nobody owns it. On cloud findings, `app_id_from` says where it came from:
  `finding` (the Salus alert), `account` (its cloud account) or empty. On server findings, `server` is `null` when the
  Qualys host isn't matched to a CMDB server.
- `resolver_team` is the team that fixes it instead of the application team (`null` for the application team), and
  `team_placed_by` is `person` or `rule`.
- `disposition` is `{"id", "kind", "review_by"}` when an approved false positive or risk acceptance stops the finding
  counting, else `null`. Summaries and the dashboard leave those findings out.
- Server findings have `slo_due` (first detected plus the SLO days for its severity); cloud findings have `slo_date`
  from Salus.

See [How Herald works](../concepts.md) for ownership, the finding lifecycle and SLO rules.

## 5. Paging and incremental sync

Every list returns:

```json
{"items": [ ... ], "next_cursor": "eyJ1Ijpm...", "has_more": true}
```

Pass `next_cursor` back as `cursor` until `has_more` is `false`. `limit` is 100 by default and 1000 at most. Paging
is by keyset, so the last page of millions of findings is as fast as the first. There is no total count: use the
summary endpoints for counts.

To keep a copy in sync:

1. **First sync:** page through each list (with `status=all` for findings).
2. **Later syncs:** add `updated_since=<time>` (ISO 8601; UTC when there is no offset). Only rows created or changed
   since then come back, oldest change first. Use the largest `updated_at` you received, **minus a few minutes**, as
   the next `updated_since`: re-reading a few rows is harmless, missing one isn't.
3. A cursor belongs to the query that made it: don't change filters or `updated_since` halfway through.

A row counts as changed when any of its fields change, and also when its **owner** changes through something else: a
cloud finding whose account gets an App ID, a server finding whose host is matched to another server or whose server
gets another App ID, an application whose contacts change, and rows that lose their App ID when an application is
deleted. Remediated and reopened findings change too. **Deletions are not reported**; a periodic full sync catches
them, and the `application.changed` webhook reports deleted applications.

```bash
cursor=""
while :; do
  page=$(h "$HERALD/server-findings?status=all&limit=1000&updated_since=2026-12-15T00:00:00Z&cursor=$cursor")
  echo "$page" | jq -c '.items[]' >> server-findings.jsonl
  [ "$(echo "$page" | jq -r .has_more)" = "true" ] || break
  cursor=$(echo "$page" | jq -r .next_cursor)
done
```

## 6. Errors and limits

Every error has the same shape. `code` is stable; `message` is for people.

```json
{"error": {"code": "insufficient_scope", "message": "This token doesn't have the 'servers:read' scope.", "details": null}}
```

| HTTP | `code` | When |
|---|---|---|
| 400 | `bad_request`, `invalid_cursor` | `/lookup` without exactly one ID; a cursor Herald didn't give, or from another query |
| 401 | `unauthorized` | No token; an unknown, revoked or expired token; or a disabled service account |
| 403 | `insufficient_scope` | The token lacks the endpoint's scope |
| 404 | `not_found` | No such item, or not one the caller may see |
| 409 | `ambiguous` | A look-up matched several items; `details` lists them |
| 422 | `invalid_request` | A parameter is not valid (`details` names it), for example `limit=5000` |
| 429 | `rate_limited` | Over the service account's requests per minute; wait `Retry-After` seconds |

Times are ISO 8601 in UTC with millisecond precision.

## 7. Webhooks

Instead of polling, ask a Herald Administrator to add a webhook (**Settings > Webhooks**) pointing at an `https://`
URL of yours, for the events you want. You get its signing secret once.

```
POST /your/hook
X-Herald-Event: ownership.changed
X-Herald-Delivery: 5d0c3b0e-...           (the event id: the same on every retry; ignore one you've seen)
X-Herald-Timestamp: 1765875600
X-Herald-Signature: sha256=9f2c...

{"id": "5d0c3b0e-...", "event": "ownership.changed", "created_at": "2026-12-16T09:00:00Z",
 "data": {"object": "server", "name": "WEB01", "ci_id": "CI-100", "app_id": [null, "APP-0001"]}}
```

| Event | When, and its `data` |
|---|---|
| `import.applied` | A CMDB, Salus or Qualys import was applied: `import_id`, `kind` (`cmdb`, `salus`, `qualys`), `applied_at`, `counts`. Many rows may have changed: run your `updated_since` sync |
| `application.changed` | An application was created, edited (`fields`), deleted, or its contacts changed in Herald: `app_id`, `change` |
| `ownership.changed` | A person gave a cloud account or server an App ID, matched a Qualys host, or handed findings to a resolver team. `object` is `cloud_account` (`provider`, `account_id`, `app_id` [old, new], `findings_moved`), `server` (`name`, `ci_id`, `app_id` [old, new]), `qualys_host` (`qualys_asset_id`, `name`, `server` [old, new]) or `findings` (`source`, finding `findings` ids, `team` or null). Routing rules moving findings don't send it: follow `import.applied` |
| `disposition.changed` | A false positive or risk acceptance was approved, rejected, renewed, revoked or expired: `id`, `kind`, `status`, `action`, `source`, `scope`, `key`, `app_ids`, `review_by`, `active_count` |
| `ping` | A test sent from the webhook's page |

Events carry IDs; read the details from the API. Check the signature (an HMAC-SHA256 of `"<timestamp>.<body>"` with the
secret) before trusting the body, and refuse old timestamps:

```python
import hashlib, hmac, time


def verify(secret: str, headers, body: bytes) -> bool:
    ts = headers["X-Herald-Timestamp"]
    expected = hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    fresh = abs(time.time() - int(ts)) < 300
    return fresh and hmac.compare_digest(headers["X-Herald-Signature"], f"sha256={expected}")
```

```javascript
const crypto = require("crypto");
function verify(secret, headers, rawBody) {
  const ts = headers["x-herald-timestamp"];
  const expected = "sha256=" + crypto.createHmac("sha256", secret).update(`${ts}.`).update(rawBody).digest("hex");
  const sig = headers["x-herald-signature"] || "";
  return Math.abs(Date.now() / 1000 - Number(ts)) < 300 && sig.length === expected.length &&
    crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}
```

Answer with a 2xx within 10 seconds (queue your work). Otherwise Herald retries after 1, 5 and 30 minutes, 2 and 12
hours, then gives up; Herald's operators can send any delivery again. Redirects are not followed. Events can arrive
more than once and out of order: treat each as "go and re-read this", and use the API for the current state.

## 8. Open questions with the EoL team

The API was built on these assumptions while we wait for the EoL team's answers. Each can change.

| Assumption | If the answer is different |
|---|---|
| **Pull, with optional push**: the EoL application calls the API, and can subscribe to webhooks | Files to S3 or SQS would be new work |
| **They hold some of: App ID, hostname, CMDB CI ID, AWS account or Azure subscription ID.** All four can be looked up | A new ID (say, an EC2 instance ID) is a new filter |
| **Service account tokens, or identity provider tokens**, read-only | Mutual TLS or AWS IAM (SigV4) would be new work |
| **The EoL application can reach Herald over HTTPS** (company network, VPN or Direct Connect) | Herald can move to AWS (the Docker setup runs on EC2 as it is), or push to them |
| **They sync everything once, then ask for changes** with `updated_since`, at most a few hundred calls a minute | The rate limit is set per service account |
| **Herald has no end-of-life dates for CMDB servers**, only the OS and version. The EoL application owns that mapping. Salus gives an end-of-life date for cloud assets, which Herald passes on | Storing EoL dates in Herald would be a new import or endpoint |
| **Deletions aren't reported** by `updated_since`; a weekly full sync catches them | Tombstones in the API |
| **They only read** | Tell us what they need to change, for example a server's App ID |

Herald developers: see [Development](../development.md#5-extending-the-api) and [Architecture — API v1, SSO, and Webhooks](../architecture.md#12-api-v1-sso-and-webhooks). Return to the [Documentation hub](../README.md).
