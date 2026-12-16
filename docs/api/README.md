# Herald API v1: guide for the End of Life (EoL) team

Herald knows who owns what: which application (App ID) owns each server, cloud account and vulnerability finding,
and who its contacts are. This API lets the EoL application read that, in bulk or one item at a time.

- Base URL: `https://<herald-host>/api/v1/` (locally `http://localhost:8000/api/v1/`)
- Interactive documentation: `/api/v1/docs` (sign in to Herald, or send a token)
- OpenAPI schema: `/api/v1/openapi.json` (needs a token or a Herald sign-in), and the same file in this repository:
  [`docs/api/openapi.json`](openapi.json). Generate a client from it, for example
  `npx @openapitools/openapi-generator-cli generate -i openapi.json -g typescript-fetch -o herald-client`.

## Assumptions to confirm with the EoL team

We haven't had answers to the open questions yet (pull or push, which IDs, how services authenticate, how the
networks connect). Phase 6 is built on these defaults; each can change once the EoL team answers.

| # | Assumption | If the answer is different |
|---|---|---|
| 1 | **Pull, with optional push.** The EoL application calls Herald's API. Since Phase 7 Herald can also send webhooks when things change (section 6), so they can sync on events instead of on a timer. | Files to S3/SQS would be new work. |
| 2 | **They may hold any of: App ID, hostname, CMDB CI ID, AWS account ID / Azure subscription ID.** All four can be looked up. | Unused look-ups can stay; a new ID (say, an EC2 instance ID) is a new filter. |
| 3 | **API keys (bearer tokens) for a service account**, read-only scopes, shown once and stored hashed, with expiry and revoke. Since Phase 7, **or** an access token from the company identity provider (OAuth2 client credentials, section 2), if Herald is set up for it. | Mutual TLS or AWS IAM (SigV4) would be new work. |
| 4 | **The EoL app can reach Herald over HTTPS** (company network, VPN or Direct Connect). | If not, Herald can move to AWS (the Docker setup runs on EC2 as is), or push to them. |
| 5 | **Their sync pages through everything once, then asks for changes** with `updated_since`, at most a few hundred calls a minute. | The rate limit is set per service account. |
| 6 | **Herald has no end-of-life dates for CMDB servers**, only the OS and version from CMDB and Qualys. The EoL app owns the OS → end-of-life mapping. Salus gives an end-of-life date for cloud assets, which Herald passes on. | If they want Herald to store EoL dates, that's a new import or endpoint. |
| 7 | **Deletions aren't reported** by `updated_since`. Applications and servers are rarely deleted; a weekly full sync catches them. The `application.changed` webhook does report deleted applications. | Tombstones in the API. |
| 8 | **The EoL app only reads.** No write endpoints yet. | Tell us what they need to change (e.g. a server's App ID). |

## 1. Get a token

A Herald Superadmin or Administrator does this, then sends the token to the EoL team over a secure channel.

1. **Settings > Service accounts > Add a service account**: name `EoL application`, the team's mailbox as owner
   email, and the requests per minute it may make (600 by default, shared by all its tokens).
2. On the account's page, **Create a token**: a name (`production sync`), the scopes it needs and how long it is
   valid (30 days to 1 year, or never).
3. Copy the token (`hrd_...`). It is shown **once**; Herald stores only a SHA-256 hash of it.

| Scope | Gives |
|---|---|
| `applications:read` | Applications, cloud accounts, and `/lookup` |
| `contacts:read` | Contact names and emails on applications (without it, `contacts` is `null`) |
| `servers:read` | Servers from CMDB, with OS, version, CI ID, IPs and matched Qualys hosts; hostname and CI ID look-ups |
| `findings:read` | Cloud (Salus) and server (Qualys) findings, summaries and dashboard totals |

Revoke a token, or **Disable** the whole service account, on the same page; calls with it fail at once. Last use is
shown per token. Creating, revoking, disabling, refused calls with dead tokens and rate-limit hits are written to
Herald's audit log.

## 2. Or use your identity provider (OAuth2 client credentials)

If your services already get tokens from the company identity provider (Entra ID, Cognito, Okta...), Herald can
accept those instead of an `hrd_` key. Herald's operators set `HERALD_OAUTH_ISSUER`, `HERALD_OAUTH_JWKS_URL` and,
where the provider puts one in the token, `HERALD_OAUTH_AUDIENCE`; an Administrator puts your app's **client ID**
and the scopes it may use on your service account.

```bash
# Entra ID: an app registration for the EoL service, granted access to Herald's app registration.
TOKEN=$(curl -s https://login.microsoftonline.com/$TENANT/oauth2/v2.0/token \
  -d grant_type=client_credentials -d client_id=$CLIENT_ID -d client_secret=$CLIENT_SECRET \
  -d scope=api://herald/.default | jq -r .access_token)
# Cognito: an app client with client credentials enabled.
TOKEN=$(curl -s -u $CLIENT_ID:$CLIENT_SECRET https://$DOMAIN.auth.$REGION.amazoncognito.com/oauth2/token \
  -d grant_type=client_credentials | jq -r .access_token)

curl -H "Authorization: Bearer $TOKEN" https://herald.example.com/api/v1/me     # "kind": "oauth"
```

Herald checks the signature against the provider's keys, the issuer, expiry and audience, then finds the service
account by the token's `azp`, `client_id` or `appid` claim. Scopes come from Herald, not from the token. The
account's rate limit applies to both kinds of token together, and disabling the account refuses both.

## 3. Call the API

```bash
export HERALD=https://herald.example.com/api/v1
export TOKEN=hrd_...
alias h='curl -sS -H "Authorization: Bearer $TOKEN"'

h $HERALD/me                                    # which account, scopes, rate limit, expiry
```

### Who owns this?

```bash
h "$HERALD/lookup?hostname=web01.corp.example.com"   # CMDB name, FQDN, name without domain or Qualys name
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

`application` is `null` when the server or account has no owner yet. 404 means nothing matched; 409 `ambiguous`
means several did, and `error.details` lists them (for example two `web02` in different domains).

### One item

```bash
h $HERALD/applications/APP-0001              # with contacts, cloud accounts and server count
h $HERALD/applications/APP-0001/contacts
h $HERALD/servers/web01.corp.example.com     # every CMDB column under "attributes"
h $HERALD/servers/by-ci-id/CI-100
h $HERALD/cloud-accounts/111122223333
h $HERALD/cloud-findings/<alert-id>
h $HERALD/server-findings/<id>
```

### Lists, filters and summaries

```bash
h "$HERALD/servers?os=Windows%20Server%202012&status=active"
h "$HERALD/servers?ip=192.0.2.10"
h "$HERALD/cloud-findings?eol_before=2026-12-31&os=Ubuntu"      # cloud assets on an OS past end of life
h "$HERALD/server-findings?ci_id=CI-100&severity=5"
h "$HERALD/cloud-findings/summary?app_id=APP-0001"
h "$HERALD/server-findings/summary?hostname=web01"
h "$HERALD/dashboard?source=server&app_id=APP-0001"
```

Findings lists return **open** findings unless you pass `status=remediated` or `status=all`.

Some findings are fixed by a **resolver team** (security agents, network, a cloud platform team) rather than the
application's own team. Findings say so in `resolver_team` (the team's name, or null) and `team_placed_by` (`person`
or `rule`); filter with `team=app`, `team=any` or `team=<id>` from `GET /resolver-teams`. The App ID still says whose
application it is.

Findings an Administrator approved as a **false positive** or **risk accepted** are still open but don't count:
`disposition` is `{"id", "kind", "review_by"}` (null when it counts), the summaries leave them out, and
`GET /dispositions` lists the requests (`updated_since` works there too). Filter findings with `disposition=counted`,
`excluded`, `false_positive`, `risk_accepted`, `pending` or a request's id.

## 4. Paging and incremental sync

Every list returns:

```json
{"items": [ ... ], "next_cursor": "eyJ1Ijpm...", "has_more": true}
```

Pass `next_cursor` back as `cursor` until `has_more` is `false`. `limit` is 100 by default and 1000 at most. Paging
is by keyset, so the last page of 6 million findings is as fast as the first; there is no total count (use the
summary endpoints for counts).

To keep a copy in sync:

1. **First sync:** page through each list with `status=all` for findings.
2. **Later syncs:** add `updated_since=<time>` (ISO 8601; UTC when no offset is given). Only rows created or
   changed since then come back, oldest change first. Use the largest `updated_at` you received, **minus a few
   minutes**, as the next `updated_since`; re-reading a few rows is harmless, missing one isn't.
3. A cursor belongs to the query that made it; don't change filters or `updated_since` halfway through.

What counts as a change: any field of the row, and also a change of **owner** that the row only inherits: a cloud
finding whose account gets an App ID, a server finding whose Qualys host is matched to another server or whose
server gets another App ID, an application whose contacts change, and rows that lose their App ID when an
application is deleted. Remediated and reopened findings get a new `updated_at` too.

```bash
cursor=""
while :; do
  page=$(h "$HERALD/server-findings?status=all&limit=1000&updated_since=2026-12-15T00:00:00Z&cursor=$cursor")
  echo "$page" | jq -c '.items[]' >> server-findings.jsonl
  [ "$(echo "$page" | jq -r .has_more)" = "true" ] || break
  cursor=$(echo "$page" | jq -r .next_cursor)
done
```

## 5. Errors and limits

Every error has the same shape; `code` is stable, `message` is for people:

```json
{"error": {"code": "insufficient_scope", "message": "This token doesn't have the 'servers:read' scope.", "details": null}}
```

| HTTP | `code` | When |
|---|---|---|
| 400 | `bad_request`, `invalid_cursor` | `/lookup` without exactly one ID; a cursor Herald didn't give, or from another query |
| 401 | `unauthorized` | No token, unknown, revoked or expired token, or the service account is disabled |
| 403 | `insufficient_scope` | The token lacks the endpoint's scope (listed in each endpoint's description) |
| 404 | `not_found` | No such item, or not one the caller may see |
| 409 | `ambiguous` | A look-up matched several items; `details` lists them |
| 422 | `invalid_request` | A parameter is not valid (`details` names it), e.g. `limit=5000` |
| 429 | `rate_limited` | Over the service account's requests per minute; wait for `Retry-After` seconds |

Times are ISO 8601 in UTC with millisecond precision. Field names don't change within v1; new fields may be added,
so ignore fields you don't know.

## 6. Webhooks (push)

Instead of polling, you can ask a Herald Administrator to add a webhook (**Settings > Webhooks**) pointing at an
`https://` URL of yours, subscribed to the events you want. You get the signing secret once.

```json
POST /your/hook
X-Herald-Event: ownership.changed
X-Herald-Delivery: 5d0c3b0e-...           (event id: the same on every retry; ignore one you've seen)
X-Herald-Timestamp: 1765875600
X-Herald-Signature: sha256=9f2c...

{"id": "5d0c3b0e-...", "event": "ownership.changed", "created_at": "2026-12-16T09:00:00Z",
 "data": {"object": "server", "name": "WEB01", "ci_id": "CI-100", "app_id": [null, "APP-0001"]}}
```

| Event | `data` |
|---|---|
| `import.applied` | `import_id`, `kind` (`cmdb`, `salus`, `qualys`), `applied_at`, `counts`. Many rows may have changed: run your `updated_since` sync |
| `application.changed` | `app_id`, `change` (`created`, `updated` with `fields`, `contacts`, `deleted`) |
| `ownership.changed` | `object`: `cloud_account` (`provider`, `account_id`, `app_id` [old, new], `findings_moved`), `server` (`name`, `ci_id`, `app_id` [old, new]), `qualys_host` (`qualys_asset_id`, `name`, `server` [old, new]) or `findings` handed to a resolver team by a person (`source`, `findings` ids, `team` or null) |
| `disposition.changed` | `id`, `kind`, `status`, `action` (approved, rejected, renewed, revoked, expired), `source`, `scope`, `key`, `app_ids`, `review_by`, `active_count` |
| `ping` | A test from the webhook's page |

Check the signature before trusting the body, and refuse old timestamps (say, more than 5 minutes):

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

Answer 2xx within 10 seconds (queue your work). Otherwise Herald retries after 1 and 5 minutes, 30 minutes, 2 and 12
hours, then gives up; Herald's operators can send any delivery again. Redirects are not followed. Events can arrive
more than once and out of order: treat them as "go and re-read this", and use the API for the current state.

## For Herald developers

- The endpoints are in `apps/api/` (`directory.py`, `findings.py`, `dashboard.py`); paging and scopes in
  `common.py`; error shapes in `errors.py`; tokens, service accounts and the rate limit in `models.py` and
  `services.py`; identity provider tokens in `oauth.py`. Webhooks are in `apps/webhooks/`.
- After changing an endpoint, run `python manage.py export_openapi` and commit `docs/api/openapi.json`; a test fails
  while the file is out of date.
