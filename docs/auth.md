# Authentication

The hub accepts five kinds of credential. Every credential the hub mints is
stored only as a SHA-256 digest, and every comparison is constant time.

| Credential | Who uses it | Accepted on | Stored in |
|---|---|---|---|
| Static bearer token (`agent_tokens` setting) | local agents | `/mcp`, `/api` | configuration |
| Managed bearer token | agents | `/mcp`, `/api` | `agent_tokens` (digest) |
| OAuth access token (`uao_…`) | remote MCP clients | `/mcp`; also `/api` when issued for the whole hub | `oauth_tokens` (digest) |
| Browser session cookie (`ua_session`) | humans in the Control Center | `/ui`, `/api` only, **never `/mcp`** | `ui_sessions` (digest) |
| Session credential (`uas_…`) | the ACP session a node runs for one claimed item (kind `node`), or the harness of one local dispatch run (kind `dispatch`) | `/mcp`, `/api/tools`, `/api/whoami` only | `session_credentials` (digest) |

Two routes take no credential and authenticate each request by an HMAC
signature over its body instead: `POST /api/github/webhook`
([github.md](github.md#security-model)) and, only when `slack_enabled` is on
and `UA_SLACK_SIGNING_SECRET` is set, `POST /api/slack/commands` and
`POST /api/slack/events` ([slack.md](slack.md)).

The auth middleware (`crates/ua-server/src/auth.rs`) checks a `uas_` bearer
only as a session credential (below). It tries any other bearer token
first, then (for `/ui` and `/api` only) the session cookie. With
`enforce_auth` on, a request with neither gets a 401 (a `GET /ui/...` is
redirected to `/login?next=...` instead). With `enforce_auth` off, a request
with no credential runs as the local anonymous identity, as stdio does.

### With auth enforcement off

A caller with no verified identity (a stdio process, or an HTTP request when
`enforce_auth` is off) has the full tool surface. Run a hub this way only
where every process that can reach it is trusted: `ua doctor` fails a
non-loopback bind without enforced auth.

**Single-organization only.** Unauthenticated HTTP mode (`enforce_auth = false`)
is strictly single-organization. As soon as `orgs` contains any organization
other than `default` (active or suspended), `ua serve` refuses to start,
`ua doctor` fails `auth_lockout` and `origin_security` (even on loopback),
`system_doctor` reports `MISCONFIGURED`, unauthenticated non-public HTTP
requests fail closed immediately with `401`, and already-open anonymous event
streams (`/api/events/stream`) are revoked with
`auth_revoked` (the per-event stream check caches a passing single-organization
result on `AppState` for up to 1 second to avoid taking a pooled reader on
every broadcast, while HTTP requests and auth-channel re-checks bypass the
cache and any failed check invalidates it immediately). A missing or unreadable
`orgs` table fails closed the same way.

**Local stdio (`ua mcp`) and CLI (`ua call`).** Unverified local callers
(`Caller::local`) can use these entry points on a single-organization hub with
only the `default` organization, regardless of `enforce_auth`. Any additional
organization, active or suspended, or a missing or unreadable `orgs` table
causes unverified local access to fail closed. To use the HTTP API or the
HTTP MCP endpoint on a multi-organization hub, supply a verified credential.

There is no identity to scope a read by, so mailboxes and conversations are
a **message board**:

- **Reads.** Such a caller may read every mailbox (`message_list`,
  `message_inbox` with `to_agent`) and where any conversation was handed off
  (`conversation_handoffs`). This is a read grant only. It never counts as
  operator, lifecycle or human authority, so it approves nothing and
  administers nothing.
- **Read state belongs to the mailbox's owner.** A caller started with its
  own label (`--label`, `UA_AGENT_LABEL`) marks and acknowledges only that
  label's mail. On another mailbox `message_inbox` lists without marking
  anything read (the result says so in `read_state`), and `message_ack` or a
  `session_id` is refused. A caller with only the shared `local` label (an
  HTTP request, or stdio with no label) has no mailbox of its own: it acts
  as the mailbox it names, as before.
- **Senders are claims.** An unverified sender may give any `from_agent`.
  Every message records `sender_verified`; `false` means the label is only
  what the caller said. Message bodies are marked untrusted as always.
- **Wider exposure.** Every agent on such a hub can read text addressed to
  any other, so a message written to mislead one agent is visible to all of
  them. Treat message text as data.

With `enforce_auth` on, none of this applies to HTTP requests: a caller
reads its own mailbox, and reading every mailbox or conversation needs a
verified human. The message board rules apply to unverified stdio and
local CLI callers on a single-organization hub. A CLI `--label` that names
a configured human identity and is confirmed on an interactive terminal
acts as that human.

A 401 carries an RFC 9728 challenge when OAuth is on:

```
WWW-Authenticate: Bearer realm="ua", resource_metadata="https://hub.example.com/.well-known/oauth-protected-resource/mcp", scope="mcp", error="invalid_token"
```

That is a build with the `mcp-server` cargo feature (the default). Without
it there is no `/mcp`, and `resource_metadata` points at the hub's document,
`/.well-known/oauth-protected-resource`.

## Settings

All settings are in `config.toml` or `UA_*` environment variables. The
defaults are safe: OAuth is off, cookies are `Secure`.

| Setting | Default | Meaning |
|---|---|---|
| `public_url` | `http://<bind>` | The hub's public base URL. OAuth issuer, passkey origin, base of login links. Set it, e.g. `https://hub.example.com`. |
| `oauth_enabled` | `false` | Serve the authorization server and accept OAuth access tokens. |
| `oauth_dcr_enabled` | `true` | Accept RFC 7591 dynamic client registration (only while OAuth is on). |
| `oauth_dcr_unused_ttl_hours` | `24` | A registered client that never received a grant is pruned after this many hours (checked on each registration and when `ua serve` starts). |
| `oauth_dcr_rate_per_hour` | `20` | Registrations allowed per remote address per hour. The address is the TCP peer; the last `X-Forwarded-For` entry counts only when the peer is in `trusted_proxies`. |
| `oauth_cimd_enabled` | `false` | Accept URL client ids (Client ID Metadata Documents). The hub then fetches public HTTPS URLs on behalf of unauthenticated callers. |
| `oauth_cimd_allow` | empty | Hosts whose metadata documents may be fetched; `.example.com` admits subdomains. Empty admits any public host. |
| `oauth_identities` | `remote-agent` | Identities a human may bind a grant to on the consent page. Human identities are always refused. |
| `oauth_profile` | `public` | Profile given to each `oauth_identities` label that has no `profiles` entry. |
| `oauth_access_ttl_secs` | `3600` | Access token lifetime (clamped to 60 s .. 30 days). |
| `oauth_refresh_ttl_days` | `30` | Refresh token lifetime (clamped to 1 .. 365 days). |
| `oauth_client_credentials` | none | Confidential clients for `client_credentials`: `client_id\|secret\|identity` entries separated by commas or newlines. Secret; never printed. A client id listed twice is dropped. Each identity needs a profile of its own (see below). |
| `ui_cookie_secure` | `true` | Send the session cookie with `Secure`. Leave it on: browsers treat `http://localhost` and loopback addresses as secure contexts and keep `Secure` cookies there. Turning it off does not make plain `http://` to another host safe; use HTTPS instead (see "Remote access"). |
| `ui_session_ttl_hours` | `12` | Browser session lifetime. |
| `login_link_ttl_secs` | `600` | Lifetime of a `ua login-link` URL. |
| `webauthn_rp_id` | host of `public_url` | WebAuthn relying-party id. |
| `trusted_proxies` | empty | IP addresses or CIDR networks (`127.0.0.1`, `10.0.0.0/8`, `::1`) whose `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` headers are believed. From any other peer they are ignored. An entry that is not an address or network stops the hub from loading. See "Forwarded headers". |

`allowed_hosts` (default `localhost`, `127.0.0.1`, `::1`) lists the `Host`
headers `/mcp`, `/api` and `/ui` answer, as protection against DNS
rebinding. An HTTP/2 request names its host in the `:authority`
pseudo-header and may send no `Host`; `/api` and `/ui` check the authority
against the same list, and when a request carries both, both must be
allowed. The host of `public_url` is always allowed as well, so a hub
reached only through its public name needs no entry. Add every other name
the hub is reached by, for example:

```toml
public_url = "https://hub.example.com"
allowed_hosts = ["localhost", "127.0.0.1", "::1", "hub.lan.example.com"]
```

`localhost` is in the default list because the hub holds both loopback
families of its port: a loopback `bind` makes `ua serve` bind `127.0.0.1`
and `[::1]` on the same port and refuse to start when either is taken by
another process, so `http://localhost:<port>` reaches the hub whichever
address the browser picks ([operations.md](operations.md#holding-the-hub-port)).
With `bind_all_loopback = false`, or a reverse proxy or tunnel that listens
on one loopback family only, the other one is open to any local user;
browse to the address the hub (or proxy) actually holds, or hold both.

A refused host is logged once at warn level (`refused a request for a host
outside allowed_hosts and public_url`), so a misconfigured name shows up in
the log instead of only as a 403 in the browser.

## Forwarded headers

The hub binds loopback by default, and every local process connects from
loopback too, so a loopback peer is not a trust signal. `X-Forwarded-For`,
`X-Forwarded-Host` and `X-Forwarded-Proto` are honoured only when the TCP
peer is listed in `trusted_proxies`; with the default (empty) they are
ignored everywhere:

- **UI CSRF origin check.** A state-changing `/ui` request's `Origin` must
  name the host the request was sent to (`Host`, else the HTTP/2
  `:authority`) or the origin of `public_url`. `X-Forwarded-Host` is a
  third accepted name only from a trusted proxy.
- **`Secure` on the UI's CSRF cookie.** Set when the request URI is
  `https`, when a trusted proxy sends `X-Forwarded-Proto: https`, or when
  `public_url` is `https` and the request names its host and port.
- **Registration rate limit.** `oauth_dcr_rate_per_hour` is charged to the
  peer address, or to the last `X-Forwarded-For` entry (the one the nearest
  proxy wrote) when the peer is trusted.

Listing a loopback address (or a network containing one, such as
`0.0.0.0/0`) lets any local process choose the client address, host and
scheme it is judged by; `ua doctor` warns about it. Do that only when
nothing untrusted runs as a local user. Without connection info (the
router used in-process) no peer is known and nothing is trusted.

```toml
# A reverse proxy on another machine of the private network.
trusted_proxies = ["10.0.0.5"]
```

(`UA_TRUSTED_PROXIES="10.0.0.5, ::1"` sets it from the environment.)

## Remote access

Browser sign-in needs a secure context. Browsers drop `Secure` cookies on
plain `http://` to any host other than localhost or a loopback address, and
WebAuthn (passkeys) refuses to run there. On such an origin a login link or
passkey appears to work and then bounces back to `/login`. `ua serve` warns
at startup when the effective public origin (`public_url`, else
`http://<bind>`) is plain `http://` on a non-loopback host while the session
cookie is `Secure` or human identities are configured. It warns rather than
refuses, because bearer-token clients on `/mcp` and `/api` keep working over
plain HTTP on a trusted network.

For remote use, keep `bind` on loopback and put TLS in front (the browser
then holds the session cookie for the proxy's name rather than `localhost`,
so the loopback squat in [operations.md](operations.md#holding-the-hub-port)
concerns browsers on the hub host itself):

- **A private-network TLS terminator** such as `tailscale serve`: HTTPS
  with a certificate for the machine's private-network name, reachable only
  from that network. Do not use Tailscale Funnel, which publishes the hub to
  the whole internet.

  ```
  tailscale serve --bg 8765
  ```

  then set `public_url` to the https:// address it serves (the machine's
  private-network name). Its host is allowed automatically. `tailscale
  serve` passes the inbound `Host` through to the hub, so the UI's origin
  check and `Secure` cookie work from `Host` and `public_url` alone, and
  `trusted_proxies` stays empty. The one difference without it:
  `tailscale serve` connects from loopback, so dynamic client
  registrations from every tailnet client share the loopback address's
  `oauth_dcr_rate_per_hour` allowance. Raise the rate if that is too few,
  rather than trusting loopback.
- Any other TLS-terminating reverse proxy (Caddy, nginx, ...) with the same
  `public_url` setting. Have it pass the inbound `Host` through (Caddy does
  by default; nginx needs `proxy_set_header Host $host;`). A proxy on
  another machine whose forwarded headers you want believed goes in
  `trusted_proxies`.

## OAuth 2.1 authorization server

Code: `crates/ua-server/src/oauth/`. It follows the MCP authorization spec
(revision 2026-07-28).

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/oauth-protected-resource/mcp` | RFC 9728 metadata for the MCP endpoint (`resource` = `<public_url>/mcp`). Served only with the `mcp-server` feature (the default). |
| `GET /.well-known/oauth-protected-resource` | Metadata for the whole hub (`resource` = `<public_url>`). |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata. |
| `GET /oauth/authorize` | Authorization request; renders the consent page for a signed-in human. |
| `POST /oauth/authorize` | The consent decision (form, CSRF-protected). |
| `POST /oauth/token` | `authorization_code`, `refresh_token`, `client_credentials`. |
| `POST /oauth/revoke` | RFC 7009 revocation. |
| `POST /oauth/register` | RFC 7591 dynamic registration (if `oauth_dcr_enabled`). |

Every endpoint answers 404 while `oauth_enabled` is off.

Rules the server enforces:

- **PKCE S256 only.** `plain` and missing challenges are refused.
- **Exact redirect URIs (https and loopback http only).** Both dynamic
  registration and CIMD documents allow only `https` URIs with a non-empty host
  or loopback `http` (`localhost`, `127.0.0.0/8`, `::1`, any port for native
  apps). Custom schemes, fragments, embedded userinfo (`user@host`),
  backslashes, whitespace/control characters, and malformed authority
  separators (`https:/...`, `https:...`, `https:///...`, `http:/...`) are
  refused. An unregistered, disallowed, malformed, or hostless redirect URI
  gets an error page, never a redirect.
- **`iss` on every authorization response** (RFC 9207), success or error.
  Request errors are redirected back to the client only after the caller is
  signed in as a hub owner; unauthenticated request errors render a `400` page
  on the hub with no redirect.
- **Consent transparency.** The consent page displays the client's `client_id`,
  the full `redirect_uri` (with an explicit loopback warning for loopback
  addresses), the target resource, and labels the client's display name as
  self-reported and unverified.
- **Bounded registration.** `/oauth/register` is unauthenticated, so a
  client that never receives a grant is pruned after
  `oauth_dcr_unused_ttl_hours`, at most 1000 such clients are kept (a new
  registration evicts the oldest instead of failing), only clients holding a
  grant count against the 10 000-client cap, and each remote address may
  register `oauth_dcr_rate_per_hour` clients per hour (HTTP 429 beyond). The
  remote address is the peer, or its `X-Forwarded-For` only when the peer
  is in `trusted_proxies` (see "Forwarded headers"). Over a Unix-socket
  listener registration is refused (HTTP 403): there is no remote address
  to bound it by, so a local client is provisioned administratively instead.
- **Resource indicators** (RFC 8707). `resource` may be omitted (the token is
  for `/mcp`), `<public_url>/mcp`, or `<public_url>` (valid on `/mcp` and
  `/api`). Anything else is `invalid_target`. The bearer check enforces the
  audience. In a build without the `mcp-server` feature there is no `/mcp`:
  an omitted `resource` gives a hub-wide token (`<public_url>`), and
  `<public_url>/mcp` is `invalid_target`. The consent page names the
  resource the grant reaches.
- **Consent needs a signed-in human.** Without a session the browser goes to
  `/login?next=...` and comes back. The human picks one of
  `oauth_identities`; the grant acts as that identity under its profile
  (`public` by default). Grants never act as a human.
- **Per-grant MCP isolation (`CallerOwner` v2 for OAuth).** Every accepted
  OAuth access token binds its request identity to its grant family
  (`oauth_grants.family_id`) and `client_id` (blank grant or client identifiers
  fail closed with `401`). For OAuth callers, MCP caller ownership uses
  `ua-mcp-owner-v2` and hashes the non-secret grant digest
  (`SHA-256("ua-oauth-grant-v1\0" || len(org_id) || org_id || len(family_id) || family_id)`)
  into the caller's `owner_key`, so two distinct OAuth grants bound to the
  same `oauth_identities` agent label cannot share or hijack each other's
  `Mcp-Session-Id` sessions, `2026-07-28` `X-UA-Context-Handle` handles,
  `io.modelcontextprotocol/tasks` entries, or `session`-scoped reusable
  approval passes. Non-OAuth callers (`hub_bearer`, `session_credential`,
  `anonymous`) keep the `ua-mcp-owner-v1` digest unchanged across upgrades;
  only pre-upgrade (`ua-mcp-owner-v1`) persisted OAuth MCP sessions, context
  handles, and task bindings fail closed and require a fresh `initialize`
  handshake or handle mint.
- **Per-grant one-shot approval binding and ledger provenance (`approvals.v10.oauth_grant_binding`).**
  Every OAuth caller built by `caller_for` carries its verified grant
  attribution (`grant_id`, `ua-oauth-grant-v1` 64-hex `grant_digest`, and
  `client_id`) directly on `Caller.oauth` (`skip_serializing`;
  `Caller` is not `Deserialize`), so it moves automatically across every `/api`,
  sessionful/stateless `/mcp`, `tokio::spawn`, and MCP `tasks/*` path without
  changing non-OAuth wire shapes. `Registry` and HTTP/MCP handlers seed
  `WriteTx` ledger provenance from `Caller.oauth`, and any OAuth caller with a
  missing, blank, or malformed grant digest fails closed (`oauth_grant_missing`)
  before policy/approval and at the approval gate rather than falling back to
  non-OAuth `NULL` matching:
  - One-shot approval matching (`gate`, `peek`, `request`, `park`,
    `matching_pending_rows`, and `stale_pass`) composes
    `requested_by_oauth_grant_digest` with the requester principal pair and
    `policy_digest`. Two OAuth clients sharing an `oauth_identities` label
    cannot see, reuse, retire, or consume each other's pending, approved, or
    denied approval rows.
  - Legacy pre-upgrade approval rows (`requested_by_oauth_grant_digest IS NULL`)
    are never backfilled: OAuth callers fail closed on them (parking a fresh
    grant-bound request), while non-OAuth callers continue matching `NULL` rows
    only and never touch OAuth-bound rows. Pre-upgrade OAuth reusable passes
    bound to `ua-mcp-owner-v1` sessions fail closed when the session fails to
    load; non-OAuth reusable passes are unaffected.
  - Hub-written ledger events authored by the OAuth caller in its own
    organization are stamped with `oauth_grant_id` (the verified `family_id`)
    and `oauth_client_id` (the verified DCR client id or canonical CIMD
    `https://` URL, validated by the shared `OAuthClientId` export validator;
    never raw tokens or free-text `client_name`) without changing the `actor`
    object shape. Both fields export in clear on structured channels while
    `v1`–`v4` evidence vectors remain byte-for-byte unchanged.
- **Codes** live 120 s and work once. A replayed code revokes everything the
  first exchange issued.
- **Refresh tokens rotate** on every use. Presenting a rotated refresh token
  revokes the whole grant (every access and refresh token of that sign-in).
- **Client authentication:** `none` (public clients, PKCE is the proof),
  `client_secret_basic`, `client_secret_post`.
- **`client_credentials`** is limited to clients in
  `oauth_client_credentials` and gets no refresh token. It is refused with
  `unauthorized_client` when the client is not registered for the grant,
  when its identity is a human or retired, and when its identity has no
  configured profile. A configured profile is a `profiles` entry naming a
  known profile; an `oauth_identities` label gets `oauth_profile` that way.
  Without one the identity would fall back to the broad `developer` profile,
  so the hub mints nothing for it. To give a client `developer`, say so:
  `profiles.<identity> = "developer"`. The only scope is `mcp`: `scope` may be
  omitted or `mcp`, anything else is `invalid_scope`. The grant and its token
  record the scope issued.
- **An OAuth identity never runs as `developer` by default.** The explicit
  profile is checked on every use, not only when a token is minted: an
  access token whose identity no longer has a `profiles` entry naming a
  known profile is refused (401), and so are a refresh and a code exchange
  for it (`invalid_grant`). Refreshing or exchanging a grant a human
  approved on the consent page also needs the identity to still be in
  `oauth_identities`. Removing an identity from the configuration therefore
  ends its OAuth access instead of widening it.
- **Retired identities.** A token is never minted for a retired identity:
  `client_credentials` refuses it (`unauthorized_client`), and a code
  exchange or refresh after the identity was retired is refused
  (`invalid_grant`). Retiring an identity also revokes its grants, and the
  bearer check refuses a retired identity's tokens.
- **Client authentication failures look alike.** An unknown client id, a
  wrong secret and a secret sent by a public client all get `401
  invalid_client` with the same description.
- **Client ID Metadata Documents** (`oauth_cimd_enabled`): the client id must
  be a canonical `https` URL with a DNS host and a path, no port, query,
  fragment, credentials or dot segments. Every resolved address must be
  globally routable (no loopback, private, link-local, CGNAT, documentation,
  NAT64, 6to4 ...), and the connection is pinned to the vetted address so DNS
  rebinding cannot swap it. No redirects, no proxy, 5 s timeout, 5 KiB cap, at
  most four fetches in flight; results cached for an hour, failures for a
  minute. The document must repeat the same `client_id`, list
  `redirect_uris`, and describe a public client. During the MCP `2026-07-28`
  dual-mode transition, `oauth_cimd_enabled = true` can run alongside
  `oauth_dcr_enabled = true` (advertising both
  `client_id_metadata_document_supported` and `registration_endpoint` in RFC
  8414 metadata); `uao_` bearer tokens issued via CIMD + PKCE `S256` work
  identically on stateless `2026-07-28` (`server/discover`, `tools/call`) and
  legacy sessionful `/mcp` requests while keeping RFC 8707 audience
  enforcement (`<public_url>/mcp` tokens refused on `/api`).

Tokens are opaque: `uao_` (access), `uar_` (refresh), `uac_` (code), each
followed by 32 random bytes in base64url.

## Browser sign-in (Control Center)

Code: `crates/ua-server/src/login.rs`.

| Route | Purpose |
|---|---|
| `GET /login?next=/ui/...` | Sign-in page (passkey). `next` must be a path on this hub: printable ASCII only (no space, tab, newline or other control character, nothing non-ASCII), one leading `/` (not `//`), no backslash, and still on the same origin when joined onto a fixed base URL. Anything else signs in to `/ui`. |
| `POST /login/passkey/start`, `/login/passkey/finish` | Passkey assertion (JSON). |
| `GET /login/link?token=...` | Confirmation page for a login link: names the account it signs in, so you can tell a link that is not yours. Does not consume it, so link previews cannot burn it. A link that is unknown, used or expired, or whose person may no longer sign in, gets one 400 page that names nobody and does not say which. |
| `POST /login/link` | Consumes the link and opens a session. Refused with 403, the link unused, unless it comes from the hub's own page ([below](#csrf-the-login-link-form)). |
| `GET /login/passkeys` | Lists the human's passkeys and registers new ones. |
| `POST /login/passkeys/register/start`, `/finish` | Passkey registration (session + CSRF header). |
| `POST /logout` | Ends the session (CSRF token in the header or a `csrf` form field) and clears its cookie. Without a live session it only clears the cookie, and is refused with 403 unless it comes from the hub's own page ([below](#csrf-the-login-link-form)). |
| `GET /api/session` | The CSRF helper (below). |
| `GET /login/assets/login.js`, `/login/assets/page.css` | The sign-in pages' script and style, public. |

The sign-in, passkey and consent pages run no inline script or style. They
send `Content-Security-Policy: default-src 'none'; script-src 'self';
style-src 'self'; ...` with no `'unsafe-inline'`, load their script and
stylesheet from the routes above, and pass values to the script in
HTML-escaped `data-` attributes (`data-next`, `data-csrf`). The policy has no
`form-action`: the consent form's answer redirects to the client's
`redirect_uri`, which browsers check against `form-action`.

**First sign-in on a fresh install.** There is no passkey yet. On the hub
host run:

```
ua login-link <label>
```

`<label>` must be in `human_identities`. It prints a single-use URL that
expires after `login_link_ttl_secs`. Open it, check that it names your account,
press Continue, then register a passkey on the page you land on.

WebAuthn passkeys require a domain name (`http://localhost:<port>` on loopback,
or an `https://` origin), not a numeric IP address such as `http://127.0.0.1:8765`
or `http://[::1]:8765`. When `public_url` is unset and derives from a numeric
loopback `bind`, `/login` and `/login/passkeys` omit the passkey ceremony button
and show how to configure `public_url = "http://localhost:<port>"` (or an
`https://` origin) and browse to that same origin; consuming a `ua login-link`
still opens a normal browser session and redirects directly to `/ui` so the
operator is not stranded at passkey enrollment.

**The session cookie** `ua_session` is encrypted (axum-extra
`PrivateCookieJar`; the key is generated on first use and kept in the
`ui_keys` table) and set with `HttpOnly; SameSite=Lax; Path=/` plus `Secure`
unless `ui_cookie_secure` is off. It has no `Max-Age`; the server-side row
bounds its life. The session id inside it ends in the membership's
generation at sign-in (`<id>.<generation>`; the stored digest covers both),
and the session resolves only while that is still the membership's
generation: a rename, even back to the same name, or a removal and re-add
ends it on the next request, even within the same second, and the row is
revoked then. Removing a label from `human_identities` removes the person's
hub authority on the next start, not the membership: their sessions keep
working, as a `member` (verified as themselves, `reviewer` profile, no human
authority) until `ua login-revoke <name>` ends them. See
`docs/operations.md`, *Revoking and recovering a person's access*. The hub keeps the key in memory and re-reads `ui_keys` at most once a
minute, so reading a cookie does not query it. A sign-in always encrypts its
new cookie with the key the table holds at that moment, and refreshes the
cached copy. There is no rotation command: deleting the `ui_keys` row makes
the hub create a new key, which signs every browser out within a minute (at
once after a restart). Nothing in the hub deletes or replaces the row; code
that ever does so in-process must call `CookieKeyCache::invalidate`.

The cookie is `SameSite=Lax`, not `Strict`, on purpose. An MCP client starts
OAuth by sending the browser from another site (the client's page or a
native app) to `/oauth/authorize`. That is a cross-site top-level
navigation: a `Strict` cookie would not be sent, the human would look signed
out on the consent page and have to sign in again on every authorization.
`Lax` sends the cookie on top-level `GET` navigations only; cross-site
`POST`s, fetches and iframes still go without it, and every state-changing
cookie request needs the CSRF token as well.

## CSRF: the login link form

`POST /login/link` runs before there is a session, so no CSRF token can
protect it. Without an origin check another site could sign a browser in to
an account the person did not choose. The hub decides by the browser's
headers, before it looks at the link, so a refused link stays usable:

| `Sec-Fetch-Site` | `Origin` | Answer |
|---|---|---|
| `same-origin` | absent, `null`, or this hub | accepted |
| `same-origin` | another host | refused (contradictory) |
| anything else (`cross-site`, `same-site`, `none`) | any | refused |
| absent | this hub | accepted |
| absent | another host, or `null` | refused |
| absent | absent | accepted: not a browser's cross-site POST, which carries `Origin` |

"This hub" is the host the request names, the origin of `public_url`, or the
`X-Forwarded-Host` of a peer in `trusted_proxies`. A repeated or unreadable
header is refused.

Browsers send `Sec-Fetch-Site` only over HTTPS or to loopback. On a hub
reached over plain HTTP by another name, `Origin` is all there is, and a page
under `Referrer-Policy: no-referrer` sends `Origin: null` even to itself. The
link page and the passkeys page (which has a sign-out form) therefore use
`strict-origin`: their forms name their origin, and the `Referer` never
carries the link's token.

`POST /logout` applies the same table when it finds no live session. Another
site's POST arrives without the `SameSite=Lax` cookie, so it looks like that
too, and clearing the cookie would sign the browser out; it gets 403 and no
`Set-Cookie`. The hub's own sign-out form still clears the cookie of a session
that has expired. With a live session the CSRF token decides, whatever these
headers say.

A reverse proxy that passes `Host` through needs nothing. One that rewrites
`Host` needs `public_url` set to the address people open (or the proxy in
`trusted_proxies`, sending `X-Forwarded-Host`), as `/ui` and `/api` already
do.

## CSRF: integrating the UI

Every state-changing request (anything but `GET`, `HEAD`, `OPTIONS`) that
authenticates with the session cookie must carry the session's CSRF token.
Each path has exactly one check:

- **`/api`:** the token in the `X-CSRF-Token` header, checked by the auth
  middleware (`auth::authenticate`). Without it the middleware answers 403
  `{"error": "csrf"}`. Bearer-authenticated `/api` requests need no CSRF
  token.
- **`/ui`:** the token in the `X-CSRF-Token` header or, for a form without
  JavaScript, a `_csrf` field of an `application/x-www-form-urlencoded`
  body, checked by the UI's own middleware (`ui::csrf::protect`), which also
  refuses a cross-site `Origin` or `Sec-Fetch-Site`; a refusal is an HTML
  403. The auth middleware leaves `/ui` to it. That middleware sits on every
  `/ui` route, and the UI handlers' `Ui` extractor refuses a request it did
  not pass. The page renders the same session token into `hx-headers` and
  every `_csrf` field. A `/ui` request without a session (a bearer token, or
  local anonymous use) uses a double-submit `ua_csrf` cookie instead
  ([ui.md](ui.md#security)).

Two ways to get the token:

1. **From the browser:** `GET /api/session` returns

   ```json
   {
     "identity": "operator",
     "kind": "human",
     "verified": true,
     "auth": "cookie",
     "csrf_header": "X-CSRF-Token",
     "csrf_token": "…",
     "expires_at": "…"
   }
   ```

   Send `csrf_token` in the header named by `csrf_header`, e.g. for htmx:
   `<body hx-headers='{"X-CSRF-Token": "…"}'>`.

2. **Server-side, in a `/ui` handler:** the middleware inserts the session as
   a request extension. Use

   ```rust
   ua_server::login::csrf_token(request.extensions()) // -> Option<&str>
   ```

   or extract `Option<Extension<ua_server::login::UiSession>>` and read
   `csrf_token`, then render it into templates. The constant
   `ua_server::login::CSRF_HEADER` holds the header name.

The handler also receives `Extension<AuthIdentity>` (kind `human`) as for any
other authenticated request.

## Session credentials

A node that launches an ACP session for a claimed item can give that one
session its own short-lived hub credential, so the harness reaches the hub
without the node agent's token. Off unless `session_credentials_enabled =
true`; the setting is read on every request, so turning it off refuses every
outstanding credential at once.

**Minting.** The node's agent calls `POST /api/node/session_credential`
(tool `node_session_credential`) with `{node, item_id, attempt}`. The answer
(`201`, `Cache-Control: no-store`) is `{credential, credential_id,
expires_at, idle_expires_at, tools, mcp_server_name}`. The value is `uas_`
plus 43 base64url characters (32 random bytes). It is returned once and is
never stored, logged or put in an event; the table holds its SHA-256, and
events name the public `credential_id` (16 hex). A refusal answers `{error,
code, reason}`; `reason` is one of:

| Reason | Status | When |
|---|---|---|
| `disabled` | 403 | `session_credentials_enabled` is off |
| `node_binding` | 403 / 409 | the node is not registered, retired, or another agent's, or the item's agent is not the node's |
| `node_feature_missing` | 409 | the node did not advertise `acp_session_mcp` |
| `item_not_found` | 409 | no such item on this node |
| `not_acp` | 409 | the item's backend is not `acp:*` |
| `item_not_claimed` | 409 | the item is not claimed |
| `stale_attempt` | 409 | `attempt` is not the item's current claim |
| `lease_expired` | 409 | the claim's lease has lapsed |
| `cancel_requested` | 409 | the item, or its dispatch run, is being cancelled |
| `agent_retired` | 403 | the item's agent is retired |
| `label_refused` | 403 | the item's agent is in `revoked_agents` |
| `human_subject` | 403 | the item's agent is a human identity |
| `task_closed` | 409 | the item's task is done, cancelled or missing |

**Binding.** Everything comes from rows the hub owns: the subject is the
item's agent, and the credential is bound to the node, the item and the
claim's attempt (and so to the item's task and run). It expires at the
claim's lease deadline, `claimed_at + timeout_s + 300`. An idle window of
`min(now + 600 s, expiry)` is slid forward by each node heartbeat that names
the item as `running`; it never moves past the expiry or revives a lapsed
window. A second mint for the same item and attempt revokes the first
(`superseded`).

**Each request** re-reads the row (nothing is cached) and refuses with 401
unless: the setting is on; the credential is not revoked and inside both
windows; the item is still claimed by that node under the same attempt and
not being cancelled; its task (if any) is open; the node is registered to
the same agent, not retired and live (heartbeat within 90 s); and the agent
is not retired, revoked or a human. A lapsed window, a closed or deleted
task and a retired agent are written as a revocation on that request. Any
path other than `/mcp`, `/api/tools`, `/api/tools/{name}` and `/api/whoami`
answers 403 (`session_credential_path`).

**Authority.** The request runs as the subject with kind `agent` under the
`acp-session` profile, whatever session key the client sends, and inside the
credential's grant. The grant is the `acp-session` tool list
(`ACP_SESSION_ALLOWED_TOOLS`: `evidence_report`, `profile_status`,
`session_packet`, `task_comment`, `task_list`), narrowed to what the
subject's own default profile exposes. Memory tools are not in it: a
credential would otherwise read every agent's notes and write notes in its
owner's name. Each tool in the list has its own rule in the grant; a tool
without one is refused (`session_tool_unscoped`) even if a stored grant names
it. The task tools reach the item's own task only, and a
refusal names `session_task_scope`:

- `task_comment` may only `append` to or `list` that task's comments.
- `session_packet` and `evidence_report` read that task: an omitted
  `task_id` is filled in with it and any other `task_id` is refused, as are
  `session_id` (`session_packet`) and `project_id` (`evidence_report`),
  which would reach other rows.
- `task_list` lists that task at most, whatever its filters say.

An item without a task reads and comments on no task. A tool outside the
grant is refused (`profile_denied`) before any policy or approval is looked
at, and is not listed. A session credential cannot mint another one.

`acp-session` exists only for this: `profile_activate` refuses it
(`profile_reserved`), config loading refuses it in `profiles` and
`oauth_profile`, and a policy `profile_defaults` entry or profile overlay
naming it is invalid. A caller under that profile with no verified grant
(reachable only through a stale stored binding or a bug) is refused every
tool (`session_grant_required`) and sees none.

**Revocation.** The receipt for the item (`session_end`), cancelling the item
or its run (`cancelled`), a lapsed lease (`lease_expired`, by the sweep),
retiring the agent (`agent_retired`), an operator
(`coordination_manage` action `session_credential_revoke`, params exactly one
of `credential_id`, `item_id` or `node`; it answers the revoked ids and their
metadata, never a value), and on use a lapsed window (`expired`,
`idle_expired`) or a closed or deleted task (`task_closed`, `task_deleted`).

Events: `hub.session_credential.minted`, `hub.session_credential.revoked`
(one per credential, with its reason) and `hub.session_credential.refused`
(the failed check, at most once a minute per check and credential: the
credential id when the value matched one, else a prefix of the presented
value's SHA-256; at most 32 a minute per check in all).

A managed token may not start with `uas_` (nor `uao_`, `uar_`), and a static
token that does is never matched.

### Dispatch-run credentials

The hub mints the second kind of session credential itself, when it
launches a local dispatch harness that sets `pass_agent_token`, and gives
it to the child as `UA_AGENT_BEARER_TOKEN` in place of the agent's own
bearer ([dispatch.md](dispatch.md#the-run-credential)). Both kinds share
the `uas_` namespace, the table (`session_credentials`, with `kind` set to
`node` or `dispatch`), the digest-only storage, the
`session_credentials_enabled` switch, the accepted paths, the `acp-session`
grant and the events (`.minted` and `.revoked` carry `kind`). The switch is
shared on purpose: it is the one kill switch for every `uas_` value, and
the per-harness opt-in is `pass_agent_token`, which the dispatch approval
shows (`passes_session_credential_of`).

A dispatch credential is bound to the run's organization, agent (label and
agent id), task, run and fence; its node columns are empty. It expires at
the harness's `timeout_s` from launch plus 60 seconds and has no idle
window. Each request checks, besides the checks both kinds share (revoked,
expired, task open, agent not retired, revoked or a person, organization),
that the run is live at the bound fence with no cancellation recorded, an
unexpired lease and a running supervisor process. A failed run check
(`run_not_live`, `fence_changed`, `cancel_requested`, `run_lease_lapsed`,
`supervisor_gone`) is written as a revocation, and a run that names another
task or agent than the credential is refused (`run_binding`). It is revoked
with every outcome the run records, when a cancel is requested, and when a
newer launch of the run mints one (`superseded`). Beyond the shared
`acp-session` grant, a dispatch credential may also hold
`dispatch_report_self`, while the agent's effective profile (a policy
`profile_defaults` entry for it, whatever its rank, else its configured
profile) allows it, checked at every request. The grant
confines it to the bound run and fence (`session_run_scope`). The
`acp-session` profile does not list the tool, and a node credential never
holds it. `/api/whoami` reports
`session_credential.kind` and, for this kind, `run_id` and `fence` in place
of `item_id`.

The two kinds cannot stand in for each other. The row's `kind` decides
which binding a request is checked against, and the triggers of the
`session_credentials.v2.kind` schema part refuse a row with the other
kind's binding, a dispatch row whose run is not its organization's run of
its task, and any update that changes a row's kind or a dispatch row's
binding. The node tools never mint, slide, or revoke by item or node, a
dispatch row.

## Tools

In `crates/ua-tools/src/families/tokens.rs`:

| Tool | Notes |
|---|---|
| `agent_token_issue` | Human only (included in the `operator` allow-list profile). The caller supplies the value (32+ characters); the hub stores its digest and returns metadata, never the value. |
| `agent_token_rotate` | Human only (included in the `operator` allow-list profile). Replaces the identity's newest active token; the old one stops working at once. |
| `agent_token_revoke` | Human only (included in the `operator` allow-list profile). Revokes the one token `token_id` names; it stops working from the next request, and the identity's other tokens, session credentials and OAuth sign-ins are untouched. Returns `token_id` and `revoked`, which is `false` for any id that is not an active token of the caller's organization. |
| `agent_token_list` | Metadata only (digests, status, dates; included in the `operator` allow-list profile). |
| `oauth_device_manage` | `list` the live OAuth sessions (one per approved sign-in, with client name, agent label, scope, and last use — never token material), or `revoke` one `session_id` or every session of an `identity`. Verified organization operators (hub owners in `default`, active `org_owner` in another organization; browser cookie sessions re-check live session authority in the committing transaction) revoke directly; other callers need a one-time human approval. |

`ua token issue <label>` remains the one path that mints and prints a token
value. On the hub host, `ua token revoke <label>` revokes every active token of
an identity and `ua token revoke-id <token-id>` revokes only one.

`ua token issue <label> --ttl-days <n>` issues a token that stops working after
`n` days, by the same rule as `ttl_days` of `agent_token_issue`. The token is
the only thing on stdout, and stderr gets one line,
`token_id=<id> expires_at=<time>`, so a script can keep the id for
`ua token revoke-id`. Without the option the token does not expire.

## Ledger events

`agent.oauth.client_registered`, `agent.oauth.clients_pruned`, `agent.oauth.consent`,
`agent.oauth.token_issued`, `agent.oauth.token_revoked`,
`agent.oauth.code_reuse`, `agent.oauth.refresh_reuse`,
`agent.oauth.sessions_revoked`, `agent.ui.login`, `agent.ui.login_failed`,
`agent.ui.logout`, `agent.ui.login_link_created`, `agent.ui.passkey_registered`,
`agent.ui.org_switched`, `agent.ui.credentials_revoked`, `agent.token.issued`,
`agent.token.rotated`. Session sign-in, failed sign-in, passkey registration,
and logout events are attributed to the session or target membership's
organization so tenant admins can audit their own users without seeing other
organizations; hub-global events (`agent.ui.login_link_created`,
`agent.ui.credentials_revoked`, `agent.ui.org_switched`) remain in the default
organization. None carries a token, code, secret or session id; grants are
named by their session id (the grant family id).
