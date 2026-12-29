# Federated sign-in for people (Google, GitHub, and generic OIDC)

Status: **design only — nothing in this document is implemented yet.** Hub task
#3007. Passkeys (`crates/ua-server/src/login.rs`) remain the anchor credential;
federated sign-in adds an optional OAuth 2.0 / OIDC relying-party flow that
resolves an upstream `(issuer, subject)` identity to an existing hub person
(`users.id`) and opens the same generation-fenced Control Center cookie session.

> **Red-tier review gate.** Implementation touches authentication, browser
> sign-in routes, global identity tables, credential revocation, and outbound
> HTTP policies (`ua-ingress`). Per [design-principles.md](design-principles.md)
> (Principle 13), the maintainer reads this design (S0) and every implementation
> diff (S1–S3) before anything merges.

---

## 1. Scope and boundary

### 1.1 What `#3007` builds

`#3007` adds relying-party sign-in routes on the **hub's own** login surface:

| Route | Auth | Purpose |
|---|---|---|
| `GET /login/oauth/{provider}/start` | Public (rate-limited + table-capped) | Begin a sign-in flow for `provider` (`google`, `github`, or `generic`). Accepts optional `next` (validated via `safe_next`, `crates/ua-server/src/login.rs:622-639`) and optional `org` hint — **never** accepts a `bootstrap_token` query parameter. Enforces per-IP rate limits and pending-state row caps before writing, mints PKCE + single-use server-side `state` (+ OIDC `nonce` digest), sets `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, and redirects to the upstream authorization endpoint (`response_mode=query` for OIDC). |
| `POST /login/oauth/{provider}/start` | Public (rate-limited + table-capped, `application/x-www-form-urlencoded`) | Same sign-in start path, accepting an optional `bootstrap_token` form field (for `bootstrap_mode = "cli_token"` owner bootstrap) in the POST body instead of a URL query string so bearer bootstrap tokens never leak into browser history, `Referer` headers, or proxy access logs. Responds `303 See Other` with `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. |
| `GET /login/oauth/{provider}/callback` | Public (rate-limited) | Consume `state`, exchange the authorization code via `ua_ingress::Outbound`, verify the upstream `(issuer, subject)` identity and verified primary email, resolve `user_identities` strictly by `(issuer, subject)`, and open a generation-fenced `ua_session` cookie (or complete an authenticated link ceremony). `POST` callbacks (`form_post`) are not registered and are refused. |
| `POST /login/oauth/{provider}/link/start` | Session + CSRF | Initiate linking an upstream identity to the currently signed-in `UiSession` (`session_from_headers` + `csrf_matches`, matching `crates/ua-server/src/login.rs:1074-1080`). |
| `POST /login/identities/{id}/unlink` | Session + CSRF | Remove a linked `user_identities` row owned by the signed-in person (re-checked via `session_in_tx`, `crates/ua-server/src/login.rs:337-346`). Refuses (`409 Conflict`) removing a person's last durable sign-in credential unless another passkey or another linked federated identity remains — unexpired single-use `login_links` do **not** count as a durable credential. Operators can still force-revoke all credentials via `ua login-revoke`. |
| `GET /login/identities` | Session | Manage linked federated identities alongside passkeys (sibling to `GET /login/passkeys`, `crates/ua-server/src/login.rs:1514-1550`). |

**Off by default (Principle 11, `docs/design-principles.md:47-50`).** When
`[login.federated]` is unset or `enabled = false`:

- `GET /login` (`crates/ua-server/src/login.rs:1493-1512`) stays byte-identical
  to today's passkey sign-in page — no provider buttons, no extra scripts, no
  outbound network setup.
- Every `/login/oauth/*` and `/login/identities*` route answers `404` (matching
  `crates/ua-server/src/oauth/mod.rs:53-55, 167-169`).
- No background discovery or JWKS fetch runs at startup or on any timer.

Note on auth middleware: `is_public_path` (`crates/ua-server/src/auth.rs:371-382`)
already treats `path_is(path, "/login")` as public so unauthenticated browsers
reach sign-in pages without a bearer token. Session-authenticated routes under
`/login/*` validate `session_from_headers` and `csrf_matches` inside each
handler, matching `/login/passkeys/register/*`
(`crates/ua-server/src/login.rs:1074-1123`) and `POST /login/switch`
(`crates/ua-server/src/login.rs:1348-1359`).

### 1.2 Supported providers and scopes

All three providers derive their callback URL from `Config::public_base_url()`
(`crates/ua-core/src/config.rs:1348-1353`), the same origin WebAuthn uses for
its relying-party id (`crates/ua-server/src/login.rs:702-712`):

```text
{public_url}/login/oauth/google/callback
{public_url}/login/oauth/github/callback
{public_url}/login/oauth/generic/callback
```

| Provider slot (`provider_id`) | Protocol | Requested scopes | Canonical issuer (`issuer`) | Stable subject (`subject`) | Email source |
|---|---|---|---|---|---|
| `google` | OIDC Authorization Code + PKCE (S256), `response_mode=query` | `openid`, `email`, `profile` | Fixed `https://accounts.google.com` (exact match with verified `id_token` `iss`) | Verified `id_token` `sub` claim | Verified `id_token` `email` with `email_verified === true` |
| `github` | GitHub OAuth App (OAuth 2.0 Authorization Code + PKCE S256) | `read:user`, `user:email` | Fixed `https://github.com` | `GET /user` numeric `id` formatted as decimal string (never mutable `login`) | `GET /user/emails` entry with `primary == true && verified == true` (never `/user.email`) |
| `generic` | OIDC Authorization Code + PKCE (S256), `response_mode=query` | `openid`, `email`, `profile` (minimum; no write scopes) | Exact verified OIDC discovery `issuer` URL (matching configured `issuer_url` and `id_token` `iss`) | Verified `id_token` `sub` claim | Verified `id_token` `email` with `email_verified === true` (or OIDC `userinfo_endpoint` only if configured, still requiring `email_verified === true`) |

Identity lookup and uniqueness key strictly on **`(issuer, subject)`**, per OIDC
Core §5.7 (`sub` is unique only within a single issuer). `provider_id` is stored
only as config/display metadata and is **never** part of the identity key, so
re-pointing `[login.federated.generic].issuer_url` from IdP A to IdP B (or
adding multiple named enterprise IdPs in `#360`) can never collide subjects
across issuers.

### 1.3 Boundary vs. external sign-up portal

Two distinct surfaces may share the same upstream OAuth client registrations
(by adding both callback paths to each upstream client's redirect allowlist):

- **External sign-up portal (`/auth/{provider}/callback`):** a separate
  front-door service responsible for account sign-up, organization creation, and
  provisioning outside the hub.
- **Hub login (`#3007`, `/login/oauth/{provider}/callback`):** the hub's own
  browser login page for a person who already has a hub (and, by default, an
  already-provisioned membership) and wants to sign in with Google, GitHub, or
  an enterprise OIDC issuer instead of a passkey.

Do not build hub login expecting it to act as the sign-up front door, and do
not conflate their callback paths or session cookies. Any future cross-boundary
handoff from an external portal into a hub (for example, signed short-lived
provisioning assertions or federated enrolment tokens) is explicitly out of
scope for `#3007` and requires its own design and threat model.

### 1.4 Boundary vs. hub OAuth 2.1 authorization server

`crates/ua-server/src/oauth/` (`crates/ua-server/src/oauth/mod.rs:1-69`,
`docs/auth.md:216-306`) is the hub acting as an **OAuth 2.1 authorization
server** for remote MCP clients (`/.well-known/oauth-authorization-server`,
`/oauth/authorize`, `/oauth/token`, `/oauth/revoke`, `/oauth/register`), minting
`uao_` / `uar_` tokens bound to agent identities (`oauth_identities`, never
humans), configured via `oauth_enabled` (`crates/ua-core/src/config.rs:226`) and
`UA_OAUTH_*` environment variables.

Federated sign-in (`#3007`) is the opposite role: the hub acts as an
**OAuth 2.0 / OIDC relying party (client)** solely to authenticate a human into
a Control Center browser session (`ua_session`), configured under
`[login.federated]` with `UA_LOGIN_*` environment secrets. Federated sign-in
never authenticates `/mcp` directly, never issues `uao_` / `uar_` / `uas_`
tokens, and never shares config prefixes, tables, or state tokens with
`oauth_requests` / `oauth_codes` / `oauth_grants`.

---

## 2. Non-negotiable security rules

### 2.1 Never auto-link by email alone

A verified email returned by Google, GitHub, or a generic OIDC provider that
matches an existing hub person (or a membership's org-local `name`, or an email
recorded on another `user_identities` row) is **never** proof of identity and
must never link or sign in to that person.

This follows the hub's existing identity contract:

- `users` carries no global name or email column
  (`crates/ua-org/src/schema.rs:97-104, 133-138`); names are org-local on
  `org_memberships`.
- Login resolves strictly by bound credential (`crates/ua-server/src/login.rs:19-21`),
  never by name or email lookup.

An upstream `(issuer, subject)` pair is linked to a `users.id` **only** via one
of three explicit mechanisms:

1. **Authenticated self-link:** an already-signed-in Control Center session
   starts a link ceremony (`POST /login/oauth/{provider}/link/start`,
   CSRF-protected), binding `link_user_id = sess.user_id` and
   `link_session_hash = sess.id_hash` in `oauth_login_states`. On callback, the
   committing write transaction re-checks `session_in_tx`
   (`crates/ua-server/src/login.rs:337-346`) before inserting into
   `user_identities`, mirroring `commit_passkey_registration`
   (`crates/ua-server/src/login.rs:1178-1199`).
2. **Explicit admin approval:** a hub owner or authorized org administrator
   explicitly approves binding an `(issuer, subject)` to a target `users.id`
   through the governed approval / people-administration path.
3. **Explicit operator-configured verified-domain policy rule (deferred past S2):**
   off by default; only active when the operator explicitly configures
   `[[login.federated.verified_domain_rules]]` naming the issuer/provider, exact
   lowercase domain, and target enrolment policy. Even when implemented in a
   future slice, a domain rule never silently overwrites or adopts an existing
   user's binding and never grants hub-owner (`ActorKind::Human`) authority.
   - **Threat note ("nOAuth" & hosted-domain spoofing):** before any future
     slice ships `verified_domain_rules`, it must defend against multi-tenant
     IdPs asserting arbitrary `email` values with `email_verified: true`
     ("nOAuth"): generic OIDC rules must require explicit issuer/tenant pinning
     (never trusting an unpinned multi-tenant email suffix), and Google
     Workspace rules must match the verified `id_token` `hd` (hosted domain)
     claim rather than the email string suffix (and refuse consumer accounts
     without `hd`).

### 2.2 Fail-closed unknown identity and operator-bound `owner_only` bootstrap

When a verified `(issuer, subject)` matches no row in `user_identities` (and
no active authenticated self-link ceremony applies):

- **Default (`auto_create = "off"`):** the hub writes **zero** database rows
  (no `users`, no `org_memberships`, no `user_identities`, no `ui_sessions`, no
  `event_log` row) and returns a neutral HTML page via `html_page`
  (`crates/ua-server/src/oauth/mod.rs:198-219`, `StatusCode::FORBIDDEN`,
  `Cache-Control: no-store`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, strict `PAGE_CSP`) instructing the person to
  ask their administrator for access. This matches Principle 5 (tenant-aware
  isolation) and Principle 6 (fail closed) in
  `docs/design-principles.md:29-34`.
- **Single-user bootstrap opt-in (`auto_create = "owner_only"`):** off by
  default. **Never grants `org_owner` to an arbitrary first OAuth caller** — on
  a publicly reachable hub, "first caller wins" would allow any stranger with a
  Google or GitHub account to hijack ownership and lock out the real operator.
  Instead, `auto_create = "owner_only"` **requires an explicit operator-declared
  bootstrap binding**, supplied in one of two ways:
  - **Pre-configured bootstrap identity:** `bootstrap_owner_issuer` (canonical
    issuer URL) and `bootstrap_owner_subject` (exact upstream `sub` or GitHub
    numeric `id`), both non-empty in `[login.federated]`. Any verified callback
    whose `(issuer, subject)` does not match both fields exactly is refused with
    zero DB writes.
  - **One-time CLI bootstrap token (`bootstrap_mode = "cli_token"`):** the
    operator runs `ua auth bootstrap-owner` on the hub host to mint a single-use
    high-entropy token (`32` random bytes, short TTL such as 15 minutes), whose
    SHA-256 digest is stored in `oauth_bootstrap_tokens` (never logged in
    plaintext). **The bearer token MUST NEVER travel in a URL query string**
    (avoiding browser history, `Referer` headers, and reverse-proxy logs): the
    operator submits it via a POST form (`POST /login/oauth/{provider}/start`
    with `application/x-www-form-urlencoded` field `bootstrap_token=<token>`,
    reachable from `/login` when bootstrap is active, or by setting a
    short-lived `HttpOnly; SameSite=Lax; Secure` bootstrap cookie via `POST`).
    `GET /login/oauth/{provider}/start` ignores/rejects any `bootstrap_token`
    query parameter, and every `/login/*` route emits
    `Referrer-Policy: no-referrer` and `Cache-Control: no-store` and never logs
    query strings. `POST .../start` hashes the token into
    `oauth_login_states.bootstrap_token_hash`, and the callback atomically
    consumes it inside the committing write transaction (`UPDATE
    oauth_bootstrap_tokens SET used_at = ?1 WHERE token_hash = ?2 AND used_at IS
    NULL AND expires_at > ?1`, requiring `rows_affected == 1`). Any caller
    without a valid unused bootstrap token is refused with zero DB writes.

  Bare `auto_create = "owner_only"` without either a configured
  `(bootstrap_owner_issuer, bootstrap_owner_subject)` pair or
  `bootstrap_mode = "cli_token"` fails `Config::validate` and `ua doctor`.

  Inside a single serialized write transaction, `owner_only` fires **only** when
  all of the following hold:
  1. `orgs` contains only `default` (strictly single-organization, matching
     `ua_store::org::org_counts`, `crates/ua-server/src/auth.rs:394-410`).
  2. **Total user count is zero (`SELECT COUNT(*) FROM users == 0`)**, including
     suspended or deactivated users, and
     `ua_store::people::active_owner_count(tx, DEFAULT_ORG) == 0`
     (`crates/ua-store/src/people.rs:590-597`). A suspended user explicitly
     blocks `owner_only` — first-owner bootstrap is strictly separate from
     recovering a locked-out install (which requires operator CLI recovery).
  3. The caller satisfies the operator-declared bootstrap binding: exact match
     on `(bootstrap_owner_issuer, bootstrap_owner_subject)` **or** atomic
     single-use consumption of a valid `oauth_bootstrap_tokens` row minted by
     `ua auth bootstrap-owner`.
  4. The upstream provider returned a verified primary email.

  Once any `users` row exists (active or suspended), `owner_only` becomes a
  permanent no-op: every subsequent unknown identity fails closed with zero DB
  writes and the neutral "ask your administrator" page.

### 2.3 PKCE (S256), server-side single-use `state`, bounded `/start` writes, and OIDC `nonce` + JWKS

Every provider enforces cryptographic request binding, replay resistance, and
DoS protection on the unauthenticated write path:

1. **Bounded unauthenticated `/start` write path (DoS defense matching `#2965`):**
   `GET /login/oauth/{provider}/start` is public and writes an
   `oauth_login_states` row per valid request. Because a 300-second TTL limits
   row lifetime but not creation rate, the hub enforces three layered bounds
   **before** inserting any row:
   - **Per-IP (and per-binding-cookie) token bucket:** enforced in-memory on
     both `GET /login/oauth/{provider}/start` and
     `GET /login/oauth/{provider}/callback` **before** opening a SQLite write
     transaction. Exceeding the bucket immediately returns
     **`429 Too Many Requests`** (`Retry-After`, `Cache-Control: no-store`) with
     **zero** DB writes and **zero** outbound HTTP calls.
   - **Expired-row prune before insert:** inside the `/start` write transaction,
     run `DELETE FROM oauth_login_states WHERE expires_at <= ?1` (using
     `idx_oauth_login_states_expires`, matching passkey start's prune of
     `webauthn_states` at `crates/ua-server/src/login.rs:757`) before checking
     capacity or inserting.
   - **Hard pending-state row cap (per-provider and global):** after pruning
     expired rows and **before** executing `INSERT INTO oauth_login_states`,
     count unconsumed unexpired rows for `provider_id` and across the table
     (default caps: `1,024` per provider, `4,096` global). If either cap is
     reached, abort without writing any row and return
     **`429 Too Many Requests`** (`Retry-After`, `Cache-Control: no-store`).
2. **Server-side single-use `state` and `response_mode=query` (all providers):**
   - `start` generates 32 random bytes (`random_token`,
     `crates/ua-server/src/oauth/mod.rs:153-157`) and stores only its SHA-256
     digest (`state_hash = digest(&state)`) in `oauth_login_states` with a
     300-second TTL (`CEREMONY_TTL_SECS`, `crates/ua-server/src/login.rs:88`).
   - `start` also sets a short-lived `HttpOnly; SameSite=Lax; Path=/login/oauth`
     (`Secure` when `ui_cookie_secure` is on) encrypted binding cookie via
     `PrivateCookieJar` whose SHA-256 digest (`browser_binding_hash`) is stored
     on the `oauth_login_states` row. This prevents login CSRF while **never**
     relying on stateless cookies for single-use enforcement.
   - Because the browser-binding cookie is `SameSite=Lax`, OIDC authorization
     requests (`google` and `generic`) explicitly send **`response_mode=query`**,
     and the hub refuses `form_post` callbacks (no `POST` callback route exists;
     a cross-site `POST` would omit the `SameSite=Lax` cookie).
   - `callback` atomically consumes the state inside a write transaction before
     exchanging any authorization code:
     ```sql
     UPDATE oauth_login_states
     SET consumed_at = ?1
     WHERE state_hash = ?2
       AND provider_id = ?3
       AND browser_binding_hash = ?4
       AND consumed_at IS NULL
       AND expires_at > ?1
     ```
     If `rows_affected != 1` (missing, wrong provider, wrong browser cookie,
     expired, or replayed), the callback fails closed immediately with `400`
     and makes **zero** outbound HTTP calls.
3. **PKCE S256 (all providers):**
   - `start` generates a 32-byte random `code_verifier` (43 base64url chars),
     sends `code_challenge = BASE64URL(SHA256(code_verifier))` and
     `code_challenge_method=S256`, and stores `code_verifier` encrypted at rest
     (`pkce_verifier_enc`) in `oauth_login_states` using an AEAD key derived
     from the hub's `ui_keys` master key (`crates/ua-server/src/login.rs:207-229`)
     with `(state_hash, provider_id)` as associated data.
   - `callback` decrypts `pkce_verifier_enc` and sends `code_verifier` in the
     token-exchange `POST` body for `google`, `github`, and `generic`.
4. **OIDC `nonce` digest + JWKS verification (`google` and `generic`):**
   - `start` generates a 32-byte random `nonce`, sends it in the authorization
     URL, and stores **only its SHA-256 digest** (`nonce_hash = digest(&nonce)`)
     in `oauth_login_states.nonce_hash` (never plaintext, so a database dump
     cannot replay it).
   - `callback` validates the returned `id_token` JWS against the provider's
     JWKS (fetched from the discovered `jwks_uri` via `ua_ingress::Outbound`,
     cached with bounded TTL and single refresh on unknown `kid`):
     - Asymmetric algorithms only (`RS256`, `ES256`, `EdDSA`); strictly refuse
       `alg: none`, symmetric `HS*`, and embedded `jwk`/`jku`/`x5u` headers.
     - `iss` exact match against `https://accounts.google.com` (`google`) or
       the exact configured `issuer_url` matching the discovery document's
       `issuer` (`generic`).
     - `aud` contains the configured `client_id`; if `aud` is a multi-element
       array, `azp` must equal `client_id`.
     - `exp` in the future (bounded clock skew, e.g. 60 s), `nbf` (if present)
       not in the future, `iat` sanity-checked.
     - `SHA-256(id_token.nonce)` compared constant-time (`subtle::ConstantTimeEq`)
       against the consumed `oauth_login_states.nonce_hash`.
     - Non-empty `sub` claim.
     - Non-empty `email` claim and boolean `email_verified === true` (refuse
       missing, `false`, or non-boolean values).

### 2.4 GitHub OAuth App email verification and PKCE invariant

GitHub sign-in targets a **GitHub OAuth App** (not a GitHub App installation).
GitHub's `/user` profile endpoint may return `email: null` or an unverified
public profile address. The hub **must never trust `/user.email`**:

1. Exchange the authorization code (with `code_verifier` and `client_secret`)
   at `https://github.com/login/oauth/access_token` (`Accept: application/json`).
   - **PKCE note:** the hub always sends `code_challenge` (`S256`) on authorize
     and `code_verifier` on token exchange, and acceptance test `A3` asserts
     both parameters against the loopback mock (rejecting a mismatched verifier).
     Because GitHub's token endpoint does not return a PKCE-enforcement proof to
     the client, the hub cannot detect if an upstream GitHub endpoint silently
     ignores `code_verifier` and therefore tolerates silent upstream ignore,
     while confidential `client_secret`, server-side single-use `state`, and the
     `HttpOnly` browser-binding cookie remain unconditionally enforced.
2. Fetch `GET https://api.github.com/user` (with `Authorization: Bearer <token>`
   sent via `Request::secret_header`, `crates/ua-ingress/src/outbound.rs:458-463`)
   to read the immutable integer `id` (`subject = id.to_string()`), paired with
   the fixed canonical issuer `https://github.com`. Ignore `/user.email`
   completely.
3. Always fetch `GET https://api.github.com/user/emails` and select the single
   entry with `primary == true && verified == true`.
4. If no entry has `primary == true && verified == true` (empty list, unverified
   primary, or only verified secondary emails), **refuse sign-in** and write
   nothing.
5. Drop/zeroize the GitHub `access_token` immediately after the callback
   finishes; never persist provider access or refresh tokens in SQLite, cookies,
   logs, or ledger events.

### 2.5 Org-scoped sign-in ledger events (matching `#2965`) and no-email invariant

Federated sign-in follows the exact org-scoping and ledger-DoS rules established
in `#2965` (`crates/ua-server/src/login.rs:446-486`, `docs/auth.md:584-598`):

| Event channel | Attributed `org_id` | When appended | Payload (no secrets, tokens, or emails) |
|---|---|---|---|
| `agent.ui.login` | `m.org_id` (resolved session's org) | Successful federated sign-in inside `commit_federated_login` | `method` (`"oauth:google"`, `"oauth:github"`, `"oauth:generic"`), `provider`, `identity`, `user_id`, `org_id` |
| `agent.ui.login_failed` | Target membership's `org_id` | **Only** after cryptographic upstream verification matched a known `(issuer, subject)` row in `user_identities` and a bounded post-identity check failed (e.g., `membership_ineligible`, `user_suspended`, `identity_revoked`). Never on unverified assertions, bad/replayed `state`, missing/unverified email, or unknown `(issuer, subject)` | `method`, `provider`, `reason`, `user_id`, `org_id`, optional `identity` |
| `agent.ui.identity_linked` | `sess.org_id` (matching `agent.ui.passkey_registered`, `crates/ua-server/src/login.rs:1191-1197`) | Authenticated self-link committed via `commit_identity_link` | `provider`, `identity_id`, `identity`, `user_id`, `org_id` |
| `agent.ui.identity_unlinked` | `sess.org_id` | Authenticated unlink committed | `provider`, `identity_id`, `identity`, `user_id`, `org_id` |
| `agent.ui.credentials_revoked` | `DEFAULT_ORG` (hub-global, `crates/ua-server/src/login.rs:589-606`) | `ua login-revoke` | Existing counts plus `identities` and `oauth_login_states` |

**No provider email in ledger events or evidence bundles (hard invariant):**
The provider-returned email address is confined strictly to the single global
`user_identities` table (for UI display on `/login/identities` only) and
**NEVER** enters `event_log`, `tool_calls`, any ledger event payload, structured
logs, or any exported evidence bundle. `export_schema` must never carry a
person's email address into an auditor's copy; only the opaque hub `identity` /
`user_id` / `identity_id` fields appear in ledger events. If an audit trail ever
genuinely needs an email address in the future, it requires a separate design
decision and a `Label`-typed field, never an incidental `String`.

Tenant admins auditing their organization's ledger see their own members'
federated sign-ins and identity links without seeing other organizations or
hub-global transitions, and unauthenticated callers can never append rows to any
tenant's hash-chained ledger.

### 2.6 Full revocation (`ua login-revoke`) and commit-time fencing

Today, `ua login-revoke <who> [--passkeys] [--oauth-grants]`
(`crates/ua-cli/src/main.rs:92-103, 864-883`) calls `revoke_person`
(`crates/ua-server/src/login.rs:559-610`) → `ua_store::people::revoke_user_credentials`
(`crates/ua-store/src/people.rs:308-334`), which sets `revoked_at` on every live
`ui_sessions` row of the user (`crates/ua-store/src/people.rs:314-317`), expires
`login_links`, deletes `webauthn_states`, and (with `--passkeys`) deletes
`passkeys`.

No separate per-user `session_generation` table or cookie-format change is
needed: `revoke_user_credentials` already revokes every live `ui_sessions` row
atomically via `revoked_at`, `live_session` (`crates/ua-server/src/login.rs:287-313`)
already validates `revoked_at IS NULL` plus the cookie's existing
`uis_<random>.<member_generation>` digest (`crates/ua-server/src/login.rs:426-429`),
and commit-time `Fenced` re-reads below serialize in-flight callbacks against
concurrent revocations. Leaving the cookie format and `live_session` hot path
untouched avoids unnecessary red-tier surface.

With `#3007`, `revoke_user_credentials` is extended in the same atomic write
transaction to:

1. **Always** delete pending `oauth_login_states` rows where
   `link_user_id = user_id` (alongside `webauthn_states`), so an in-flight link
   cannot commit after revocation.
2. **Alongside `--passkeys`** (and optionally selectable via `--identities` for
   targeted unlink), delete every `user_identities` row for `user_id` so
   offboarding a person's reusable sign-in credentials stays one command
   (`ua login-revoke <who> --passkeys [--oauth-grants]`).
   - Note: `ua_org::members::suspend_user` (`crates/ua-org/src/members.rs:425-462`)
     calls `revoke_user_credentials(tx, user_id, false)` so suspension ends live
     sessions and pending states without deleting passkeys or `user_identities`,
     while `signs_in` (`crates/ua-org/src/people.rs:161-167`) blocks sign-in for
     any suspended user.
3. **Commit-time fencing (`Fenced`, `crates/ua-server/src/login.rs:315-346`):**
   - `commit_federated_login` re-reads `user_identities` strictly by
     `(issuer, subject)` and `ua_tools::people::login_member` inside the write
     transaction that opens the session, so a concurrent
     `ua login-revoke --passkeys` (or `suspend_user`) either commits before it
     (`Fenced::SourceGone`) or after it (setting `revoked_at` on the newly
     opened `ui_sessions` row).
   - `commit_identity_link` re-reads `session_in_tx`
     (`crates/ua-server/src/login.rs:337-346`) inside the write transaction that
     inserts into `user_identities`, matching `commit_passkey_registration`
     (`crates/ua-server/src/login.rs:1178-1199`).

### 2.7 Outbound HTTP exclusively through `ua-ingress`

`crates/ua-ingress/tests/it/ingress_guard.rs` enforces a workspace-wide ratchet
(`client_builder`, `direct_dial`, `ALLOWED_EGRESS_DEPS`,
`ALLOWED_TRANSITIVE_EGRESS` at lines `66-93, 574-690`): no crate outside
`ua-ingress` may build a `reqwest::Client`, dial sockets directly, or pull in
an HTTP/OIDC client crate that bundles its own transport.

Every outbound call for `#3007` — OIDC discovery
(`/.well-known/openid-configuration`), JWKS fetches (`jwks_uri`), token
exchange, and GitHub `/user` + `/user/emails` — **must** go through
`ua_ingress::Outbound` (`crates/ua-ingress/src/outbound.rs:497-778`), which
enforces `no_proxy()` (`line 517`), manual redirect control (`line 516`),
connect-time guarded DNS resolution (`GuardedResolver`, `lines 339-376`),
post-connect peer-address re-check (`lines 749-760`), response body caps, and
bounded timeouts.

Dedicated policies in `crates/ua-ingress/src/policy.rs`:

| Policy constant | Name | `schemes` | `hosts` | `addresses` | `max_redirects` | `max_body_bytes` | Timeouts (connect / req / total) |
|---|---|---|---|---|---|---|---|
| `OAUTH_GOOGLE` | `"login.federated.google"` | `HttpsOnly` | `Exactly(&["accounts.google.com", "oauth2.googleapis.com", "www.googleapis.com"])` | `Public` | `0` | `256 KiB` | `5s / 10s / 15s` |
| `OAUTH_GITHUB` | `"login.federated.github"` | `HttpsOnly` | `Exactly(&["github.com", "api.github.com"])` | `Public` | `0` | `256 KiB` | `5s / 10s / 15s` |
| `OAUTH_OIDC_GENERIC` | `"login.federated.oidc_generic"` | `HttpsOnly` | `Any` | `GlobalUnicastOnly` | `0` | `256 KiB` | `5s / 10s / 15s` |

All three set `default_port_only: true`, `allow_scheme_downgrade: false`, and
`accept_invalid_certs: false`, and live in `policy::POLICIES` (strict, not
relaxed).

**SSRF defense for `generic` OIDC:** because `issuer_url` is operator-configured
and `.well-known/openid-configuration` supplies `token_endpoint` and `jwks_uri`:

- `OAUTH_OIDC_GENERIC` uses `Addresses::GlobalUnicastOnly`
  (`crates/ua-ingress/src/policy.rs:72-73, 102`), refusing loopback, RFC 1918
  private networks, RFC 6598 shared/CGNAT ranges, link-local (`169.254.0.0/16`,
  `fe80::/10`), cloud metadata (`169.254.169.254` and all addresses refused by
  `ua_ingress::addr::is_cloud_metadata`), NAT64/6to4, multicast, documentation, and
  reserved ranges on both DNS lookup and peer-address re-check.
- `max_redirects: 0` prevents an IdP from redirecting a token-exchange `POST`
  (carrying `client_secret`) or JWKS fetch to an internal host.
- Every endpoint URL learned from discovery (`authorization_endpoint`,
  `token_endpoint`, `jwks_uri`) is validated as canonical `https://` with no
  userinfo/credentials and fetched through the same `Outbound` client.
- Client secrets sent in headers (`Authorization: Basic ...` or `Bearer ...`)
  use `Request::secret_header` (`crates/ua-ingress/src/outbound.rs:458-463`).
- Any JWT/JWK verification dependency added in S2 must be pure crypto/parsing
  with **zero** HTTP client features so `ALLOWED_TRANSITIVE_EGRESS`
  (`crates/ua-ingress/tests/it/ingress_guard.rs:611-637`) stays unchanged.
- In integration tests, loopback mock IdPs use `Policy::loopback_test_hook()`
  (`crates/ua-ingress/src/policy.rs:486-494`) behind a `#[serde(skip)]` test
  hook on `Config` (never reachable from TOML or env).

---

## 3. Additive schema part and multi-membership flow

### 3.1 Schema part: `organization.v2.people.federated_identities`

Per Principle 7 (`docs/design-principles.md:35-37`), released schema parts
(`organization.v2.people`, `ui_auth.v1`, `organization.v2.tools.ui_auth`) are
checksum-locked and never edited. `#3007` adds one additive schema part,
`organization.v2.people.federated_identities` (matching the existing
`organization.v2.people*` naming family rather than introducing a new prefix),
registered in `crates/ua-tools/src/lib.rs` after
`parts.extend(families::org::people_parts())` (`crates/ua-tools/src/lib.rs:348`,
so `users` already exists; registration order among sibling parts does not
matter to `schema_part_names.rs`, which compares sets):

```sql
CREATE TABLE user_identities (
    id             TEXT PRIMARY KEY NOT NULL,
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer         TEXT NOT NULL CHECK (length(trim(issuer)) > 0),
    subject        TEXT NOT NULL CHECK (length(trim(subject)) > 0),
    provider_id    TEXT NOT NULL CHECK (length(trim(provider_id)) > 0),
    email          TEXT NOT NULL CHECK (length(trim(email)) > 0),
    email_verified INTEGER NOT NULL CHECK (email_verified = 1),
    created_at     TEXT NOT NULL,
    last_used_at   TEXT,
    UNIQUE (issuer, subject)
);
CREATE INDEX idx_user_identities_user ON user_identities (user_id);

CREATE TRIGGER user_identities_identity_immutable
BEFORE UPDATE OF user_id, issuer, subject ON user_identities
WHEN NEW.user_id IS NOT OLD.user_id
  OR NEW.issuer IS NOT OLD.issuer
  OR NEW.subject IS NOT OLD.subject
BEGIN SELECT RAISE(ABORT, 'a linked identity''s user_id, issuer, and subject cannot change'); END;

CREATE TRIGGER user_identities_replace_refused
BEFORE INSERT ON user_identities
WHEN EXISTS (
    SELECT 1 FROM user_identities ui
    WHERE ui.id = NEW.id
       OR ui.rowid = NEW.rowid
       OR (ui.issuer = NEW.issuer AND ui.subject = NEW.subject)
)
BEGIN SELECT RAISE(ABORT, 'a federated identity already holds this id or (issuer, subject)'); END;

CREATE TABLE oauth_login_states (
    state_hash           TEXT PRIMARY KEY NOT NULL,
    provider_id          TEXT NOT NULL CHECK (length(trim(provider_id)) > 0),
    pkce_verifier_enc    TEXT NOT NULL,
    nonce_hash           TEXT,
    browser_binding_hash TEXT NOT NULL,
    bootstrap_token_hash TEXT,
    link_user_id         TEXT REFERENCES users(id) ON DELETE CASCADE,
    link_session_hash    TEXT,
    target_org_id        TEXT,
    redirect_to          TEXT NOT NULL,
    expires_at           TEXT NOT NULL,
    consumed_at          TEXT
);
CREATE INDEX idx_oauth_login_states_expires ON oauth_login_states (expires_at);
CREATE INDEX idx_oauth_login_states_link_user ON oauth_login_states (link_user_id);
CREATE INDEX idx_oauth_login_states_provider ON oauth_login_states (provider_id, consumed_at, expires_at);

CREATE TABLE oauth_bootstrap_tokens (
    token_hash TEXT PRIMARY KEY NOT NULL,
    expires_at TEXT NOT NULL,
    used_at    TEXT
);
CREATE INDEX idx_oauth_bootstrap_tokens_expires ON oauth_bootstrap_tokens (expires_at);
```

Design notes on the DDL and repo ratchets:

- **Primary key and issuer-scoped uniqueness:** `UNIQUE (issuer, subject)`
  guarantees one upstream `(issuer, subject)` binds to at most one `users.id`,
  and prevents cross-issuer subject collision when `generic.issuer_url` is
  re-pointed or when future multi-IdP SSO (`#360`) adds additional issuers.
  `provider_id` has no closed `IN (...)` check and serves solely as
  config/display metadata — **never** as an identity lookup key.
  `user_identities_identity_immutable` and `user_identities_replace_refused`
  mirror `passkeys_user_id_immutable` (`crates/ua-tools/src/families/tokens.rs:233-235`)
  and `users_replace_refused` (`crates/ua-org/src/schema.rs:147-149`),
  preventing silent reassignment via `UPDATE` or `INSERT OR REPLACE`.
- **Verified email column lifecycle and isolation:** `CHECK (email_verified = 1)`
  makes it impossible for any write path to persist an unverified email in
  `user_identities`. `email` is refreshed on each verified federated sign-in so
  the `/login/identities` UI does not display a stale address, is **never** used
  for identity lookup or resolution, and **never** leaves this table into
  `event_log`, `tool_calls`, logs, or exported evidence bundles (§2.5).
- **`ON DELETE CASCADE`:** included defensively on `user_id` and `link_user_id`;
  in normal operation `users_no_delete` (`crates/ua-org/src/schema.rs:145-146`)
  prevents deleting `users` rows, while `user_identities` rows are explicitly
  deleted on unlink and `ua login-revoke --passkeys`.
- **Encrypted PKCE verifier and hashed tokens:** `pkce_verifier_enc` stores the
  AEAD-encrypted `code_verifier` (never plaintext in SQLite), because RFC 7636
  requires sending the raw `code_verifier` at token exchange. `state_hash`,
  `nonce_hash`, `browser_binding_hash`, `bootstrap_token_hash`, and
  `oauth_bootstrap_tokens.token_hash` store SHA-256 digests only.
- **No ingress delivery-table collision:** table and column names avoid every
  `DELIVERY_NAME_MARKS` and `DELIVERY_COLUMNS` token in
  `crates/ua-ingress/tests/it/ingress_guard.rs:102, 112`.
- **Required ratchet updates in S1:**
  1. Append `organization.v2.people.federated_identities` to
     `crates/ua-tools/tests/fixtures/schema_part_names.txt` (enforced by
     `crates/ua-tools/tests/it/schema_part_names.rs:18-42`).
  2. Classify `user_identities`, `oauth_login_states`, and
     `oauth_bootstrap_tokens` under `GLOBAL_IDENTITY` in
     `crates/ua-tools/tests/it/org_classification.rs:235-251` (alongside `users`,
     `passkeys`, `webauthn_states`, `login_links`, and `ui_sessions`: a person
     is global, and the membership / `ui_sessions.org_id` carries the
     organization).
  3. Push the new part constant (`FEDERATED_IDENTITIES_PART.name`) into
     `old_store::people_parts()` in
     `crates/ua-tools/tests/common/old_store.rs:38-52` (matching
     `UI_AUTH_USERS_PART`), so `old_store::is_identity` skips it in legacy
     upgrade tests and `crates/ua-tools/tests/it/people_schema.rs:95-119` stays
     aligned.

### 3.2 Multi-membership resolution and `/login/switch` reuse

Once `/login/oauth/{provider}/callback` resolves `(issuer, subject)` to a
`user_id`, membership selection reuses the existing people model
(`crates/ua-tools/src/people.rs:12-16`, `crates/ua-org/src/people.rs:223-246`):

1. Load eligible memberships via `ua_tools::people::sign_in_memberships(tx, &user_id)`
   (`crates/ua-org/src/people.rs:244-246`, ordered by `m.org_id` from
   `ua_store::people::memberships_of` at `crates/ua-store/src/people.rs:82-90`).
2. **0 eligible memberships:** fail closed. If `target_org_id` was requested and
   a membership row exists there (e.g. user or org suspended), emit bounded
   `agent.ui.login_failed` in that org; render the neutral "ask your
   administrator" page and set no cookie.
3. **1 eligible membership** (or an explicit `target_org_id` hint matching one
   of the user's eligible memberships): open a session via `open_session`
   (`crates/ua-server/src/login.rs:416-444`), append `agent.ui.login` in
   `m.org_id`, set `ua_session`, and redirect to `safe_next(state.redirect_to)`.
4. **> 1 eligible memberships (and no valid `target_org_id` hint):** open a
   picker-scoped initial session anchored on the user's deterministic candidate
   membership (`default` if eligible, else first by `org_id`), append
   `agent.ui.login` in that `m.org_id`, set `ua_session`, and redirect to the
   Control Center org-picker view (backed by `GET /api/session`,
   `crates/ua-server/src/login.rs:1426-1456`) whose form posts directly to the
   **exact existing `POST /login/switch`** endpoint
   (`crates/ua-server/src/login.rs:1348-1421`).
   - **Why this pre-picker session is legitimate and safe:** the authenticated
     `user_id` is **already a verified active member** (`sign_in_memberships`)
     of every candidate organization shown in the picker, including the
     deterministic initial candidate, so the hub never grants access to an
     organization the person does not belong to. Furthermore, recording the
     initial multi-org session with a picker-pending `ui_sessions.method`
     marker (e.g., `"oauth:google:picker"`, requiring no alteration to the
     `ui_sessions` schema) lets session enforcement allow only the picker
     endpoints (`GET /api/session`, `POST /login/switch`, `POST /login/logout`)
     while denying all non-picker org-scoped actions until the user explicitly
     selects an organization via `POST /login/switch`. Switching organization
     revokes the initial session, mints a fresh full session id + CSRF token
     (`method = "switch"`) in the chosen org, and records
     `agent.ui.org_switched` (`DEFAULT_ORG`) + `agent.ui.login`
     (`method: "switch"`, target org) with zero new switch mechanism (Principle 3).

---

## 4. Configuration and secrets hygiene

### 4.1 `[login.federated]` configuration schema

Follows the `MemoryConfig` pattern in `crates/ua-core/src/config.rs:575-605` and
`secret_from` callers at `crates/ua-core/src/config.rs:1189-1205`: sub-tables
with `#[serde(default, deny_unknown_fields)]`, off by default, and **env-only
client secrets**.

The `[login.federated]` table and `UA_LOGIN_*` env var prefix are intentionally
disjoint from the existing flat `oauth_enabled` / `UA_OAUTH_*` settings
(`crates/ua-core/src/config.rs:226`), which configure the hub's OAuth 2.1
authorization server for remote MCP clients (§1.4), preventing operator
confusion between the two roles.

```toml
# config.toml — all settings optional; entire feature is off by default.
[login.federated]
enabled = false
auto_create = "off" # "off" (default) | "owner_only"
# When auto_create = "owner_only", an explicit bootstrap binding is REQUIRED:
# either a pre-configured (bootstrap_owner_issuer, bootstrap_owner_subject) pair:
# bootstrap_owner_issuer = "https://accounts.google.com"
# bootstrap_owner_subject = "103456789012345678901"
# OR CLI one-time bootstrap mode (tokens minted via `ua auth bootstrap-owner`):
# bootstrap_mode = "cli_token"

[login.federated.google]
enabled = false
client_id = "1234567890-example.apps.googleusercontent.com"
# client_secret is FORBIDDEN in config.toml (deny_unknown_fields).
# Supply via environment variable: UA_LOGIN_GOOGLE_CLIENT_SECRET

[login.federated.github]
enabled = false
client_id = "Ov23liEXAMPLE0000000"
# Supply via environment variable: UA_LOGIN_GITHUB_CLIENT_SECRET

[login.federated.generic]
enabled = false
display_name = "Corp SSO"
issuer_url = "https://idp.example.com/realms/main"
client_id = "ua-hub"
# Supply via environment variable: UA_LOGIN_GENERIC_CLIENT_SECRET

# Optional explicit verified-domain policy rules (deferred past S2; empty by default):
# [[login.federated.verified_domain_rules]]
# provider_id = "google"
# domain = "example.com"
# org_id = "default"
# role = "member"
```

Strict config invariants:

- **Env-only secrets (`SecretString`):** client secrets are read exclusively
  from `UA_LOGIN_GOOGLE_CLIENT_SECRET`, `UA_LOGIN_GITHUB_CLIENT_SECRET`, and
  `UA_LOGIN_GENERIC_CLIENT_SECRET` via `secret_from`
  (`crates/ua-core/src/config.rs:1189-1205`), with `#[serde(skip)]` test-only
  overrides matching `embed_api_key_value` (`line 217`) and
  `slack_app_token_value` (`line 398`). Putting `client_secret` in `config.toml`
  is rejected at load by `#[serde(deny_unknown_fields)]`.
- **Never printed by `ua config`:** `Cmd::Config`
  (`crates/ua-cli/src/main.rs:591-594`) serializes `Config` with
  `serde_json::to_string_pretty(&cfg)`; because secrets are not serializable
  fields on `[login.federated.*]`, `ua config` prints only non-secret fields
  (`enabled`, `client_id`, `display_name`, `issuer_url`, `auto_create`,
  `bootstrap_mode`, `bootstrap_owner_issuer`, `bootstrap_owner_subject`).
- **Startup validation (`Config::validate`):**
  - Unknown `auto_create` value (anything other than `"off"` or `"owner_only"`)
    fails config load.
  - `auto_create = "owner_only"` without either a non-empty
    `(bootstrap_owner_issuer, bootstrap_owner_subject)` pair OR
    `bootstrap_mode = "cli_token"` fails config load (preventing unguarded
    first-caller takeover).
  - Enabled `generic` provider requires a canonical `https://` `issuer_url`
    with no query, fragment, or userinfo credentials.
  - Enabled provider with empty `client_id` or missing env secret causes
    `ua serve` to refuse that provider (or fail closed at startup) and flags
    `MISCONFIGURED` in doctor checks.
  - Non-loopback plain `http://` `public_url` with `[login.federated].enabled = true`
    extends `insecure_origin_warning` (`crates/ua-server/src/login.rs:678-700`)
    and fails `ua doctor` origin checks.

### 4.2 `ua doctor` and `system_doctor` reporting

- **`ua doctor`** (`crates/ua-cli/src/ops/doctor.rs:871-960`): adds a read-only
  `federated_signin` check:
  - `Pass`: disabled/unconfigured, or every enabled provider has `client_id`,
    non-empty env secret, valid `https://` `issuer_url` (for `generic`), a
    secure `public_url` (HTTPS or loopback), and (if `auto_create = "owner_only"`)
    a valid declared bootstrap binding on a single-org install.
  - `Fail`: enabled provider missing its env secret, invalid `issuer_url`,
    `auto_create = "owner_only"` without an explicit bootstrap binding
    (`bootstrap_owner_issuer` + `bootstrap_owner_subject` or
    `bootstrap_mode = "cli_token"`), `auto_create = "owner_only"` on a
    multi-org database, or non-loopback plain `http://` `public_url`.
  - Never prints secret values, env var contents, or full tokens.
- **`system_doctor`** (`crates/ua-tools/src/families/observability.rs:2208-2326`):
  adds a `federated_signin` check wrapped in `hub_resource_check`
  (`crates/ua-tools/src/families/observability.rs:1315-1320`):
  - **Default organization (`hub_reader == true`):** reports `DORMANT` (off),
    `LIVE` (listing enabled provider names only, e.g. `google, github`), or
    `MISCONFIGURED` (missing env secret, invalid URL, or unbound `owner_only`)
    with **zero** network calls inside `system_doctor` and **zero** secret
    values or private URLs in the detail string.
  - **Non-default organizations (`hub_reader == false`):** receives the
    standard neutral line `DORMANT` / `"not available to this organization"`,
    never leaking whether federated providers are enabled or what
    `generic.issuer_url` points to.

---

## 5. Acceptance matrix and delivery slices

### 5.1 Acceptance test matrix

Every row below must be backed by deterministic automated tests (using loopback
mock OAuth/OIDC servers under `Policy::loopback_test_hook()`, zero real network
calls) before `#3007` is marked complete:

| # | Scenario | Expected outcome |
|---|---|---|
| A1 | Unconfigured / `[login.federated].enabled = false` | `GET /login` HTML is byte-identical to pre-`#3007`; `/login/oauth/{google,github,generic}/{start,callback}` return `404`; zero outbound clients constructed. |
| A2 | Verified email vs. unverified email (OIDC `google`/`generic`) | `email_verified: true` with linked `(issuer, subject)` signs in, refreshes display `email` in `user_identities`, and opens `ua_session`; `email_verified: false` or omitted is refused (`403`), opens no session, writes no ledger event. |
| A3 | GitHub OAuth App `/user.email` ignored in favor of `/user/emails` + PKCE | Mock GitHub verifies `code_challenge` (`S256`) and `code_verifier` are sent; mock returning verified-looking `/user.email` but unverified or empty `/user/emails` is refused; `/user/emails` with `primary: true, verified: true` resolves `("https://github.com", id)` and succeeds; `/user/emails` with only `primary: false, verified: true` is refused. |
| A4 | Provider returning no email | Refused on all three providers; zero DB rows written, zero ledger events appended. |
| A5 | No email auto-link **and** cross-issuer subject isolation (`UNIQUE(issuer, subject)`) | (a) Upstream verified email matching an existing user's org-local label or another user's `user_identities.email`, with an unknown `(issuer, subject)`: refused with neutral "ask your administrator" page, zero DB rows written, existing user untouched. (b) Link `(issuer_A, "u-1")` under `generic`, re-point `generic.issuer_url` to `issuer_B`, sign in at `issuer_B` with colliding `sub = "u-1"`: refused with zero DB writes, `issuer_A`'s user untouched. |
| A6 | Unknown `(issuer, subject)` fail-closed | Default `auto_create = "off"`: zero rows written (`users`, `org_memberships`, `user_identities`, `ui_sessions`, `event_log`) and neutral "ask your administrator" page rendered. |
| A7 | Operator-bound `auto_create = "owner_only"` bootstrap & latch | (a) Arbitrary stranger whose `(issuer, subject)` does not match `(bootstrap_owner_issuer, bootstrap_owner_subject)` (or lacking a valid `ua auth bootstrap-owner` token) is refused with zero DB writes. (b) A suspended user already in `users` blocks `owner_only` with zero DB writes. (c) Matching bootstrap identity or single-use CLI bootstrap token creates the first owner once on an empty single-org hub; replaying the token or signing in with a second unknown identity fails closed with zero DB writes. (d) Refused on a multi-org hub. |
| A8 | `state` validation, `response_mode=query`, and bounded `/start` write path | (a) Missing, expired, wrong-provider, wrong-browser-cookie, or replayed `state` (including concurrent callbacks) and `POST` (`form_post`) callbacks are refused before token exchange with zero outbound HTTP calls. (b) Exceeding the per-IP rate limit or the per-provider/global `oauth_login_states` row cap returns `429 Too Many Requests` **before** inserting any row; expired states are pruned before insert. |
| A9 | OIDC `nonce` SHA-256 digest, `iss`, `aud`, `exp`, `alg: none` / bad signature | Every invalid `id_token` (including wrong or replayed `nonce` checked against `nonce_hash` via `ConstantTimeEq`) is refused; zero sessions opened, zero ledger events appended; `oauth_login_states` never stores plaintext `nonce`. |
| A10 | Authenticated self-link, last-credential unlink guard, & `Fenced` revocation race | Signed-in user links `(issuer, subject)` via CSRF-protected flow; concurrent `ua login-revoke` committing before callback yields `Fenced::SourceGone` and writes no `user_identities` row; self-unlink refuses (`409`) removing the last durable credential even when an unexpired `login_link` exists. |
| A11 | Multi-membership pre-picker session & `/login/switch` unchanged | User with memberships in `org-a` and `org-b` signs in via federated provider, lands on org picker where non-picker org-scoped actions remain denied until selection, sees both active memberships on `GET /api/session`, and switches via `POST /login/switch` (session id and CSRF token rotate; `agent.ui.org_switched` in `DEFAULT_ORG` and `agent.ui.login` in target org). |
| A12 | Org-scoped ledger attribution (`#2965` parity) & no-email invariant | Non-default org federated sign-in writes `agent.ui.login` in that org only (absent from `DEFAULT_ORG`); unverified callbacks append zero rows to `event_log`; neither `event_log`, `tool_calls`, nor exported evidence bundles ever contain any provider email address. |
| A13 | `ua login-revoke` full revocation | `ua login-revoke <who> --passkeys` sets `revoked_at` on `ui_sessions`, deletes pending `oauth_login_states` and `user_identities` alongside `passkeys`; previously linked federated identity can no longer sign in. |
| A14 | `ua-ingress` SSRF & ratchet enforcement | `generic` discovery/token/JWKS pointing to `127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `addr::is_cloud_metadata` addresses, `http://`, or returning a `302` redirect is refused by `Outbound`; `ingress_guard` stays green. |
| A15 | Secrets hygiene & config validation (`config.toml`, `ua config`, `ua doctor`, `system_doctor`) | `client_secret` in `config.toml` fails load (`deny_unknown_fields`); bare `auto_create = "owner_only"` without a bootstrap binding fails `Config::validate` and `ua doctor`; `ua config`, `ua doctor`, and `system_doctor` never leak secrets; non-default org calling `system_doctor` receives neutral `DORMANT` line without `issuer_url`. |

### 5.2 Delivery slices (S0–S3)

| Slice | Scope | Key files |
|---|---|---|
| **S0 (this PR)** | Design document and changelog fragment. No runtime or schema changes. | `docs/federated-signin.md`, `changelog.d/3007.md` |
| **S1** | Additive schema part `organization.v2.people.federated_identities` (`user_identities` keyed on `UNIQUE(issuer, subject)`, `oauth_login_states` with `nonce_hash`, `oauth_bootstrap_tokens`), store helpers in `ua-store/src/people.rs`, `ua login-revoke` integration + `Fenced` commit checks, ratchet updates (`schema_part_names.txt`, `org_classification.rs`, `old_store::people_parts()`), schema & revocation tests. | `crates/ua-store/`, `crates/ua-tools/`, `crates/ua-server/src/login.rs`, `crates/ua-cli/src/main.rs` |
| **S2** | `[login.federated]` config (`ua-core`), `OAUTH_GOOGLE` / `OAUTH_GITHUB` / `OAUTH_OIDC_GENERIC` policies (`ua-ingress`), OIDC discovery + JWKS verifier + GitHub OAuth App `/user/emails` client over `Outbound`, bounded `/login/oauth/*` and `/login/identities` routes, `ua auth bootstrap-owner` CLI command, org-scoped no-email ledger events, full acceptance matrix A1–A15. | `crates/ua-core/src/config.rs`, `crates/ua-ingress/src/policy.rs`, `crates/ua-server/src/login/`, `crates/ua-cli/src/main.rs` |
| **S3** | `ua doctor` & `system_doctor` checks, `insecure_origin_warning` integration, operator setup documentation in `docs/auth.md` and `docs/operations.md`. | `crates/ua-cli/src/ops/doctor.rs`, `crates/ua-tools/src/families/observability.rs`, `docs/auth.md`, `docs/operations.md` |

---

## 6. Open decisions for maintainer

1. **`auto_create = "owner_only"` and hub-owner authority (`is_hub_owner`):**
   Even with operator-declared bootstrap binding (`bootstrap_owner_issuer` +
   `bootstrap_owner_subject` or single-use `ua auth bootstrap-owner` token),
   `is_hub_owner` (`crates/ua-org/src/people.rs:102-114`) today requires
   `users.bootstrap = 1`, an `org_bootstrap` tombstone, AND the label or
   `user_id` listed in `human_identities`. Once the bound bootstrap succeeds,
   should `owner_only` create a normal `org_owner` membership (`bootstrap = 0`,
   requiring the operator to add the minted `user_id` to `human_identities` for
   hub-owner authority), or write `bootstrap = 1` when `human_identities` is
   empty? **Recommendation:** create `bootstrap = 0` `org_owner` in `default`
   and print/log the minted `user_id` so hub-owner authority stays strictly
   config-declared.
2. **Self-hosted private-network OIDC IdP (`Addresses::OperatorConfigured`):**
   S2 defaults `OAUTH_OIDC_GENERIC` to `Addresses::GlobalUnicastOnly` (strict,
   blocks RFC 1918 and loopback). If self-hosted operators run Keycloak/Dex on
   a private LAN, should S2 or a follow-up add an opt-in pinned relaxed policy
   (in `policy::RELAXED` + `EXCEPTION_POLICIES` in
   `crates/ua-ingress/tests/it/ingress_guard.rs:537-543`, still blocking cloud
   metadata and redirects), or keep `GlobalUnicastOnly` until requested?
   **Recommendation:** keep `GlobalUnicastOnly` in S2 and add the pinned
   private-network opt-in only when a self-host deployment requires it.
3. **Verified-domain policy rule scope in S2 vs. follow-up:**
   Should `[[login.federated.verified_domain_rules]]` ship in S2 (provisioning
   new members into a named org/role for matching verified domains without ever
   auto-linking existing users) or defer to a post-S2 slice after authenticated
   self-link and admin approval are proven? **Recommendation:** ship
   authenticated self-link + fail-closed unknown identity (+ operator-bound
   `owner_only`) in S2, and land `verified_domain_rules` only in a later slice
   with full "nOAuth" tenant-pinning and Google `hd`-claim enforcement (§2.1).
4. **Multi-membership initial landing UX:**
   When a user with > 1 active memberships signs in without `?org=...`, this
   design opens a picker-scoped initial `ui_sessions` row anchored on their
   deterministic candidate membership (for which the user is already a verified
   active member), denies non-picker org-scoped actions until selection, and
   uses `POST /login/switch` to finalize the chosen org. Alternatively, the hub
   could mint a separate short-lived pre-session picker token and open no
   `ui_sessions` row until the user clicks an org. **Recommendation:** reuse
   `ui_sessions` + `POST /login/switch` directly with the picker-pending gate
   (zero new pre-session token surface; Principle 3).
5. **CLI flag ergonomics for `ua login-revoke`:**
   `ua login-revoke <who> --passkeys` removes both `passkeys` and
   `user_identities` so offboarding stays one command. Should we also add
   `--identities` (to revoke linked federated identities while keeping
   passkeys) and alias `--credentials` / `--all-factors`? **Recommendation:**
   have `--passkeys` remove both `passkeys` and `user_identities` (preserving
   one-command offboarding) and add an optional `--identities` flag for
   removing federated links alone.
