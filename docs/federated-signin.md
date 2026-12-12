# Federated sign-in for people (Google, GitHub, and generic OIDC)

Status: **design only — nothing in this document is implemented yet.** Hub task
#3007. Passkeys (`crates/ua-server/src/login.rs`) remain the anchor credential;
federated sign-in adds an optional OAuth 2.0 / OIDC relying-party flow that
resolves an upstream identity to an existing hub person (`users.id`) and opens
the same generation-fenced Control Center cookie session.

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
| `GET /login/oauth/{provider}/start` | Public | Begin a sign-in flow for `provider` (`google`, `github`, or `generic`). Accepts optional `next` (validated via `safe_next`, `crates/ua-server/src/login.rs:622-639`) and optional `org` hint. Mints PKCE + single-use server-side `state` (+ OIDC `nonce`) and redirects to the upstream authorization endpoint. |
| `GET /login/oauth/{provider}/callback` | Public | Consume `state`, exchange the authorization code via `ua_ingress::Outbound`, verify the upstream identity and verified primary email, resolve `user_identities`, and open a generation-fenced `ua_session` cookie (or complete an authenticated link ceremony). |
| `POST /login/oauth/{provider}/link/start` | Session + CSRF | Initiate linking an upstream identity to the currently signed-in `UiSession` (`session_from_headers` + `csrf_matches`, matching `crates/ua-server/src/login.rs:1074-1080`). |
| `POST /login/identities/{id}/unlink` | Session + CSRF | Remove a linked `user_identities` row owned by the signed-in person (re-checked via `session_in_tx`, `crates/ua-server/src/login.rs:337-346`). Refuses removing a person's last usable sign-in credential unless another passkey or linked identity remains (or an operator runs `ua login-revoke`). |
| `GET /login/identities` | Session | Manage linked federated identities alongside passkeys (sibling to `GET /login/passkeys`, `crates/ua-server/src/login.rs:1514-1550`). |

**Off by default (Principle 11, `docs/design-principles.md:47-50`).** When
`[auth.oauth]` is unset or `enabled = false`:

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
(`crates/ua-core/src/config.rs:221-224`), the same origin WebAuthn uses for its
relying-party id (`crates/ua-server/src/login.rs:702-712`):

```text
{public_url}/login/oauth/google/callback
{public_url}/login/oauth/github/callback
{public_url}/login/oauth/generic/callback
```

| Provider | Protocol | Requested scopes | Stable subject (`subject`) | Email source |
|---|---|---|---|---|
| `google` | OIDC Authorization Code + PKCE (S256) | `openid`, `email`, `profile` | Verified `id_token` `sub` claim | Verified `id_token` `email` with `email_verified === true` |
| `github` | OAuth 2.0 Authorization Code + PKCE (S256) | `read:user`, `user:email` | `GET /user` numeric `id` formatted as decimal string (never mutable `login`) | `GET /user/emails` entry with `primary == true && verified == true` (never `/user.email`) |
| `generic` | OIDC Authorization Code + PKCE (S256) | `openid`, `email`, `profile` (minimum; no write scopes) | Verified `id_token` `sub` claim | Verified `id_token` `email` with `email_verified === true` (or OIDC `userinfo_endpoint` only if configured, still requiring `email_verified === true`) |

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
humans).

Federated sign-in (`#3007`) is the opposite role: the hub acts as an
**OAuth 2.0 / OIDC relying party (client)** solely to authenticate a human into
a Control Center browser session (`ua_session`). Federated sign-in never
authenticates `/mcp` directly, never issues `uao_` / `uar_` / `uas_` tokens,
and never shares tables or state tokens with `oauth_requests` / `oauth_codes` /
`oauth_grants`.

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

An upstream `(provider, subject)` pair is linked to a `users.id` **only** via
one of three explicit mechanisms:

1. **Authenticated self-link:** an already-signed-in Control Center session
   starts a link ceremony (`POST /login/oauth/{provider}/link/start`,
   CSRF-protected), binding `link_user_id = sess.user_id` and
   `link_session_hash = sess.id_hash` in `oauth_login_states`. On callback, the
   committing write transaction re-checks `session_in_tx`
   (`crates/ua-server/src/login.rs:337-346`) before inserting into
   `user_identities`, mirroring `commit_passkey_registration`
   (`crates/ua-server/src/login.rs:1178-1199`).
2. **Explicit admin approval:** a hub owner or authorized org administrator
   explicitly approves binding a `(provider, subject)` to a target `users.id`
   through the governed approval / people-administration path.
3. **Explicit operator-configured verified-domain policy rule:** off by default;
   only active when the operator explicitly configures
   `[[auth.oauth.verified_domain_rules]]` naming the provider, exact lowercase
   email domain, and target enrolment/binding policy. Even when configured, a
   domain rule never silently overwrites or adopts an existing user's binding
   and never grants hub-owner (`ActorKind::Human`) authority.

### 2.2 Fail-closed unknown identity and `owner_only` bootstrap

When a verified `(provider, subject)` matches no row in `user_identities` (and
no active authenticated self-link ceremony or explicit verified-domain rule
applies):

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
  default. Intended strictly for single-operator installs bootstrapping their
  first owner without `ua login-link`. Inside a single serialized write
  transaction, it fires **only** when all of the following hold:
  1. `orgs` contains only `default` (strictly single-organization, matching
     `ua_store::org::org_counts`, `crates/ua-server/src/auth.rs:394-410`).
  2. Zero `org_owner` memberships exist in `default`
     (`ua_store::people::active_owner_count(tx, DEFAULT_ORG) == 0`,
     `crates/ua-store/src/people.rs:590-597`) and `users` is empty (no prior
     bootstrapped or suspended owner exists).
  3. The upstream provider returned a verified primary email.

  Once any owner exists, `owner_only` becomes a permanent no-op: every
  subsequent unknown identity fails closed with zero DB writes and the neutral
  "ask your administrator" page.

### 2.3 PKCE (S256), server-side single-use `state`, and OIDC `nonce` + JWKS

Every provider enforces cryptographic request binding and replay resistance:

1. **Server-side single-use `state` (all providers):**
   - `start` generates 32 random bytes (`random_token`,
     `crates/ua-server/src/oauth/mod.rs:153-157`) and stores only its SHA-256
     digest (`state_hash = digest(&state)`) in `oauth_login_states` with a
     300-second TTL (`CEREMONY_TTL_SECS`, `crates/ua-server/src/login.rs:88`).
   - `start` also sets a short-lived `HttpOnly; SameSite=Lax; Path=/login/oauth`
     (`Secure` when `ui_cookie_secure` is on) encrypted binding cookie via
     `PrivateCookieJar` whose SHA-256 digest (`browser_binding_hash`) is stored
     on the `oauth_login_states` row. This prevents login CSRF while **never**
     relying on stateless cookies for single-use enforcement.
   - `callback` atomically consumes the state inside a write transaction before
     exchanging any authorization code:
     ```sql
     UPDATE oauth_login_states
     SET consumed_at = ?1
     WHERE state_hash = ?2
       AND provider = ?3
       AND browser_binding_hash = ?4
       AND consumed_at IS NULL
       AND expires_at > ?1
     ```
     If `rows_affected != 1` (missing, wrong provider, wrong browser cookie,
     expired, or replayed), the callback fails closed immediately with `400`
     and makes **zero** outbound HTTP calls.
2. **PKCE S256 (all providers):**
   - `start` generates a 32-byte random `code_verifier` (43 base64url chars),
     sends `code_challenge = BASE64URL(SHA256(code_verifier))` and
     `code_challenge_method=S256`, and stores `code_verifier` encrypted at rest
     (`pkce_verifier_enc`) in `oauth_login_states` using an AEAD key derived
     from the hub's `ui_keys` master key (`crates/ua-server/src/login.rs:207-229`)
     with `(state_hash, provider)` as associated data.
   - `callback` decrypts `pkce_verifier_enc` and sends `code_verifier` in the
     token-exchange `POST` body for `google`, `github`, and `generic`.
3. **OIDC `nonce` + JWKS verification (`google` and `generic`):**
   - `start` generates a 32-byte random `nonce`, sends it in the authorization
     URL, and stores its SHA-256 digest (or constant-time value) in
     `oauth_login_states.nonce`.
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
     - `nonce` constant-time equal (`subtle::ConstantTimeEq`) to the consumed
       `oauth_login_states.nonce`.
     - Non-empty `sub` claim.
     - Non-empty `email` claim and boolean `email_verified === true` (refuse
       missing, `false`, or non-boolean values).

### 2.4 GitHub email verification invariant

GitHub's `/user` profile endpoint may return `email: null` or an unverified
public profile address. The hub **must never trust `/user.email`**:

1. Exchange the authorization code (with `code_verifier` and `client_secret`)
   at `https://github.com/login/oauth/access_token` (`Accept: application/json`).
2. Fetch `GET https://api.github.com/user` (with `Authorization: Bearer <token>`
   sent via `Request::secret_header`, `crates/ua-ingress/src/outbound.rs:458-463`)
   to read the immutable integer `id` (`subject = id.to_string()`). Ignore the
   `/user.email` field completely.
3. Always fetch `GET https://api.github.com/user/emails` and select the single
   entry with `primary == true && verified == true`.
4. If no entry has `primary == true && verified == true` (empty list, unverified
   primary, or only verified secondary emails), **refuse sign-in** and write
   nothing.
5. Drop/zeroize the GitHub `access_token` immediately after the callback
   finishes; never persist provider access or refresh tokens in SQLite, cookies,
   logs, or ledger events.

### 2.5 Org-scoped sign-in ledger events (matching #2965)

Federated sign-in follows the exact org-scoping and ledger-DoS rules established
in `#2965` (`crates/ua-server/src/login.rs:446-486`, `docs/auth.md:584-598`):

| Event channel | Attributed `org_id` | When appended | Payload (no secrets/tokens) |
|---|---|---|---|
| `agent.ui.login` | `m.org_id` (resolved session's org) | Successful federated sign-in inside `commit_federated_login` | `method` (`"oauth:google"`, `"oauth:github"`, `"oauth:generic"`), `provider`, `identity`, `user_id`, `org_id` |
| `agent.ui.login_failed` | Target membership's `org_id` | **Only** after cryptographic upstream verification matched a known `user_identities` row and a bounded post-identity check failed (e.g., `membership_ineligible`, `user_suspended`, `identity_revoked`). Never on unverified assertions, bad/replayed `state`, missing/unverified email, or unknown `(provider, subject)` | `method`, `provider`, `reason`, `user_id`, `org_id`, optional `identity` |
| `agent.ui.identity_linked` | `sess.org_id` (matching `agent.ui.passkey_registered`, `crates/ua-server/src/login.rs:1191-1197`) | Authenticated self-link committed via `commit_identity_link` | `provider`, `identity_id`, `identity`, `user_id`, `org_id` |
| `agent.ui.identity_unlinked` | `sess.org_id` | Authenticated unlink committed | `provider`, `identity_id`, `identity`, `user_id`, `org_id` |
| `agent.ui.credentials_revoked` | `DEFAULT_ORG` (hub-global, `crates/ua-server/src/login.rs:589-606`) | `ua login-revoke` | Existing counts plus `identities`, `oauth_login_states`, and `session_generation` |

Tenant admins auditing their organization's ledger see their own members'
federated sign-ins and identity links without seeing other organizations or
hub-global transitions, and unauthenticated callers can never append rows to any
tenant's hash-chained ledger.

### 2.6 Full revocation (`ua login-revoke`) and commit-time fencing

Today, `ua login-revoke <who> [--passkeys] [--oauth-grants]`
(`crates/ua-cli/src/main.rs:92-103, 864-883`) calls `revoke_person`
(`crates/ua-server/src/login.rs:559-610`) → `ua_store::people::revoke_user_credentials`
(`crates/ua-store/src/people.rs:308-334`), which revokes `ui_sessions`, expires
`login_links`, deletes `webauthn_states`, and (with `--passkeys`) deletes
`passkeys`.

With `#3007`, `revoke_user_credentials` is extended in the same atomic write
transaction to:

1. **Always** delete pending `oauth_login_states` rows where
   `link_user_id = user_id` (alongside `webauthn_states`), so an in-flight link
   cannot commit after revocation.
2. **Always** increment the user's monotonic `session_generation` in
   `user_session_generations` (below), and embed/validate it alongside
   `member_generation` (`crates/ua-store/src/people.rs:101-108`) in
   `live_session` (`crates/ua-server/src/login.rs:287-313`), providing a
   monotonic revocation fence across every membership of that user even when
   membership names did not change.
3. **Alongside `--passkeys`** (and optionally selectable via `--identities` for
   targeted unlink), delete every `user_identities` row for `user_id` so
   offboarding a person's reusable sign-in credentials stays one command
   (`ua login-revoke <who> --passkeys [--oauth-grants]`).
   - Note: `ua_org::members::suspend_user` (`crates/ua-org/src/members.rs:425-462`)
     calls `revoke_user_credentials(tx, user_id, false)` so suspension ends live
     sessions and pending states without deleting passkeys or `user_identities`,
     while `signs_in` (`crates/ua-org/src/people.rs:161-167`) blocks sign-in for
     any suspended user.
4. **Commit-time fencing (`Fenced`, `crates/ua-server/src/login.rs:315-346`):**
   - `commit_federated_login` re-reads `user_identities` by `(provider, subject)`
     and `ua_tools::people::login_member` inside the write transaction that
     opens the session, so a concurrent `ua login-revoke --passkeys` either
     commits before it (`Fenced::SourceGone`) or after it (revoking the newly
     opened session and bumping `session_generation`).
   - `commit_identity_link` re-reads `session_in_tx` (`crates/ua-server/src/login.rs:337-346`)
     inside the write transaction that inserts into `user_identities`, matching
     `commit_passkey_registration` (`crates/ua-server/src/login.rs:1178-1199`).

### 2.7 Outbound HTTP exclusively through `ua-ingress`

`crates/ua-ingress/tests/ingress_guard.rs` enforces a workspace-wide ratchet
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
| `OAUTH_GOOGLE` | `"auth.oauth.google"` | `HttpsOnly` | `Exactly(&["accounts.google.com", "oauth2.googleapis.com", "www.googleapis.com"])` | `Public` | `0` | `256 KiB` | `5s / 10s / 15s` |
| `OAUTH_GITHUB` | `"auth.oauth.github"` | `HttpsOnly` | `Exactly(&["github.com", "api.github.com"])` | `Public` | `0` | `256 KiB` | `5s / 10s / 15s` |
| `OAUTH_OIDC_GENERIC` | `"auth.oauth.oidc_generic"` | `HttpsOnly` | `Any` | `GlobalUnicastOnly` | `0` | `256 KiB` | `5s / 10s / 15s` |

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
  (`crates/ua-ingress/tests/ingress_guard.rs:611-637`) stays unchanged.
- In integration tests, loopback mock IdPs use `Policy::loopback_test_hook()`
  (`crates/ua-ingress/src/policy.rs:486-494`) behind a `#[serde(skip)]` test
  hook on `Config` (never reachable from TOML or env).

---

## 3. Additive schema part and multi-membership flow

### 3.1 Schema part: `people.v1.federated_identities`

Per Principle 7 (`docs/design-principles.md:35-37`), released schema parts
(`organization.v2.people`, `ui_auth.v1`, `organization.v2.tools.ui_auth`) are
checksum-locked and never edited. `#3007` adds one additive schema part,
`people.v1.federated_identities`, registered in `crates/ua-tools/src/lib.rs`
after `organization.v2.people` and `organization.v2.tools.ui_auth` (lines
`348-352`):

```sql
CREATE TABLE user_identities (
    id             TEXT PRIMARY KEY NOT NULL,
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider       TEXT NOT NULL CHECK (provider IN ('google', 'github', 'generic')),
    subject        TEXT NOT NULL CHECK (length(trim(subject)) > 0),
    email          TEXT NOT NULL CHECK (length(trim(email)) > 0),
    email_verified INTEGER NOT NULL CHECK (email_verified = 1),
    created_at     TEXT NOT NULL,
    last_used_at   TEXT,
    UNIQUE (provider, subject)
);
CREATE INDEX idx_user_identities_user ON user_identities (user_id);

CREATE TRIGGER user_identities_user_id_immutable
BEFORE UPDATE OF user_id ON user_identities
WHEN NEW.user_id IS NOT OLD.user_id
BEGIN SELECT RAISE(ABORT, 'a linked identity''s user_id cannot change'); END;

CREATE TRIGGER user_identities_replace_refused
BEFORE INSERT ON user_identities
WHEN EXISTS (
    SELECT 1 FROM user_identities ui
    WHERE ui.id = NEW.id
       OR ui.rowid = NEW.rowid
       OR (ui.provider = NEW.provider AND ui.subject = NEW.subject)
)
BEGIN SELECT RAISE(ABORT, 'a federated identity already holds this id or (provider, subject)'); END;

CREATE TABLE oauth_login_states (
    state_hash           TEXT PRIMARY KEY NOT NULL,
    provider             TEXT NOT NULL CHECK (provider IN ('google', 'github', 'generic')),
    pkce_verifier_enc    TEXT NOT NULL,
    nonce                TEXT,
    browser_binding_hash TEXT NOT NULL,
    link_user_id         TEXT REFERENCES users(id) ON DELETE CASCADE,
    link_session_hash    TEXT,
    target_org_id        TEXT,
    redirect_to          TEXT NOT NULL,
    expires_at           TEXT NOT NULL,
    consumed_at          TEXT
);
CREATE INDEX idx_oauth_login_states_expires ON oauth_login_states (expires_at);
CREATE INDEX idx_oauth_login_states_link_user ON oauth_login_states (link_user_id);

CREATE TABLE user_session_generations (
    user_id    TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    updated_at TEXT NOT NULL
);
```

Design notes on the DDL and repo ratchets:

- **Primary key and uniqueness:** `UNIQUE(provider, subject)` guarantees one
  upstream subject binds to at most one `users.id`. `user_identities_user_id_immutable`
  and `user_identities_replace_refused` mirror `passkeys_user_id_immutable`
  (`crates/ua-tools/src/families/tokens.rs:233-235`) and `users_replace_refused`
  (`crates/ua-org/src/schema.rs:147-149`), preventing silent reassignment via
  `UPDATE` or `INSERT OR REPLACE`.
- **Verified email enforced at the schema boundary:** `CHECK (email_verified = 1)`
  makes it impossible for any write path to persist an unverified email in
  `user_identities`.
- **`ON DELETE CASCADE`:** included defensively on `user_id` and `link_user_id`;
  in normal operation `users_no_delete` (`crates/ua-org/src/schema.rs:145-146`)
  prevents deleting `users` rows, while `user_identities` rows are explicitly
  deleted on unlink and `ua login-revoke --passkeys`.
- **Encrypted PKCE verifier:** `pkce_verifier_enc` stores the AEAD-encrypted
  `code_verifier` (never plaintext in SQLite), because RFC 7636 requires sending
  the raw `code_verifier` at token exchange. `state_hash` and
  `browser_binding_hash` store SHA-256 digests only.
- **No ingress delivery-table collision:** table and column names avoid every
  `DELIVERY_NAME_MARKS` and `DELIVERY_COLUMNS` token in
  `crates/ua-ingress/tests/ingress_guard.rs:102, 112`.
- **Required ratchet updates in S1:**
  1. Append `people.v1.federated_identities` to
     `crates/ua-tools/tests/fixtures/schema_part_names.txt` (enforced by
     `crates/ua-tools/tests/schema_part_names.rs:18-42`).
  2. Classify `user_identities`, `oauth_login_states`, and
     `user_session_generations` under `GLOBAL_IDENTITY` in
     `crates/ua-tools/tests/org_classification.rs:235-251` (alongside `users`,
     `passkeys`, `webauthn_states`, `login_links`, and `ui_sessions`: a person
     is global, and the membership / `ui_sessions.org_id` carries the
     organization).
  3. Update `crates/ua-tools/tests/common/old_store.rs:38-42` so
     `crates/ua-tools/tests/people_schema.rs:95-119` stays aligned with the
     parts registered after the no-move guard sweep.

### 3.2 Multi-membership resolution and `/login/switch` reuse

Once `/login/oauth/{provider}/callback` resolves `(provider, subject)` to a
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
4. **> 1 eligible memberships (and no valid `target_org_id` hint):** open the
   initial session on the user's deterministic default membership (`default` if
   eligible, else first by `org_id`), append `agent.ui.login` in that `m.org_id`,
   set `ua_session`, and redirect to the Control Center org-picker view (backed
   by `GET /api/session`, `crates/ua-server/src/login.rs:1426-1456`) whose form
   posts directly to the **exact existing `POST /login/switch`** endpoint
   (`crates/ua-server/src/login.rs:1348-1421`). Switching organization revokes
   the initial session, mints a fresh session id + CSRF token in the chosen org,
   and records `agent.ui.org_switched` (`DEFAULT_ORG`) + `agent.ui.login`
   (`method: "switch"`, target org) with zero new switch mechanism (Principle 3).

---

## 4. Configuration and secrets hygiene

### 4.1 `[auth.oauth]` configuration schema

Follows the `MemoryConfig` pattern in `crates/ua-core/src/config.rs:575-605, 1189-1244`:
sub-tables with `#[serde(default, deny_unknown_fields)]`, off by default, and
**env-only client secrets**.

```toml
# config.toml — all settings optional; entire feature is off by default.
[auth.oauth]
enabled = false
auto_create = "off" # "off" (default) | "owner_only"

[auth.oauth.google]
enabled = false
client_id = "1234567890-example.apps.googleusercontent.com"
# client_secret is FORBIDDEN in config.toml (deny_unknown_fields).
# Supply via environment variable: UA_OAUTH_GOOGLE_CLIENT_SECRET

[auth.oauth.github]
enabled = false
client_id = "Ov23liEXAMPLE0000000"
# Supply via environment variable: UA_OAUTH_GITHUB_CLIENT_SECRET

[auth.oauth.generic]
enabled = false
display_name = "Corp SSO"
issuer_url = "https://idp.example.com/realms/main"
client_id = "ua-hub"
# Supply via environment variable: UA_OAUTH_GENERIC_CLIENT_SECRET

# Optional explicit verified-domain policy rules (empty by default):
# [[auth.oauth.verified_domain_rules]]
# provider = "google"
# domain = "example.com"
# org_id = "default"
# role = "member"
```

Strict config invariants:

- **Env-only secrets (`SecretString`):** client secrets are read exclusively
  from `UA_OAUTH_GOOGLE_CLIENT_SECRET`, `UA_OAUTH_GITHUB_CLIENT_SECRET`, and
  `UA_OAUTH_GENERIC_CLIENT_SECRET` via `secret_from`
  (`crates/ua-core/src/config.rs:1189-1205`), with `#[serde(skip)]` test-only
  overrides matching `embed_api_key_value` (`line 217`) and
  `slack_app_token_value` (`line 398`). Putting `client_secret` in `config.toml`
  is rejected at load by `#[serde(deny_unknown_fields)]`.
- **Never printed by `ua config`:** `Cmd::Config`
  (`crates/ua-cli/src/main.rs:591-594`) serializes `Config` with
  `serde_json::to_string_pretty(&cfg)`; because secrets are not serializable
  fields on `[auth.oauth.*]`, `ua config` prints only non-secret fields
  (`enabled`, `client_id`, `display_name`, `issuer_url`, `auto_create`).
- **Startup validation (`Config::validate`):**
  - Unknown `auto_create` value (anything other than `"off"` or `"owner_only"`)
    fails config load.
  - Enabled `generic` provider requires a canonical `https://` `issuer_url`
    with no query, fragment, or userinfo credentials.
  - Enabled provider with empty `client_id` or missing env secret causes
    `ua serve` to refuse that provider (or fail closed at startup) and flags
    `MISCONFIGURED` in doctor checks.
  - Non-loopback plain `http://` `public_url` with `[auth.oauth].enabled = true`
    extends `insecure_origin_warning` (`crates/ua-server/src/login.rs:678-700`)
    and fails `ua doctor` origin checks.

### 4.2 `ua doctor` and `system_doctor` reporting

- **`ua doctor`** (`crates/ua-cli/src/ops/doctor.rs:871-960`): adds a read-only
  `federated_signin` check:
  - `Pass`: disabled/unconfigured, or every enabled provider has `client_id`,
    non-empty env secret, valid `https://` `issuer_url` (for `generic`), and a
    secure `public_url` (HTTPS or loopback).
  - `Fail`: enabled provider missing its env secret, invalid `issuer_url`,
    `auto_create = "owner_only"` on a multi-org database, or non-loopback plain
    `http://` `public_url`.
  - Never prints secret values, env var contents, or full tokens.
- **`system_doctor`** (`crates/ua-tools/src/families/observability.rs:2208-2326`):
  adds a `federated_signin` check wrapped in `hub_resource_check`
  (`crates/ua-tools/src/families/observability.rs:1315-1320`):
  - **Default organization (`hub_reader == true`):** reports `DORMANT` (off),
    `LIVE` (listing enabled provider names only, e.g. `google, github`), or
    `MISCONFIGURED` (missing env secret or invalid URL) with **zero** network
    calls inside `system_doctor` and **zero** secret values or private URLs in
    the detail string.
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
| A1 | Unconfigured / `[auth.oauth].enabled = false` | `GET /login` HTML is byte-identical to pre-`#3007`; `/login/oauth/{google,github,generic}/{start,callback}` return `404`; zero outbound clients constructed. |
| A2 | Verified email vs. unverified email (OIDC `google`/`generic`) | `email_verified: true` with linked `(provider, subject)` signs in and opens `ua_session`; `email_verified: false` or omitted is refused (`403`), opens no session, writes no ledger event. |
| A3 | GitHub `/user.email` ignored in favor of `/user/emails` | Mock GitHub returning verified-looking `/user.email` but unverified or empty `/user/emails` is refused; `/user/emails` with `primary: true, verified: true` succeeds; `/user/emails` with only `primary: false, verified: true` is refused. |
| A4 | Provider returning no email | Refused on all three providers; zero DB rows written, zero ledger events appended. |
| A5 | Email matching an existing person does **not** auto-link | Upstream verified email matches an existing user's org-local label or another user's linked identity email, with an unknown `(provider, subject)`: refused with neutral "ask your administrator" page, zero DB rows written, existing user untouched. |
| A6 | Unknown `(provider, subject)` fail-closed | Default `auto_create = "off"`: zero rows written (`users`, `org_memberships`, `user_identities`, `ui_sessions`, `event_log`) and neutral "ask your administrator" page rendered. |
| A7 | `auto_create = "owner_only"` bootstrap & latch | Creates first owner on empty single-org hub; second unknown identity after owner exists fails closed with zero DB writes; refused on multi-org hub. |
| A8 | `state` missing, expired, wrong provider, wrong browser cookie, or replayed | Refused immediately (`400`) before token exchange; replaying a previously consumed `state` fails closed even under concurrent callbacks. |
| A9 | OIDC `nonce`, `iss`, `aud`, `exp`, `alg: none` / bad signature | Every invalid `id_token` is refused; zero sessions opened, zero ledger events appended. |
| A10 | Authenticated self-link & `Fenced` revocation race | Signed-in user links identity via CSRF-protected flow; concurrent `ua login-revoke` committing before callback yields `Fenced::SourceGone` and writes no `user_identities` row. |
| A11 | Multi-membership `/login/switch` unchanged | User with memberships in `org-a` and `org-b` signs in via federated provider, sees both memberships on `GET /api/session`, and switches via `POST /login/switch` (session id and CSRF token rotate; `agent.ui.org_switched` in `DEFAULT_ORG` and `agent.ui.login` in target org). |
| A12 | Org-scoped ledger attribution (`#2965` parity) | Non-default org federated sign-in writes `agent.ui.login` in that org only (absent from `DEFAULT_ORG`); unverified callbacks append zero rows to `event_log`. |
| A13 | `ua login-revoke` full revocation | `ua login-revoke <who> --passkeys` revokes `ui_sessions`, bumps `user_session_generations`, deletes pending `oauth_login_states` and `user_identities` alongside `passkeys`; previously linked federated identity can no longer sign in. |
| A14 | `ua-ingress` SSRF & ratchet enforcement | `generic` discovery/token/JWKS pointing to `127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `addr::is_cloud_metadata` addresses, `http://`, or returning a `302` redirect is refused by `Outbound`; `ingress_guard` stays green. |
| A15 | Secrets hygiene (`config.toml`, `ua config`, `ua doctor`, `system_doctor`) | `client_secret` in `config.toml` fails load (`deny_unknown_fields`); `ua config`, `ua doctor`, and `system_doctor` never leak secrets; non-default org calling `system_doctor` receives neutral `DORMANT` line without `issuer_url`. |

### 5.2 Delivery slices (S0–S3)

| Slice | Scope | Key files |
|---|---|---|
| **S0 (this PR)** | Design document and changelog fragment. No runtime or schema changes. | `docs/federated-signin.md`, `changelog.d/3007.md` |
| **S1** | Additive schema part `people.v1.federated_identities` (`user_identities`, `oauth_login_states`, `user_session_generations`), store helpers in `ua-store/src/people.rs`, `ua login-revoke` integration + session-generation fencing, ratchet updates (`schema_part_names.txt`, `org_classification.rs`, `old_store.rs`), schema & revocation tests. | `crates/ua-store/`, `crates/ua-tools/`, `crates/ua-server/src/login.rs`, `crates/ua-cli/src/main.rs` |
| **S2** | `[auth.oauth]` config (`ua-core`), `OAUTH_GOOGLE` / `OAUTH_GITHUB` / `OAUTH_OIDC_GENERIC` policies (`ua-ingress`), OIDC discovery + JWKS verifier + GitHub `/user/emails` client over `Outbound`, `/login/oauth/*` and `/login/identities` routes, org-scoped ledger events, full acceptance matrix A1–A15. | `crates/ua-core/src/config.rs`, `crates/ua-ingress/src/policy.rs`, `crates/ua-server/src/login/` |
| **S3** | `ua doctor` & `system_doctor` checks, `insecure_origin_warning` integration, operator setup documentation in `docs/auth.md` and `docs/operations.md`. | `crates/ua-cli/src/ops/doctor.rs`, `crates/ua-tools/src/families/observability.rs`, `docs/auth.md`, `docs/operations.md` |

---

## 6. Open decisions for maintainer

1. **`auto_create = "owner_only"` and hub-owner authority (`is_hub_owner`):**
   Today `is_hub_owner` (`crates/ua-org/src/people.rs:102-114`) requires
   `users.bootstrap = 1`, an `org_bootstrap` tombstone, AND the label or
   `user_id` listed in `human_identities`. Should `owner_only` create a normal
   `org_owner` membership (`bootstrap = 0`, requiring the operator to add the
   minted `user_id` to `human_identities` for hub-owner authority), or should
   it write a one-time bootstrap user (`bootstrap = 1`) when `human_identities`
   is empty? **Recommendation:** create `bootstrap = 0` `org_owner` in `default`
   and print/log the minted `user_id` so hub-owner authority stays strictly
   config-declared, unless the maintainer explicitly wants zero-config first-run
   hub ownership.
2. **Self-hosted private-network OIDC IdP (`Addresses::OperatorConfigured`):**
   S2 defaults `OAUTH_OIDC_GENERIC` to `Addresses::GlobalUnicastOnly` (strict,
   blocks RFC 1918 and loopback). If self-hosted operators run Keycloak/Dex on
   a private LAN, should S2 or a follow-up add an opt-in pinned relaxed policy
   (in `policy::RELAXED` + `EXCEPTION_POLICIES` in
   `crates/ua-ingress/tests/ingress_guard.rs:537-543`, still blocking cloud
   metadata and redirects), or keep `GlobalUnicastOnly` until requested?
   **Recommendation:** keep `GlobalUnicastOnly` in S2 and add the pinned
   private-network opt-in only when a self-host deployment requires it.
3. **Verified-domain policy rule scope in S2 vs. follow-up:**
   Should `[[auth.oauth.verified_domain_rules]]` ship in S2 (provisioning new
   members into a named org/role for matching verified domains without ever
   auto-linking existing users) or defer to a post-S2 slice after authenticated
   self-link and admin approval are proven? **Recommendation:** ship
   authenticated self-link + fail-closed unknown identity (+ optional
   `owner_only`) in S2, and land `verified_domain_rules` only once its exact
   org-enrolment interaction with M3 membership administration is finalized.
4. **Multi-membership initial landing UX:**
   When a user with > 1 active memberships signs in without `?org=...`, this
   design opens a session on their deterministic initial membership (`default`
   if eligible, else lowest `org_id`) and directs them to an org-picker backed
   by `POST /login/switch`. Alternatively, the hub could hold a short-lived
   pre-session picker token and open no `ui_sessions` row until the user clicks
   an org. **Recommendation:** reuse `POST /login/switch` directly (zero new
   pre-session token surface; Principle 3), noting that an org-picker view
   appears immediately on multi-org accounts.
5. **CLI flag ergonomics for `ua login-revoke`:**
   `ua login-revoke <who> --passkeys` removes both `passkeys` and
   `user_identities` so offboarding stays one command. Should we also add
   `--identities` (to revoke linked federated identities while keeping
   passkeys) and alias `--credentials` / `--all-factors`? **Recommendation:**
   have `--passkeys` remove both `passkeys` and `user_identities` (preserving
   one-command offboarding) and add an optional `--identities` flag for
   removing federated links alone.
