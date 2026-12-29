# MCP `2026-07-28` Dual-Mode Architecture & Slice Plan (`ua-rust`)

> **Status.** Design proposal for architecture review (task `#3317`).
> **Baseline commit.** `e8fa27ad` (`ua-rust` `main`).
> **Scope.** Add full, governed MCP `2026-07-28` support in dual mode while continuing to accept legacy sessionful (`2025-06-18` / `2025-11-25`, `Mcp-Session-Id`) clients; upgrade `rmcp` from `=3.11.0` to `=3.12.x`; and emit pinned OpenTelemetry GenAI MCP semantic convention span attributes behind the optional `otel` feature.

---

## 1. Non-Negotiable Constraints

Every design choice and PR slice below enforces five standing constraints:

1. **Per-request/per-session protocol negotiation; `Mcp-Session-Id` stays accepted.** Legacy sessionful clients (`2025-06-18`, `2025-11-25`) remain first-class until every supported MCP client harness confirms `2026-07-28` compatibility.
2. **Sessionless handles are opt-in by protocol version, not the default.** Clients negotiating `< 2026-07-28` keep `Mcp-Session-Id` unchanged; `2026-07-28` sessionless context handles activate only on `2026-07-28` requests behind an explicit config flag until dual-mode verification passes.
3. **Dual-mode test parity before any cutover.** Both `2025-06-18` (sessionful) and `2026-07-28` (sessionless) paths must pass full security, ownership, approval, and observability tests before any default flips.
4. **Approvals as MRTR `input_required` are strictly a transport for the existing gate — never a second approval path.** Exact-action canonical payload binding (`payload_sha256`), one-shot pass consumption (`approved -> consumed`), independent human resolution via `approval_resolve`, and org/principal isolation remain the sole authority in `ua-tools::approvals`.
5. **High-risk boundary discipline.** Changes touching auth, session ownership, approval transport, or ledger events require dedicated architecture/security review plus explicit maintainer approval where authority, approvals, or ledger semantics change.

---

## 2. Current-State Inventory (`e8fa27ad`)

### 2.1 Crate Pins & Feature Gates

| Location | Current State | Notes |
|---|---|---|
| `Cargo.toml:65-67` | `rmcp = { version = "=3.11.0", default-features = false }` | Exact workspace pin shared by `ua-server` and `ua-tools`. |
| `crates/ua-server/Cargo.toml:24,67` | `mcp-server = ["dep:rmcp", "dep:async-trait", "ua-tools/mcp-server"]`; `rmcp` features: `default-features = true`, `["server", "transport-io", "transport-streamable-http-server", "transport-streamable-http-server-session"]` | Does **not** yet enable `request-state` or `elicitation`. |
| `crates/ua-tools/Cargo.toml:39,127-131,144` | `mcp-gateway = ["dep:rmcp"]`; client features: `["client", "transport-async-rw", "transport-streamable-http-client-reqwest"]` (`default-features = false`); dev-dep enables server transports | `ua-ingress` egress ratchet (`crates/ua-ingress/tests/it/ingress_guard.rs:605,623,894-903`) asserts `rmcp` HTTP client features never leak outside `ua-tools`. |
| `crates/ua-server/Cargo.toml:14,39-45` | `otel = ["ua-tools/otel", "dep:opentelemetry", "dep:opentelemetry_sdk", "dep:opentelemetry-http", "dep:opentelemetry-otlp", "dep:tracing-opentelemetry", "dep:tracing-subscriber", "dep:async-trait", "dep:opentelemetry-proto", "dep:prost"]` (`opentelemetry* = 0.33`, `tracing-opentelemetry = 0.34`) | Off by default; wired from `crates/ua-cli/Cargo.toml:15` and `crates/ua-tools/Cargo.toml:11`. |
| `crates/ua-cli/src/main.rs:298,331` | `CAPPED_TARGETS = ["rmcp", "tungstenite", "tokio_tungstenite"]` | Drops `rmcp` logs below `INFO` regardless of `UA_LOG` so raw MCP bodies never log. |

### 2.2 Hub MCP Server & Session Management

| Location | Current State | Gap vs. `2026-07-28` Dual Mode |
|---|---|---|
| `crates/ua-server/src/mcp.rs:163-295` | `UaMcp` implements `ServerHandler` manually (`list_tools`, `call_tool`, `list_resources`, `list_resource_templates`, `read_resource`, `list_prompts`, `get_prompt`). Routes every call through `UaMcp::invoke` -> `self.state.calls.spawn(...)` -> `Registry::call`. | Does **not** override `supported_protocol_versions()`, `discover()`, `get_task()`, `update_task()`, or `cancel_task()`. Because `rmcp 3.11.0` defaults `supported_protocol_versions()` to `ProtocolVersion::KNOWN_VERSIONS`, `UaMcp` silently advertises `2026-07-28` before hub-side controls are wired. |
| `crates/ua-server/src/mcp.rs:708-773` | `guard_mcp_session` middleware enforces `CallerOwner` match on any `Mcp-Session-Id` header (`GET`/`POST`/`DELETE`), fails closed with `400` on conflicting duplicate headers, `404` on unknown/foreign IDs, sets `VerifiedMcpSessionAnchor` (`cred:<id>` or `mcp:<sha256(sid)>`), and scopes `McpSessionRegistry`. | Unaware of `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method`/`Mcp-Name`, or sessionless context handles. A `2026-07-28` request without `Mcp-Session-Id` gets `session_anchor = None` (unless `uas_` credential) and `session_key = None` (breaking `profile_activate`/`profile_reset` and reusable passes). Does not reject cross-mode header mixing (`2026-07-28` + `Mcp-Session-Id`). |
| `crates/ua-server/src/mcp.rs:817-827` | `StreamableHttpServerConfig::default().with_allowed_hosts(hosts).with_legacy_session_mode(true).with_cancellation_token(ct)` + `LocalSessionManager` + `McpSessionRegistry` (`SessionStore`). | `rmcp 3.11.0`'s `is_legacy_request()` already routes `2026-07-28` requests statelessly (`crates/ua-server/tests/it/read_path.rs:205-235`, `crates/ua-server/tests/it/dispatch_run_credential.rs:155-185`), while `initialize` routes sessionfully. `stateless_protocol_metadata_required` is not configured. |
| `crates/ua-server/src/mcp_sessions.rs:64-137,224-390` | `CallerOwner::from_identity` hashes `(org_id, verified, auth_class, ActorKind, label, grant)` under `ua-mcp-owner-v1` for non-OAuth callers (and adds `oauth_grant_digest` under `ua-mcp-owner-v2` for OAuth callers, failing closed if `oauth_grant_id` is missing) + optional immutable `(principal_kind, principal_id)` into constant-time-compared SHA-256 digests; persists non-secret `InitializeRequestParams` to mode-`0600` `$UA_HOME/mcp_sessions.json` (max 4096 sessions, 4 MiB file cap, 8 KiB per-session cap, LRU worker eviction). | Solid ownership primitive — reuse `CallerOwner` directly for sessionless handles and MCP task ownership rather than inventing a second identity digest. |
| `crates/ua-server/src/auth.rs:692-697` | `session_key(headers)` reads `mcp-session-id`, else `x-ua-session` (truncated to 128 chars). Used by `caller_for` (`auth.rs:634-689`) -> `sessions::resolve_profile_for` (`crates/ua-tools/src/sessions.rs:206-255`). | `x-ua-session` is caller-chosen and unverified; `session_profiles` (`crates/ua-tools/src/sessions.rs:305-410`) refuses `profile_activate`/`profile_reset` when `session_key` is `None`. |
| `crates/ua-server/src/mcp.rs:246-260` | `UaMcp::provenance` reads `ctx.peer.peer_info()` (`clientInfo`) + `X-UA-Harness`, falling back to `auth::provenance_from_headers`. | In `2026-07-28` stateless mode, `io.modelcontextprotocol/clientInfo` in `_meta` is optional; fallback to `X-UA-Client` / `User-Agent` already exists and should be test-verified in stateless mode. |

### 2.3 OAuth 2.1 (CIMD & DCR)

| Location | Current State | Gap vs. `2026-07-28` Dual Mode |
|---|---|---|
| `crates/ua-server/src/oauth/mod.rs:4-25` | Already targets MCP authorization `2026-07-28`: RFC 9728 (`/.well-known/oauth-protected-resource[/mcp]`), RFC 8414 (`/.well-known/oauth-authorization-server`), PKCE `S256`, RFC 8707 resource indicators, RFC 9207 `iss`, token rotation with reuse revocation. | OAuth access tokens (`uao_`) bind to `AuthIdentity` (`auth_class = "oauth"`, `org_id = "default"`, verified `subject_id`) identically across sessionful and sessionless `/mcp` requests. |
| `crates/ua-server/src/oauth/cimd.rs:1-200`, `store.rs:134-150`, `metadata.rs:37-41` | Full SSRF-guarded Client ID Metadata Document resolver (`oauth.cimd` egress policy, `https` DNS-only, no port/query/fragment/dot-segments, 5 KiB cap, 5 s timeout, 4 max inflight, 1 h positive / 1 m negative cache, public-client `token_endpoint_auth_method == "none"`). Advertises `client_id_metadata_document_supported` and `registration_endpoint`. | `oauth_dcr_enabled` defaults `true` (`crates/ua-core/src/config.rs:1197`) and `oauth_cimd_enabled` defaults `false` (`config.rs:1200`). Dual-mode migration keeps DCR enabled while operators opt into CIMD (with optional `oauth_cimd_allow` host allowlist); `ua connect --check` already inspects both fields (`crates/ua-tools/src/connect_probe.rs:334-340`). |

### 2.4 Approvals & Gate Semantics

| Location | Current State | Key Invariants to Preserve |
|---|---|---|
| `crates/ua-tools/src/approvals.rs:180-220,545-780` | `canonical_payload(args)` + `payload_sha256(tool, args)`; `gate_via_with_options` precedence: (1) exact-args `denied` wins, (2) oldest live one-shot `approved` pass atomically transitions `approved -> consumed` and ledgers `agent.approval.consumed`, (3) optional `session`-scoped reusable pass (compiled opt-in set + org allowlist + live session/requester/approver re-checks), (4) reuse identical `pending` row or `park()` new row. | **Single authority.** Every gated call — whether `2025-06-18` or `2026-07-28` MRTR — must enter `Registry::call` -> `approvals::gate_via_with_options`. |
| `crates/ua-tools/src/approvals.rs:1360-1710` | `approval_resolve` enforces caller-is-resolver, verified human (in `default`) or configured org approver role (non-`default`), independent-approver anti-self-approval, and atomic status + ledger update (`agent.approval.resolved`). | No agent-facing MCP client response (`input_responses`) may ever invoke or bypass `approval_resolve`. |
| `crates/ua-tools/src/registry.rs:800-820,855-875` & `crates/ua-core/src/error.rs:25,121,148-152` | `GateOutcome::Pending { approval_id }` releases policy rate-limit reservation, fires async `notify_pending`, returns `UaError::ApprovalRequired { tool, approval_id }`, serializing as `{"ok":false,"error":"approval_required","message":...,"approval_id":<id>,"tool":<tool>,"status":"pending"}`. | `UaMcp::call_tool` (`crates/ua-server/src/mcp.rs:479-490`) currently wraps this in `CallToolResult::structured_error(e.to_json())`. |
| `crates/ua-store/src/approvals.rs:249-253,648-671` | `mcp_session_anchor(sid)` hashes `Mcp-Session-Id` as `mcp:<64-hex>`; `session_anchor_is_live` verifies `cred:<id>` against `session_credentials` in SQLite and `mcp:<64-hex>` by format (relying on `guard_mcp_session`). | Must add a `hdl:<64-hex>` SQLite-backed liveness check for sessionless context handles (stronger than `mcp:` because revocation is checked directly in SQLite). |

### 2.5 Probes, Gateway Client, Async Runs & Telemetry

| Location | Current State | Gap |
|---|---|---|
| `crates/ua-tools/src/connect_probe.rs:150-405` (callers: `crates/ua-cli/src/connect.rs:1210`, `crates/ua-cli/src/ops/usage.rs:407`) | `McpProbeClient` hardcodes `"protocolVersion": "2025-06-18"` (lines 224, 361) and requires `mcp-session-id` header from `initialize` (line 375). | Needs dual-mode probing (`2026-07-28` `server/discover` + stateless `tools/list`/`tools/call` with SEP-2243 headers, plus `2025-06-18` fallback). |
| `crates/ua-tools/src/families/mcp/gateway.rs:850-910` & `docs/mcp.md:277-278` | Downstream MCP client opens a fresh `rmcp` client session per call (`().serve(transport)`). `docs/mcp.md:277` explicitly notes servers speaking only stateless `2026-07-28` are not reached yet. | Out of S1–S4 critical path; tracked as an explicit check in `rmcp 3.12` upgrade (S1) and optional client follow-up in S5. |
| `crates/ua-tools/src/families/runs.rs:1-85`, `dispatch/states.rs:1-60`, `workflows/mod.rs:58-100`, `workspace/shell.rs:1-50` | Mature durable stores for `dispatch_runs` (`claimed`/`launched`/`running`/`finished`/`failed`/`blocked`/`cancelled`/`retryable`), `workflow_runs` (`running`/`pending-approval`/`done`/`failed`/`denied`/`indeterminate`), `node_dispatch`, and bounded `run_cmd` (`CMD_TIMEOUT_CAP_S = 120`, `CMD_OUTPUT_CAP = 50 KiB`). | Ready to back `io.modelcontextprotocol/tasks` through a tenant-scoped `McpTaskBridge` without using `rmcp`'s unscoped in-memory `TaskManager`. |
| `crates/ua-server/src/telemetry.rs:62-69,176-184`, `crates/ua-server/src/mcp.rs:277-287`, `crates/ua-tools/src/registry.rs:1904-1970` | `execute_tool` span already emits `gen_ai.*` + `ua.*` attributes; `UaMcp::invoke` attaches HTTP `traceparent` for authenticated callers only (`#3041`); `allow_export` restricts targets to `ua_*` + `tower_http`. | Does **not** extract `traceparent`/`tracestate` from JSON-RPC `_meta` (SEP-414); `mcp_request` span lacks pinned OTel MCP attributes (`mcp.method.name`, `mcp.protocol.version`, etc.); `discover`/`list_*`/`tasks/*` lack MCP server spans. |

---

## 3. Dual-Mode Protocol & Transport Negotiation

### 3.1 Request Classification Flow

```mermaid
flowchart TD
    A["Incoming HTTP /mcp request"] --> B["guard::protect & auth::authenticate\n(AuthIdentity, org_id, principal, grant)"]
    B --> C["guard_mcp_transport\n(header validation & mode classifier)"]
    C --> D{"Method & Version Signals"}
    D -->|"POST initialize\nOR MCP-Protocol-Version < 2026-07-28\nOR header absent (default 2025-03-26)"| E["LEGACY SESSIONFUL PATH\n(2024-11-05 .. 2025-11-25)"]
    D -->|"POST with MCP-Protocol-Version: 2026-07-28\n+ _meta[protocolVersion] == 2026-07-28\n+ _meta[clientCapabilities]\n+ matching Mcp-Method / Mcp-Name"| F{"2026-07-28 enabled?\n(config gate)"}
    D -->|"Cross-mode conflict:\n2026-07-28 + Mcp-Session-Id\nOR header != _meta version\nOR duplicate/mismatched Mcp-Method"| X["FAIL CLOSED: 400 Bad Request\n(JSON-RPC -32020 HEADER_MISMATCH\nor -32602 INVALID_PARAMS)"]
    F -->|"No"| Y["FAIL CLOSED: 400 Bad Request\n(-32000 UNSUPPORTED_PROTOCOL_VERSION)"]
    F -->|"Yes"| G["SESSIONLESS 2026-07-28 PATH"]

    E --> E1["McpSessionRegistry::check_access\n(CallerOwner match; 404 if unknown/foreign)"]
    E1 --> E2["Anchor = cred:<id> or mcp:<sha256(sid)>\nSessionKey = Mcp-Session-Id"]
    E2 --> E3["rmcp LocalSessionManager\n(resumable SessionStore)"]

    G --> G1{"Context Handle present?\n(X-UA-Context-Handle or _meta)"}
    G1 -->|"No"| G2["Anchor = cred:<id> or None\nSessionKey = None (default profile)"]
    G1 -->|"Yes (handles opt-in enabled)"| G3["McpHandleRegistry::verify\n(HMAC + SQLite liveness + CallerOwner match;\n400/404 fail-closed on mismatch/expired/revoked)"]
    G3 --> G4["Anchor = cred:<id> or hdl:<sha256(handle_id)>\nSessionKey = hdl:<sha256(handle_id)>"]
    G2 --> G5["rmcp serve_negotiated_request_directly\n(stateless oneshot per request)"]
    G4 --> G5

    E3 --> H["UaMcp ServerHandler -> Registry::call\n(identical authz, profile, policy, approval, ledger)"]
    G5 --> H
```

### 3.2 Exact Header & `_meta` Wire Contract

| Signal | Legacy Mode (`2025-06-18` / `2025-11-25`) | Modern Mode (`2026-07-28`) | Validation / Fail-Closed Rule |
|---|---|---|---|
| `MCP-Protocol-Version` (HTTP header) | Optional on `initialize` (if present, must match `params.protocolVersion`); optional on post-init (absent assumes `2025-03-26`). | **Required** on every `POST /mcp` request (`"2026-07-28"`). | Must equal `params._meta["io.modelcontextprotocol/protocolVersion"]`; mismatch or missing header -> HTTP `400` / JSON-RPC `-32020` (`HEADER_MISMATCH`). |
| `Mcp-Method` (HTTP header, SEP-2243) | Optional; if supplied, must match JSON-RPC `method`. | **Required** on every `POST /mcp` request/notification (e.g., `server/discover`, `tools/call`, `tasks/get`). | Enforced by `rmcp` `validate_standard_headers`; duplicate, non-UTF-8, or mismatched value -> HTTP `400` / `-32020`. |
| `Mcp-Name` (HTTP header, SEP-2243) | Optional. | **Required** for named methods (`tools/call` tool name, `prompts/get` prompt name, `resources/read` URI — percent/base64 encoded per SEP-2243). | Enforced by `rmcp`; mismatch against body target -> HTTP `400` / `-32020`. Note: `ua-server` logs must never emit raw `Mcp-Name` when it carries a `resources/read` query URI. |
| `Mcp-Session-Id` (HTTP header) | **Required** on all post-init `POST`/`GET`/`DELETE`. Checked by `McpSessionRegistry` (`CallerOwner`). Conflicting duplicates -> `400`; unknown/foreign -> opaque `404`. | **Forbidden.** Not issued and not accepted on `2026-07-28` requests. | Presenting `Mcp-Session-Id` together with `MCP-Protocol-Version: 2026-07-28` fails closed with HTTP `400` (`HEADER_MISMATCH`) to eliminate cross-mode session confusion. |
| `X-UA-Context-Handle` (HTTP header) or `_meta["io.unifiedagent/contextHandle"]` | Ignored on `< 2026-07-28` (legacy uses `Mcp-Session-Id`). | **Optional** opt-in handle for profile/session continuity and reusable approval anchors (Section 4). | If both header and `_meta` supply a handle and they differ -> fail closed `400`. Unknown, expired, revoked, tampered, or foreign-caller handle -> fail closed (opaque `400`/`-32602` invalid handle, never silently falling back to default profile). |
| `_meta["io.modelcontextprotocol/protocolVersion"]` | Absent. | **Required** (`"2026-07-28"`). | Missing/malformed -> HTTP `400` / `-32602`. |
| `_meta["io.modelcontextprotocol/clientCapabilities"]` | Sent once in `initialize.params.capabilities`. | **Required** on every request (object, may be `{}`). | Missing/malformed -> HTTP `400` / `-32602`. Governs per-request MRTR elicitation (`elicitation.url`) and task capability checks. |
| `_meta["io.modelcontextprotocol/clientInfo"]` | Sent once in `initialize.params.clientInfo`. | Optional per request. | Fed into `UaMcp::provenance` (unverified audit provenance only; never used for authz). |
| `_meta["traceparent"]`, `_meta["tracestate"]` (SEP-414) | Supported via HTTP headers (existing `#3041`); `_meta` also extracted if present. | Supported in `_meta` (preferred) with fallback to HTTP headers. | Extracted **only** for authenticated callers (`!anonymous_kind(id.kind)`), preserving `#3041` sampling-abuse protection. |
| HTTP `GET /mcp` and `DELETE /mcp` | Accepted with valid owned `Mcp-Session-Id` (`GET` standalone/resumed SSE; `DELETE` closes session). | `DELETE` -> `405 Method Not Allowed`. `GET` without `Last-Event-ID` -> `405` (`Allow: POST`); `GET` with `Last-Event-ID` -> `405` unless stateless `EventStore` is explicitly enabled. | Matches `rmcp` `StreamableHttpService::handle` (`tower.rs:1971-2035`). |

### 3.3 `server/discover` Contract & Deprecated Capabilities

- **`UaMcp::supported_protocol_versions()`**:
  - When `cfg.mcp_protocol_2026_enabled` is `false`: returns `ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25)`.
  - When `cfg.mcp_protocol_2026_enabled` is `true` (default from S1 onward, acting as an off-switch so already-upgraded `2026-07-28` clients do not break on upgrade): returns `ProtocolVersion::KNOWN_VERSIONS` (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`).
- **`UaMcp::discover(ctx)`**:
  - Enforces `self.ensure_stdio_allowed().await?` so multi-org anonymous stdio fails closed identically to `list_tools`.
  - Returns `DiscoverResult` with:
    - `supported_versions`: from `self.supported_protocol_versions()`.
    - `capabilities`: `tools`, `resources`, `prompts`, plus `extensions: { "io.modelcontextprotocol/tasks": ... }` **only** when `cfg.mcp_tasks_extension_enabled` is `true` (S4).
    - `instructions`: `crate::INSTRUCTIONS`.
    - `ttl_ms`: `300_000` (5 minutes; bounded, numeric per `rmcp 3.12` `#1493`).
    - `cache_scope`: `CacheScope::Private` (conservative: discovery runs behind auth and capabilities/extensions may vary per caller/grant).
    - `_meta["io.modelcontextprotocol/serverInfo"]`: `Implementation::new("ua-rust", env!("CARGO_PKG_VERSION"))`.
- **Deprecated server-initiated capabilities (Roots, Sampling, Logging)**:
  - `UaMcp` never advertised `logging`, never calls `roots/list` or `sampling/createMessage`, and explicitly keeps `set_level` returning `MethodNotFound` (`-32601`). No server-initiated SSE push requests are emitted in either mode.
- **Stdio transport (`ua mcp`)**:
  - Continues running `serve_stdio` (`crates/ua-server/src/mcp.rs:835-845`). `rmcp 3.11+` supports both `initialize` and `2026-07-28` per-request `_meta` over stdio. Stdio remains single-organization local-only (`check_local_auth_policy`) and never enables sessionless HTTP handles or reusable approval anchors.

### 3.4 OAuth 2.1 Dual-Mode Stance (CIMD + DCR)

- Keep `oauth_dcr_enabled = true` during the dual-mode transition so existing DCR-based harnesses do not break.
- Document and verify enabling `oauth_cimd_enabled = true` alongside `oauth_dcr_enabled = true` (with `oauth_cimd_allow` recommended in hosted deployments).
- `/.well-known/oauth-authorization-server` (`crates/ua-server/src/oauth/metadata.rs:37-41`) already advertises both `client_id_metadata_document_supported` and `registration_endpoint` cleanly.
- No change to OAuth bearer token validation (`uao_`) or RFC 8707 resource indicators (`<issuer>/mcp` vs `<issuer>`): OAuth identity binds identically to `CallerOwner` in both legacy and `2026-07-28` modes.
- **Deprecating DCR** (`oauth_dcr_enabled = false` default) is gated on the same harness-readiness matrix in Section 9 (every OAuth-capable live harness confirmed on CIMD).

---

## 4. Sessionless Handle Model & Security Properties

### 4.1 Why a Verified Handle Is Needed

Without `Mcp-Session-Id`, a stateless `2026-07-28` caller still needs two hub features that require session continuity:
1. **Per-session profile activation/reset** (`profile_activate`, `profile_reset` in `crates/ua-tools/src/sessions.rs:305-410`), which binds `session_profiles(org_id, identity/principal, session_key)`.
2. **Session-scoped reusable approval passes** (`approval_passes.scope_session_key` in `crates/ua-store/src/approvals.rs:648-671`), which require a **server-verified** session anchor (never caller-chosen `X-UA-Session`).

### 4.2 Handle Format, Issuance & Storage

A sessionless context handle is a **server-minted, HMAC-SHA256-authenticated, server-tracked opaque token**:

- **Wire format**: `uah_<handle_id_b64url>.<mac_b64url>`
  - `handle_id`: 128-bit CSPRNG random bytes (never sequential, never embeds org/label/token).
  - `mac`: `HMAC-SHA256(hub_handle_key, "ua-mcp-handle-v1\0" || handle_id || owner_key || principal_digest_or_empty)`.
  - `hub_handle_key`: 32-byte server-side secret stored in SQLite (`hub_keys` / `ui_keys`-pattern table, mode-`0600` DB) or derived per hub instance; supports key-id (`kid`) rotation so restarting the hub preserves valid handles across restarts (matching `McpSessionRegistry` resumption).
- **SQLite table (`mcp_handles.v1` + `organization.v1.tools.mcp_handles`)**:
  ```sql
  CREATE TABLE IF NOT EXISTS mcp_context_handles (
      handle_hash TEXT PRIMARY KEY,          -- SHA-256 hex of raw handle_id (never cleartext)
      org_id TEXT NOT NULL,
      owner_key TEXT NOT NULL,               -- CallerOwner::owner_key (64-hex SHA-256)
      principal_digest TEXT,                 -- Optional CallerOwner::principal_digest (64-hex)
      created_at TEXT NOT NULL,
      last_used_at TEXT NOT NULL,
      idle_expires_at TEXT NOT NULL,
      hard_expires_at TEXT NOT NULL,
      revoked_at TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_mcp_handles_org_owner
      ON mcp_context_handles(org_id, owner_key, revoked_at);
  ```
- **Issuance (opt-in by protocol version + config)**:
  - Only minted on `2026-07-28` requests when `cfg.mcp_stateless_handles_enabled == true` and the caller is verified (`identity.verified && identity.grant.is_none()` — `uas_` session credentials already have their own immutable `cred:<credential_id>` anchor and fixed `acp-session` profile).
  - Minted explicitly via a dedicated tool/action (`session_start` / `profile_activate` when no handle is bound yet) or returned in `server/discover` response `_meta["io.unifiedagent/contextHandle"]` and HTTP response header `X-UA-Context-Handle` when the caller opts in with `X-UA-Context-Handle: new` (or `profile_activate` issues one on first activation).
  - Default behavior without a handle remains **strictly stateless**: the caller runs under its effective default profile with `session_key = None` and `session_anchor = None` (one-shot approvals still work normally; only `profile_activate` and reusable session passes require a handle).

### 4.3 Security Properties

| Property | Mechanism |
|---|---|
| **Org / Principal / Grant Binding** | `CallerOwner::from_identity(&identity)` (exact same digest as `McpSessionRegistry` at `crates/ua-server/src/mcp_sessions.rs:79-115`) is verified both in the HMAC tag and via constant-time `CallerOwner::matches` against `mcp_context_handles`. A handle issued to `(org_A, agent_1)` or `hub_bearer` can never be used by `(org_B, agent_1)`, `(org_A, agent_2)`, `oauth`, or a `uas_` credential. |
| **No Cleartext Persistence or Leakage** | Only `handle_hash = sha256(handle_id)` is stored in `mcp_context_handles`, `session_profiles.session_key` (`hdl:<64-hex>`), and `approval_passes.scope_session_key` (`hdl:<64-hex>`). Raw handles are excluded from `tool_calls`, ledger events, and OTel spans. |
| **Bounded Lifetime (Sliding + Hard Cap)** | `idle_expires_at = now + mcp_session_idle_timeout_s` (default 30 min, slid on verified use, DB write throttled to 60 s); `hard_expires_at = created_at + min(mcp_session_resume_ttl_s, 86_400)` (hard max 24 h). Per-owner cap (e.g., max 64 active handles per `owner_key`, max 4,096 hub-wide) evicts oldest LRU on mint. |
| **Immediate Revocation** | Setting `revoked_at` on `mcp_context_handles` (on `session_end`, `ua restore --revoke-sessions` in both full and sessions-only/rehearsal modes, or agent lifecycle transitions `agent_pause`, `agent_terminate`, `agent_retire`, and `agent_forget` matched by shared `principal_digest` in `ua_store::mcp_handles`) immediately invalidates both future requests AND any reusable approval pass anchored to `hdl:<handle_hash>`: `ua_store::approvals::session_anchor_is_live` (`crates/ua-store/src/approvals.rs:648`) adds a `hdl:` branch querying `mcp_context_handles WHERE org_id = ?1 AND handle_hash = ?2 AND revoked_at IS NULL AND idle_expires_at > ?3 AND hard_expires_at > ?3`. **Limit:** callers authenticated without a registered `principal_id` (`principal_digest IS NULL`) cannot be matched by `principal_digest` on agent lifecycle revocation; those handles still revoke via `session_end`, `restore --revoke-sessions`, or idle/hard expiry. |
| **Anti-Downgrade / Anti-Hijack** | Presenting an invalid, expired, revoked, or foreign handle **fails closed** (HTTP `400` / JSON-RPC `-32602`, opaque message `"invalid or expired context handle"`). It **never** silently drops the handle and falls back to the caller's wider default profile (matching `sessions.rs:176-184`'s fail-closed rule). |
| **No Promotion of `X-UA-Session`** | `X-UA-Session` continues to be accepted only on `/api/tools` for convenience profile binding; it is **never** accepted as a `VerifiedMcpSessionAnchor` or as a `2026-07-28` context handle. |

---

## 5. MRTR `input_required` Approval Transport Contract (SEP-2322)

### 5.1 Core Security Principle

In `ua-rust`, an MCP client calling `/mcp` is typically an **agent** — an untrusted requester that **must never** be able to self-approve its own gated call. Therefore:

- **`input_required` is strictly a round-trip notification and resume transport** for the existing human approval gate (`ua_tools::approvals::gate_via_with_options` + `approval_resolve`).
- **`input_responses` from the MCP client is NEVER trusted as an approval decision.** Even if a client sends `inputResponses: { "approval": { "action": "accept" } }`, the server ignores the verdict and re-evaluates `approvals::gate` in SQLite. Execution succeeds **only** if an independent authorized human resolved the exact approval row via `approval_resolve` (Control Center UI, Slack, CLI, or verified human MCP session).

### 5.2 Eligibility & Fallback Matrix

When `UaMcp::invoke` returns `Err(UaError::ApprovalRequired { tool, approval_id })`:

| Condition | Wire Response from `UaMcp::call_tool` |
|---|---|
| Protocol `< 2026-07-28` | `CallToolResponse::Complete(CallToolResult::structured_error(err.to_json()))` (100% unchanged legacy behavior). |
| Protocol `>= 2026-07-28`, AND `cfg.mcp_mrtr_approvals_enabled == true`, AND caller's `_meta["io.modelcontextprotocol/clientCapabilities"]` advertises URL-mode elicitation (`elicitation.url`), AND `cfg.public_url` is configured | `CallToolResponse::InputRequired(InputRequiredResult)` with URL-mode `ElicitRequest` pointing to `${public_url}/ui/approvals/{approval_id}` + HMAC-sealed `requestState`. |
| Protocol `>= 2026-07-28`, client lacks `elicitation.url` OR `public_url` is unset OR `cfg.mcp_mrtr_approvals_enabled == false` | `CallToolResponse::Complete(CallToolResult::structured_error(err.to_json()))` (identical structured `approval_required` JSON payload with `approval_id`, `tool`, `status: "pending"`). |

### 5.3 Exact Wire Flow & Cryptographic Binding

```mermaid
sequenceDiagram
    participant C as MCP 2026-07-28 Client (Agent)
    participant S as UaMcp (/mcp)
    participant R as Registry::call + approvals::gate
    participant H as Human Approver (/ui/approvals/{id})

    C->>S: POST /mcp tools/call(name=T, arguments=A)\n_meta: { protocolVersion: 2026-07-28, clientCapabilities: { elicitation: { url: {} } } }
    S->>R: invoke(T, A)
    R-->>S: Err(ApprovalRequired { tool: G, approval_id: 42 })\n(row parked with canonical payload_sha256)
    S-->>C: resultType: "input_required"\ninputRequests: { "ua_approval_42": ElicitRequest(mode="url", url=".../ui/approvals/42") }\nrequestState: HMAC_SEAL(v1, {approval_id:42, gate_tool:G, round:1}, AD=org|owner|T|sha256(A), ttl=min(pass_ttl, 15m))

    Note over C,H: Client surfaces URL to human operator
    H->>R: Authenticated Control Center / Slack / CLI -> approval_resolve(id=42, decision="approve")
    Note over R: Verifies human role, non-self-approval, org match;\nmarks row status='approved' + ledgers agent.approval.resolved

    C->>S: POST /mcp tools/call(name=T, arguments=A, requestState=<sealed>, inputResponses=...)
    S->>S: 1. Recompute AD = org|owner|T|sha256(A)\n2. RequestStateCodec::open_with(requestState, AD)\n   (reject tampered/expired/cross-caller/mutated-args -> -32602)\n3. If inputResponses says "decline"/"cancel" -> return structured_error(approval_required)\n4. Do NOT trust "accept" -> re-run Registry::call(T, A)
    S->>R: invoke(T, A)
    R->>R: approvals::gate_via_with_options\n- Checks exact (org, G, canonical_payload, requester)\n- Atomically consumes one-shot pass (approved -> consumed)\n- Ledgers agent.approval.consumed
    R-->>S: Ok(tool_result)
    S-->>C: CallToolResponse::Complete(CallToolResult::structured(tool_result))
```

### 5.4 Failure Modes & Invariants

1. **Mutated arguments on retry**: Because `associated_data` binds `org_id || owner_key || request.name || canonical_sha256(args)`, changing **any** argument between round 1 and round 2 fails `RequestStateCodec::open_with` immediately (`-32602 invalid_params`) before even re-entering `Registry::call` — and even without `requestState`, `approvals::gate` independently binds `canonical_payload(gate_args)`.
2. **Replayed `requestState` after pass consumption**: Even if the client replays an unexpired `requestState` a second time, `approvals::gate` sees the approval row is already `consumed` (no live pass) and parks a fresh pending request (never re-executes on a spent pass).
3. **Cross-caller / cross-org replay**: `owner_key` + `principal_digest` + `org_id` in `associated_data` make another caller's `requestState` cryptographically unusable.
4. **Max MRTR rounds**: `round` counter inside the sealed state is capped (`MAX_MRTR_APPROVAL_ROUNDS = 3`); if still pending beyond the cap, or if the client responds with elicitation action `"decline"` or `"cancel"`, return `CallToolResult::structured_error(UaError::ApprovalRequired { .. }.to_json())` cleanly rather than looping infinitely.
5. **Handler-gated tools with secret projection (`secret_args` / `gate_payload`)**: `requestState` stores only `{ approval_id, gate_tool, round }` — **never** raw arguments or secrets (remember `RequestStateCodec` is signed, not encrypted, per `rmcp-3.11.0/src/model/request_state.rs:34-36`). Associated data hashes `canonical_payload(&args)` with SHA-256 (or keyed HMAC with the hub's state key so low-entropy arguments cannot be guessed from the tag).
6. **Direct non-MRTR retry still works**: A `2026-07-28` client that drops `requestState` and simply retries `tools/call(name=T, arguments=A)` after human approval still succeeds via `approvals::gate`, identical to `2025-06-18`.

---

## 6. `io.modelcontextprotocol/tasks` Extension Mapping & Bounds (SEP-2663)

### 6.1 Architectural Decision: Tenant-Scoped `McpTaskBridge`, NOT Raw `rmcp::TaskManager`

`rmcp 3.11.0` ships `rmcp::task_manager::TaskManager` (`rmcp-3.11.0/src/task_manager.rs:1-140`), which is **in-memory only**, has **no organization or caller ownership checks**, and **does not survive hub restarts**. Exposing it directly would violate multi-org isolation and crash-resilience invariants.

Instead, `ua-server` will implement `McpTaskBridge` backed by:
- A small tenant-scoped SQLite index table `mcp_tasks` (`mcp_tasks.v1` + `organization.v1.tools.mcp_tasks`) storing `(task_id, org_id, owner_key, principal_digest, tool_name, backing_kind, backing_id, status_override, created_at, updated_at, ttl_ms, expires_at, result_json_bounded, error_json_bounded)`.
- Existing durable `ua-store` / `ua-tools` primitives for long-running work (`dispatch_runs`, `workflow_runs`, `node_dispatch`, and bounded `state.calls` async tool runs).

### 6.2 Eligible Operations & State Mapping

Only tools explicitly marked `ToolDef::task_eligible(true)` (default `false`) may materialize a SEP-2663 task when a `2026-07-28` client requests task execution (and advertises `io.modelcontextprotocol/tasks`). Security-critical / synchronous tools (`approval_resolve`, `managed_secret_*`, `agent_token_*`, `org_*`, `profile_*`) are **never** task-eligible.

| Backing Primitive | Hub Tool(s) | Hub State -> MCP `TaskStatus` | `tasks/cancel` Behavior | `tasks/update` Behavior |
|---|---|---|---|---|
| `dispatch_runs` (`crates/ua-tools/src/families/dispatch/states.rs`) | `dispatch_task` | `claimed` / `launched` / `running` -> `working`; `finished` -> `completed`; `cancelled` -> `cancelled`; `failed` / `denied` / `expired` / `blocked` / `retryable` -> `failed` (with structured status in `statusMessage` / `error`); in-handler `ApprovalRequired` -> `completed` (`isError: true`, structured `approval_required` so caller retries cleanly after approval). | Waits for any in-flight creation to persist `backing_id`, invokes governed `dispatch_cancel` under caller's `AuthIdentity` & `SessionGrant`, and marks `mcp_tasks` `cancelled` only when `dispatch_cancel` succeeds. | No-op ack; never bypasses approvals. |
| `workflow_runs` (`crates/ua-tools/src/families/workflows/mod.rs`) | `workflow_run`, `langgraph_workflow_run` | `running` -> `working`; `pending-approval` on `workflow_run` with `public_url` -> `input_required` (URL elicitation to `/ui/approvals/{approval_id}`); `pending-approval`/`interrupted` on `langgraph_workflow_run` or without `public_url` -> `completed` (`isError: true`, structured `approval_required`); `done` -> `completed`; `failed` / `denied` / `conflict` / `indeterminate` -> `failed` (unified across direct and polled paths). | Aborts & awaits any active worker, clears the backing `workflow_runs` row and lease via `ua_store::workflows::cancel_run`, and marks `mcp_tasks` `cancelled` only if the run was not already terminal. | Atomic CAS (`input_required` -> `working`) and resumes durable `workflow_run(resume=true)` through `Registry::call` **only** if SQLite confirms an independent human already approved. |
| Bounded `state.calls` task (`workspace/shell.rs`, `computation/mod.rs`) | `run_cmd`, `computation_execute`, `mcp_gateway` (opt-in) | Running -> `working`; `Ok(v)` -> `completed` (`result: CallToolResult`); `Err(ApprovalRequired)` and other domain `Err(e)` -> `completed` with `isError: true` (per SEP-2663 `TaskStatus::Completed` semantics, returning `approval_id` cleanly for retry); cancelled -> `cancelled`; expired -> `failed`. | Aborts & awaits handler via `DeferredCall::finish_cancellable` (killing child process even under a policy reservation and recording a `cancelled` `tool_calls` row) before marking `cancelled`. | No-op ack; never bypasses approvals. |

### 6.3 Hard Operational & Security Bounds

| Bound | Limit | Rationale |
|---|---|---|
| **Ownership & Org Isolation** | Every `tasks/get`, `tasks/update`, `tasks/cancel` verifies `(org_id, CallerOwner::matches)` against `mcp_tasks` (org operator may cancel within same org; cancellation appends an attributed `mcp.task.cancelled` ledger event). | Foreign or cross-org `task_id` returns opaque `-32002` (`not_found`), never leaking task existence. |
| **Active Task Caps** | Max **16** active tasks per `owner_key`, **64** per `org_id`, **512** hub-wide. Capacity slot is reserved under a serialized gate *before* `Registry::start_deferred` can consume a one-time approval pass; typed argument validation runs first so malformed calls never allocate a slot. | Rejects excess creation with JSON-RPC `-32000` / structured `resource_exhausted` before spawning work or burning one-shot passes. |
| **TTL & Poll Interval** | Default `ttl_ms = 300_000` (5 min) for `in_process` and `3_600_000` (1 h) for durable `dispatch_run` / `workflow_run`; hard cap `3_600_000` (1 h); `poll_interval_ms = 1_000` (min `500`). Durable backing state is refreshed before checking expiry. | Expired active tasks transition to `failed` (stopping in-process work immediately) and expired terminal rows are pruned by the background reaper; bounds SQLite growth. |
| **Result Payload Cap** | Terminal `result` capped at **256 KiB** (matching `mcp_gateway` `MAX_RESPONSE_BYTES` and `outputs.rs` result redaction/cap). | Prevents SQLite bloat and oversized poll responses. |
| **Approval Gate Priority** | Unapproved/denied calls release their temporary reserved slot immediately before returning synchronously. | Unapproved callers cannot exhaust active task quotas. |
| **Durability Semantics** | `mcp_tasks` row is committed **before** returning `CreateTaskResult` (SEP-2663 durability guarantee). Only `ua serve` (after acquiring the serve lock) runs `run_startup_sweep` to transition interrupted `in_process` `working` tasks to `failed` (`"hub restarted while task was in progress"`), while `dispatch_runs` / `workflow_runs` remain resumable from SQLite. | Prevents phantom task IDs, stale `working` tasks after restart, and CLI commands (`ua call`) from disrupting live server tasks. |

---

## 7. `rmcp 3.11.0 -> 3.12.x` Upgrade Notes & Risk Items

### 7.1 Known `rmcp 3.12.0` Changes (Released 2026-11-26)

1. **`chrono` made optional behind a default feature flag (`#1474`)**:
   - `ua-tools/Cargo.toml:127` uses `rmcp` with `default-features = false`; `ua-server/Cargo.toml:67` uses `default-features = true`.
   - **Action/Verification**: Confirm whether `ua-tools` compiles cleanly with `default-features = false` on `3.12.x`, and whether `ua-server` needs `chrono` (e.g., if `rmcp::task_manager` is not used, `ua-server` uses `jiff` everywhere and can stay lean).
2. **Client `list_all_*` pagination cap (`#1457`)**:
   - `crates/ua-tools/src/families/mcp/gateway.rs:479-492` hand-rolls `list_pages` with `MAX_LIST_PAGES = 20`. Keep our explicit `MAX_LIST_PAGES = 20` fail-closed `truncated` check for `tool_sha256` pinning regardless of `rmcp`'s internal default.
3. **Typed results for numeric cache TTLs (`#1493`)**:
   - Verify `DiscoverResult.ttl_ms` field type/builder signatures in `3.12.x` when implementing `UaMcp::discover()`.
4. **Completed request-wise SSE cache retained for resumption (`#1487`)**:
   - Verify memory bounds and interaction with `LocalSessionManager` + `McpSessionRegistry` eviction (`evicted_live_session_closes_worker_and_fails_closed_for_foreign_caller` at `crates/ua-server/src/mcp.rs:999-1090`), ensuring closing an evicted session clears any retained SSE cache.

### 7.2 Upgrade Verification Checklist (Must Run Against Actual `3.12.x` Crate)

- [ ] **Exact pin**: Bump `Cargo.toml:67` from `rmcp = { version = "=3.11.0", default-features = false }` to `=3.12.x` (exact latest `3.12` patch).
- [ ] **New features in `ua-server/Cargo.toml:67`**: Add `"request-state"` (for `RequestStateCodec` HMAC sealing in S3) and `"elicitation"` (for URL-mode `ElicitRequest` in S3). Verify zero new C-toolchain or HTTP-client dependencies are pulled in.
- [ ] **Workspace egress ratchet**: Run `cargo test -p ua-ingress --test it ingress_guard::` to confirm `rmcp` feature unification still satisfies `crates/ua-ingress/tests/it/ingress_guard.rs:605-623,894-903`.
- [ ] **Log-leak ratchet**: Run `CAPPED_TARGETS` unit tests in `ua-cli` (`crates/ua-cli/src/main.rs:1342-1485`) and verify `rmcp 3.12` did not introduce new tracing targets outside `rmcp::*`.
- [ ] **`ServerHandler` trait signatures**: Check `discover`, `supported_protocol_versions`, `call_tool`, `get_task`, `update_task`, `cancel_task`, `StreamableHttpServerConfig::with_stateless_protocol_metadata_required`, and `RequestContext::meta` against `3.12.x` docs/source.
- [ ] **No-default-features builds**: Verify `cargo check -p ua-server --no-default-features` and `cargo check -p ua-tools --no-default-features` (without `mcp-server`, `mcp-gateway`, or `otel`).
- [ ] **Downstream `mcp_gateway` client**: Check whether `rmcp 3.12` client supports dual-era `server/discover` + `initialize` negotiation for `mcp_gateway` (`crates/ua-tools/src/families/mcp/gateway.rs:850-910`) without breaking `2025-06-18`/`2025-11-25` downstream servers or `tool_sha256` pinning.

---

## 8. OpenTelemetry GenAI MCP Span Attributes (`otel` Feature)

### 8.1 Pinned Convention Version & Feature Gate

- **Pinned convention**: OpenTelemetry GenAI Semantic Conventions for MCP (`open-telemetry/semantic-conventions-genai`, status: *Development*), pinned explicitly in code via:
  ```rust
  /// Pinned OpenTelemetry Semantic Conventions schema version for MCP + GenAI spans.
  pub const OTEL_MCP_SEMCONV_VERSION: &str = "1.39.0";
  pub const OTEL_SEMCONV_SCHEMA_URL: &str = "https://opentelemetry.io/schemas/1.39.0";
  ```
  (Recorded on the OTel `Resource` schema URL in `crates/ua-server/src/telemetry.rs:146-154` when `otel` is active, so downstream collectors know the exact convention revision.)
- **Feature & runtime gating**: Strictly behind `--features otel` AND `[telemetry].enabled = true` (zero crates/overhead when off; unchanged `docs/telemetry.md` §1 guarantees).
- **Target allowlist preserved**: `allow_export` (`crates/ua-server/src/telemetry.rs:62-69`) remains strictly `["ua_tools", "ua_server", "ua_store", "ua_ingress", "ua_core", "tower_http"]` — `rmcp` spans are never exported.

### 8.2 W3C `traceparent` / `tracestate` Extraction (`_meta` SEP-414 + HTTP)

Extend `crates/ua-server/src/telemetry.rs:176-184` with `attach_mcp_parent(span, meta, headers, caller)`:
1. **Authentication gate (`#3041`)**: Only extract remote parent context when `caller.is_some_and(|id| !ua_tools::people::anonymous_kind(id.kind))`. Anonymous/unauthenticated callers always start a fresh root trace subject to `sample_ratio`.
2. **Precedence**:
   - First check `ctx.meta.get_traceparent()` (and optional `ctx.meta.get_tracestate()`) from JSON-RPC `params._meta` (SEP-414) using a small `TraceContextPropagator` `Extractor` adapter over `RequestMetaObject`.
   - If absent or invalid in `_meta`, fall back to HTTP `HeaderExtractor(headers)` (preserving existing `2025-06-18` behavior tested at `crates/ua-server/tests/mcp_depth.rs:956-1035`).
3. **Span hierarchy**:
   ```text
   [Upstream Agent Span (traceparent in _meta or HTTP header)]
     └── {mcp.method.name}[ {target}]  (SpanKind::Server, target="ua_server", opened in UaMcp handlers)
           └── execute_tool {gen_ai.tool.name}  (SpanKind::Internal, target="ua_tools", Registry::call)
   ```

### 8.3 MCP Server Span Attribute Schema

| Attribute | Type | Requirement | Value & Redaction Rule |
|---|---|---|---|
| `otel.name` | `string` | Required | `"{mcp.method.name} {target}"` when a low-cardinality target exists (`tools/call task_claim`, `prompts/get skill:deploy@1`, `resources/read ua://tasks/{id}/packet`), else `"{mcp.method.name}"` (`server/discover`, `tools/list`, `tasks/get`). |
| `otel.kind` | `string` | Required | `"server"`. |
| `mcp.method.name` | `string` | Required | Exact JSON-RPC method (`initialize`, `server/discover`, `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get`, `tasks/get`, `tasks/update`, `tasks/cancel`). |
| `mcp.protocol.version` | `string` | Recommended | Effective negotiated version (`"2025-06-18"`, `"2025-11-25"`, `"2026-07-28"`, etc.). |
| `mcp.session.id` | `string` | **Redacted / Omitted** | **Never emit raw `Mcp-Session-Id` or `X-UA-Context-Handle`** (`docs/telemetry.md` §3.2 forbids raw session keys). Emit only a non-reversible truncated correlation digest (`sha256_prefix_16(session_or_handle_id)`) when present, or omit entirely if none. |
| `mcp.resource.uri` | `string` | Conditionally Required (`resources/read`) | **Template/route URI only** (`"ua://tasks/{id}/packet"`, `"ua://memory/search/{query}"`, `"ua://vault/notes/{path}"`) — **never** the raw query string, memory ID, or vault note path (prevents leaking sensitive search terms or note names). |
| `jsonrpc.request.id` | `string` | Conditionally Required | Stringified JSON-RPC `id` (capped at 64 printable ASCII chars, control chars stripped). |
| `gen_ai.operation.name` | `string` | Conditionally Required (`tools/call`) | `"execute_tool"` (also carried on child `Registry::call` span). |
| `gen_ai.tool.name` | `string` | Conditionally Required (`tools/call`) | Registered tool name (only when tool exists in registry; `"<unknown>"` on unknown tool name to prevent cardinality/leakage). |
| `gen_ai.prompt.name` | `string` | Conditionally Required (`prompts/get`) | Validated `skill:<name>@<version>` only; `"<invalid>"` on parse error. |
| `error.type` | `string` | Conditionally Required (on error) | Bounded code (`UaError::code()` or JSON-RPC error code name, never `err.to_string()`). |
| `ua.mcp.mode` | `string` | Hub diagnostic | `"sessionful"` or `"sessionless"`. |
| `ua.mcp.mrtr_round` | `int` | Hub diagnostic (optional) | MRTR round number when `input_required` or `requestState` is active. |
| `ua.mcp.task_status` | `string` | Hub diagnostic (optional) | Bounded `TaskStatus` string (`working`/`input_required`/`completed`/`failed`/`cancelled`) on `tasks/*`. |

**Forbidden attributes (enforced by unit tests)**: `gen_ai.tool.call.arguments`, `gen_ai.tool.call.result`, raw `Mcp-Session-Id`, raw `X-UA-Context-Handle`, raw `requestState`, raw `resources/read` query/path parameters, `Authorization`/`Cookie` headers, and raw `err.to_string()`.

---

## 9. Dual-Mode Test Matrix & Cutover Criteria

### 9.1 Required Dual-Mode Test Matrix

Every row must be automated in `crates/ua-server/tests/` before any cutover:

| Dimension | Legacy Sessionful (`2025-06-18`) | Modern Sessionless (`2026-07-28`) | Cross-Mode / Negative Assertions |
|---|---|---|---|
| **Bootstrap / Discovery** | `initialize` -> `Mcp-Session-Id` + `notifications/initialized` -> `tools/list`. | `server/discover` (no session ID) -> `supportedVersions` includes `2026-07-28`, `cacheScope: "private"`, `ttlMs` numeric; direct `tools/list` without handshake. | `2026-07-28` request with `Mcp-Session-Id` -> `400`; `2026-07-28` with missing `_meta` or header/body mismatch -> `400`; `2026-07-28` when config gate off -> `400 UNSUPPORTED_PROTOCOL_VERSION`. |
| **Headers (SEP-2243)** | Optional `Mcp-Method`; contradicting `Mcp-Method` on `initialize` rejected. | Required `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`; matching passes. | Missing or mismatched `Mcp-Method` / `Mcp-Name` -> `400` (`-32020`); duplicate conflicting headers -> `400`. |
| **Ownership & Multi-Org** | `McpSessionRegistry`: foreign agent/org/auth-class/grant/principal gets opaque `404` on `POST`/`GET`/`DELETE`; restart resumption preserves ownership. | `McpHandleRegistry`: valid handle binds profile & reusable anchor; foreign org/agent/auth-class/grant/principal, tampered HMAC, expired, or revoked handle fails closed (`400`/`-32602`, no fallback to default profile). | Legacy session ID rejected as context handle; `X-UA-Session` never creates a verified anchor; `uas_` credential works in both modes with `cred:` anchor. |
| **Profiles** | `profile_activate` / `profile_reset` scoped to `Mcp-Session-Id`. | Without handle: default profile (`profile_activate` returns `invalid_argument`). With opt-in handle: `profile_activate` / `profile_reset` scoped to `hdl:<sha256>`. | Handle revocation clears active profile continuity; non-subset escalation still refused for agents. |
| **Approvals** | Gated call -> `isError: true` structured `approval_required`; human `approval_resolve` -> exact retry consumes one-shot pass; mutated retry parks new row. | Client with `elicitation.url` + `public_url` -> `resultType: "input_required"` + URL + sealed `requestState`; retry before human approves stays pending (even if `inputResponses` claims `"accept"`); retry after human `approval_resolve` consumes one-shot pass; replay fails to re-execute; client without `elicitation.url` gets legacy structured error. | Mutated args with old `requestState` -> `-32602`; cross-caller `requestState` -> `-32602`; expired `requestState` -> `-32602`; revoked handle invalidates `hdl:` reusable pass in `session_anchor_is_live`. |
| **Tasks Extension** | Not advertised / not invoked on `2025-06-18`. | `tools/call` on opted-in tool returns `resultType: "task"`; `tasks/get` polls state; `tasks/cancel` cooperatively cancels; `tasks/update` re-checks gate without self-approving. | Foreign/cross-org `tasks/get` & `tasks/cancel` -> opaque `-32002`; non-eligible tool cannot materialize task; active task cap & TTL expiry enforced. |
| **OAuth 2.1** | DCR + PKCE `S256` -> `uao_` token works with `2025-06-18` `Mcp-Session-Id`. | CIMD (`oauth_cimd_enabled = true`) + PKCE `S256` -> `uao_` token works statelessly on `2026-07-28`. | SSRF/private-IP CIMD URLs refused; audience mismatch (`<issuer>/mcp` on `/api`) refused in both modes. |
| **Probes (`ua connect`)** | `McpProbeClient` legacy handshake works against `2025-06-18`-only hub. | `McpProbeClient` `2026-07-28` `server/discover` + stateless `tools/list`/`profile_status` works against dual-mode hub. | `ua ops usage` cost reporting succeeds in both modes. |
| **OTel Telemetry (`--features otel`)** | HTTP `traceparent` inherited by authenticated `tools/call`; anonymous ignored (`#3041`); `mcp.protocol.version = "2025-06-18"`. | `_meta.traceparent` (SEP-414) inherited by authenticated `server/discover` & `tools/call`; anonymous ignored; `mcp.method.name`, `mcp.protocol.version = "2026-07-28"`, `ua.mcp.mode = "sessionless"`. | Raw `Mcp-Session-Id`, raw handle, raw `requestState`, tool args/results, and `resources/read` query strings never appear in exported spans. |

### 9.2 Migration & Cutover Criteria

No default change or legacy removal occurs until **every** gate below is checked off with live evidence:

1. **Stage A — Dual-mode ship (S1–S5 merged & deployed)**:
   - `mcp_protocol_2026_enabled = true` (dual mode), `with_legacy_session_mode(true)` ON, `mcp_stateless_handles_enabled = false` initially (then flipped to `true` per-version opt-in after staging soak), `mcp_mrtr_approvals_enabled = false` initially (then opt-in), `mcp_tasks_extension_enabled = false` initially.
   - `oauth_dcr_enabled = true`, `oauth_cimd_enabled = true` (where hosted hub permits outbound CIMD).
2. **Stage B — Live client harness compatibility verification**:
   Each supported MCP client harness must pass an end-to-end smoke check (`server/discover`, `tools/list`, `profile_status`, one approval-gated call, and OAuth/bearer auth) against a live dual-mode hub:
   - [ ] Claude Code
   - [ ] Codex
   - [ ] Cursor / desktop MCP clients
   - [ ] `ua connect --check` (`McpProbeClient`)
   - [ ] Any additional operator-configured CLI/agent harnesses
3. **Stage C — Legacy deprecation (future epic, separate owner decision)**:
   - Only after 100% of Stage B harnesses run `2026-07-28` in production with zero `2025-06-18` `initialize` traffic over a sustained soak window (e.g., 14 days in `tool_calls`/metrics), propose deprecating `with_legacy_session_mode(true)` and `oauth_dcr_enabled`.

---

## 10. Ordered PR Slice Plan (S1 – S5)

Each slice is independently buildable, testable, reviewable, and revertible.

### Slice S1 — `rmcp 3.12` Upgrade + Explicit Dual-Mode Protocol Gate + `server/discover` + `McpProbeClient`

- **Goal**: Upgrade `rmcp` to `=3.12.x`, add explicit config gating (`mcp_protocol_2026_enabled`), implement `UaMcp::supported_protocol_versions` and `UaMcp::discover`, enforce cross-mode fail-closed validation in `guard_mcp_session` (reject `2026-07-28` + `Mcp-Session-Id`), and add dual-mode support to `McpProbeClient` (`ua connect --check`).
- **Exact files**:
  - `Cargo.toml`, `Cargo.lock`
  - `crates/ua-core/src/config.rs` (`mcp_protocol_2026_enabled`, default `true` as an off-switch in S1; later slices add `mcp_stateless_handles_enabled = false`, `mcp_mrtr_approvals_enabled = false`, `mcp_tasks_extension_enabled = false`)
  - `crates/ua-server/Cargo.toml` (pin `3.12.x`; check `chrono` feature interaction)
  - `crates/ua-server/src/mcp.rs` (`supported_protocol_versions`, `discover`, cross-mode header guard in `guard_mcp_session`)
  - `crates/ua-tools/src/connect_probe.rs`, `crates/ua-cli/src/connect.rs`, `crates/ua-cli/src/ops/usage.rs` (dual-mode probe & `discover`)
  - `crates/ua-server/tests/it/mcp_dual_mode.rs` (new: `2025-06-18` + `2026-07-28` discovery, SEP-2243 headers, cross-mode refusal)
- **Risk tier**: **High-risk / security-sensitive** (touches `/mcp` session/transport middleware boundary in `ua-server/src/mcp.rs` + dependency pin). Requires architecture review + epic scope approval.
- **Rollback plan**: Set `mcp_protocol_2026_enabled = false` in `config.toml` (instant runtime rollback to `<= 2025-11-25` only, no deploy needed; new connections fall back to `<= 2025-11-25`, while already connected `2026-07-28` clients fail with `400 / -32022` until they reconnect) or revert S1 commit cleanly (no schema migration).

### Slice S2 — Sessionless Context Handles (`McpHandleRegistry` + `hdl:` Approval Anchor)

- **Goal**: Implement server-minted, HMAC-authenticated, SQLite-backed sessionless context handles (`uah_...`) gated behind `mcp_stateless_handles_enabled` and `protocol >= 2026-07-28`, wiring `session_profiles` and `approval_passes` (`hdl:<sha256>` liveness check in `session_anchor_is_live`).
- **Exact files**:
  - `crates/ua-store/src/mcp_handles.rs` (new: `mcp_handles.v1` + `organization.v1.tools.mcp_handles` schema, key derivation/rotation, CRUD, LRU/expiry pruning)
  - `crates/ua-store/src/approvals.rs` (`session_anchor_is_live` `hdl:` branch)
  - `crates/ua-server/src/mcp_handles.rs` (new: `McpHandleRegistry`, HMAC seal/verify with `CallerOwner`)
  - `crates/ua-server/src/mcp.rs` (wire handle verify/mint in `guard_mcp_session` + `UaMcp::caller` / `session_anchor`)
  - `crates/ua-server/src/auth.rs` (ensure `X-UA-Session` never elevates to verified anchor)
  - `crates/ua-tools/src/sessions.rs` (handle-scoped `profile_activate` / `profile_reset` + `session_end` revocation hook)
  - `crates/ua-server/tests/it/mcp_dual_mode.rs` (cross-org, cross-caller, tampered, expired, revoked handle tests + `hdl:` reusable pass revocation tests)
- **Risk tier**: **High-risk (authority/session boundary)**. Requires architecture/security review and explicit maintainer approval (modifies `session_anchor_is_live` in `ua-store/src/approvals.rs` and session authentication boundary).
- **Rollback plan**: Set `mcp_stateless_handles_enabled = false` (stops minting/accepting handles immediately; `2026-07-28` callers remain stateless with default profiles and one-shot approvals; `2025-06-18` unaffected). Additive SQLite table requires no down-migration.

### Slice S3 — MRTR `input_required` Approval Transport (SEP-2322)

- **Goal**: Enable `rmcp` `request-state` and `elicitation` features in `ua-server`; map `UaError::ApprovalRequired` to `CallToolResponse::InputRequired` (URL-mode elicitation to `/ui/approvals/{id}` + HMAC-sealed `requestState`) for capable `2026-07-28` clients when `mcp_mrtr_approvals_enabled = true`, strictly routing retries through `Registry::call` -> `approvals::gate_via_with_options`.
- **Exact files**:
  - `crates/ua-server/Cargo.toml` (add `request-state`, `elicitation` features on `rmcp`)
  - `crates/ua-server/src/mcp.rs` (MRTR capability check, `RequestStateCodec` seal/open with `AD = org|owner|tool|payload_sha256`, retry verification, round cap, fallback to legacy `structured_error`)
  - `crates/ua-server/tests/it/approval_provenance.rs` + `crates/ua-server/tests/it/mcp_dual_mode.rs` (MRTR happy path, unapproved `inputResponses: accept` refusal, mutated-args refusal, cross-caller replay refusal, post-consumption replay refusal, fallback without `elicitation.url` or `public_url`)
- **Risk tier**: **High-risk (approval boundary)**. Requires security/architecture review and explicit maintainer approval (touches approval transport boundary, even though `approvals::gate` and `approval_resolve` logic are untouched).
- **Rollback plan**: Set `mcp_mrtr_approvals_enabled = false` (immediately reverts all `2026-07-28` approval responses to standard `structured_error` `approval_required` JSON). Zero schema changes.

### Slice S4 — `io.modelcontextprotocol/tasks` Extension Bridge (SEP-2663)

- **Goal**: Implement tenant/caller-scoped `McpTaskBridge` (`tasks/get`, `tasks/update`, `tasks/cancel`) gated behind `mcp_tasks_extension_enabled`, backed by `mcp_tasks` SQLite index + existing `dispatch_runs` / `workflow_runs` / bounded `state.calls` primitives, with explicit `ToolDef::task_eligible` opt-in and hard concurrency/TTL/size bounds.
- **Exact files**:
  - `crates/ua-tools/src/registry.rs` (`ToolDef::task_eligible: bool`, default `false`)
  - `crates/ua-store/src/mcp_tasks.rs` (new: `mcp_tasks.v1` + `organization.v1.tools.mcp_tasks` schema, startup sweep of interrupted in-process tasks, TTL pruning)
  - `crates/ua-server/src/mcp_tasks.rs` (new: `McpTaskBridge`, state mapper, concurrency caps, cooperative cancellation)
  - `crates/ua-server/src/mcp.rs` (advertise `io.modelcontextprotocol/tasks` in `discover` when enabled; wire `get_task`, `update_task`, `cancel_task`, and task materialization in `call_tool`)
  - `crates/ua-server/tests/it/mcp_tasks.rs` (new: lifecycle, `input_required` task approval gate, cancel, TTL expiry, active-task cap, cross-org isolation)
- **Risk tier**: **Elevated** (touches `ServerHandler` and task cancellation; security review recommended for multi-org isolation and `tasks/update` non-bypass verification).
- **Rollback plan**: Set `mcp_tasks_extension_enabled = false` (`discover` stops advertising the extension and `tasks/*` return `MethodNotFound`). Additive SQLite table requires no down-migration.

### Slice S5 — OpenTelemetry GenAI MCP Span Attributes + SEP-414 `_meta` Trace Propagation + Docs & OAuth CIMD Verification

- **Goal**: Pin OTel GenAI MCP semconv version, extract W3C `traceparent`/`tracestate` from `_meta` (SEP-414) with `#3041` auth gate, emit compliant `mcp.*` + `gen_ai.*` server spans across all `UaMcp` handlers with strict redaction (hashed/omitted session IDs, templated resource URIs), add OAuth CIMD dual-mode integration tests, and update `docs/mcp.md`, `docs/telemetry.md`, and `docs/auth.md`.
- **Exact files**:
  - `crates/ua-server/src/telemetry.rs` (`OTEL_MCP_SEMCONV_VERSION`, `OTEL_SEMCONV_SCHEMA_URL`, `attach_mcp_parent` reading `_meta` + HTTP fallback)
  - `crates/ua-server/src/mcp.rs` (instrument `discover`, `list_*`, `call_tool`, `read_resource`, `get_prompt`, `tasks/*` with pinned MCP span attributes & redacted URI template / session digest)
  - `crates/ua-server/tests/mcp_depth.rs` + `crates/ua-server/tests/it/oauth.rs` (SEP-414 `_meta.traceparent` test, anonymous rejection test, redaction assertion test, CIMD + `2026-07-28` end-to-end test)
  - `docs/mcp.md`, `docs/telemetry.md`, `docs/auth.md`, `docs/mcp-2026-07-28-design.md`
- **Risk tier**: **Standard** (observability & docs, provided `auth.rs` / `approvals.rs` are untouched; standard independent PR review).
- **Rollback plan**: Purely additive behind `--features otel` and `[telemetry].enabled`; reverting S5 removes MCP span attributes without affecting protocol or auth behavior.

---

## 11. Open Design Questions for Review

1. **Handle issuance trigger in S2**: Should `2026-07-28` context handles be minted **only** when a client explicitly opts in (via `X-UA-Context-Handle: new` header or `profile_activate`/`session_start`), or automatically on `server/discover`? *(Recommendation: explicit opt-in via header or `profile_activate` so purely stateless one-shot callers never write rows to `mcp_context_handles`.)*
2. **MRTR `input_required` without `public_url` in S3**: When `public_url` is unset (e.g., local loopback dev hub), should `UaMcp::call_tool` always fall back to `CallToolResult::structured_error(approval_required)` (recommended), or emit `requestState`-only `InputRequiredResult` without `inputRequests`? *(Recommendation: fall back to `structured_error` because clients cannot present an interactive approval action without a URL, avoiding silent client retry loops.)*
3. **Downstream `mcp_gateway` `2026-07-28` client support**: Keep `mcp_gateway` client upgrade (`crates/ua-tools/src/families/mcp/gateway.rs`) as a separate follow-up task after S1 verifies `rmcp 3.12`, or fold into S5? *(Recommendation: separate follow-up task so `#3317` stays tightly scoped to the hub's MCP server, probes, and OTel spans.)*
