# Approvals — Scoped Reusable Passes (`#3185`) and Caller Provenance (`#3186`)

**Status:** `#3185` Slice 1 (`session`-scoped reusable approval passes) and `#3186` Slice 1 (client-asserted caller provenance) implemented (`[tier: red]`).

## 1. Current baseline

Today, every approval in `ua-rust` (`crates/ua-tools/src/approvals.rs`, `crates/ua-store/src/approvals.rs`) is a **one-time, exact-arguments pass**:

- **Scope & match:** `(org_id, tool, canonical_payload(args), requester_pair)` where `requester_pair` is `(requested_by_kind, requested_by_id)` (with legacy label fallback for unbound callers).
- **TTL:** Computed dynamically from `resolved_at + Config::approval_pass_ttl_hours` (default `24.0` hours, `crates/ua-core/src/config.rs`).
- **Authority & separation of duties:** `approver_refusal` enforces hub-owner human approval in `default`, active `approval_roles` membership in non-default organizations, separation of duties (`approver != requester`, except non-default `org_owner` self-approval and the opt-in `approval_owner_dispatch_self_approve_enabled` default-organization hub-owner browser-session exception for one-shot `dispatch_task`, both recording `self_approved: true`), and independent approvers on deliverable releases.
- **Ledger & offline verification:** Post-`#3106` ([org-approval-events.md](org-approval-events.md)), all four approval channels (`agent.approval.requested`, `agent.approval.resolved`, `agent.approval.consumed`, `agent.approval.refused`) write to the approval's own `org_id` ledger. `crates/ua-store/src/evidence_bundle/export_schema.rs` enforces strict key/type allow-lists (`FieldType::Label`, `Hex`, `Bool`, `Enum`, `Id`, `Actor`), and offline receipt verification (`verify.rs` Check 8a) binds 1:1 to `agent.approval.resolved` per `approval_id`.
- **SQL hygiene:** `crates/ua-store/tests/it/sql_guard.rs` freezes `ua-tools/src/approvals.rs` at `16` SQL call sites. All new SQL for `#3185` and `#3186` **must** live in `crates/ua-store/src/approvals.rs` behind `ApprovalsRead` / `ApprovalsWrite` traits (`docs/store.md`).

Related documents: [policy.md](policy.md#the-approval-queue-and-organizations), [operator-approvals.md](operator-approvals.md), [org-approval-events.md](org-approval-events.md), and [evidence-export.md](evidence-export.md).

---

## 2. Optional scoped reusable passes (`#3185`, red tier)

### 2.1 Unconditional default

One-time, exact-arguments approval remains the unconditional default. Calling `approval_resolve(id, decision = "approve")` without explicit reusable-pass parameters behaves identically to today and leaves existing `approvals` rows and offline receipt bindings unchanged.

### 2.2 Scope kinds and non-spoofable anchors

When resolving a pending approval for an `approval_tools`-gated, opt-in eligible tool (never a policy `require_approval` rule), an authorized approver may optionally grant a bounded reusable pass beside approving that request. **Unlike a one-shot approval, a reusable pass is not bound to the original request's payload:** it matches `(org_id, tool, requester_pair, scope)` and **covers any arguments** to that tool until it expires, reaches `max_uses`, or is revoked (each use still writes its own `agent.approval.consumed` event carrying that call's `payload_sha256`).

| Scope kind | Required anchors | What calls it may satisfy |
| --- | --- | --- |
| `once` *(default)* | `(org_id, tool, canonical_payload(args), requester_pair)` | Single exact-args call (existing `approvals` row, zero change) |
| `session` | `(org_id, tool, requester_pair, session_anchor)` | Calls with **any arguments** of an `approval_tools`-gated, opt-in eligible `tool` by the same principal within the same server-verified session |
| `repo` | `(org_id, tool, requester_pair, normalized_repo)` | Calls of an opt-in eligible `tool` by the same principal targeting the same bound repository |
| `session_and_repo` | `(org_id, tool, requester_pair, session_anchor, normalized_repo)` | Intersection of `session` and `repo` for an opt-in eligible `tool` |

**Anchor rules (fail closed):**

1. **Organization & requester pair are mandatory.** Every reusable pass pins `(org_id, requester_kind, requester_id)`. Legacy callers without a resolved principal pair cannot receive or spend reusable passes. A pass granted in one organization never satisfies a call in another.
2. **Server-owned `session_anchor` only (never returned in clear).** Valid anchors are a SHA-256 digest of a Streamable HTTP `McpSessionRegistry`-owned `Mcp-Session-Id` (`mcp:<sha256>`, `crates/ua-server/src/mcp_sessions.rs`) or a `uas_` `SessionGrant.credential_id` (`cred:<id>`). `scope_session_key` is omitted from all tool and API responses (`#[serde(skip_serializing)]`). A raw, client-supplied `X-UA-Session` header on `/api` is **not** a trusted session anchor; calls without a server-verified session anchor fail closed for `session` and `session_and_repo` scopes. Once a pending request records an anchor, subsequent retries do not overwrite it.
3. **Server-normalized `repo` only.** `normalized_repo` is derived server-side via `governance::bindings::normalize_repo` from the call's resolved task/project/worktree binding — never copied verbatim from unvalidated client input.
4. **Immutable, clamped expiry.** The approver picks a duration `duration_secs` (for example `15m`, `1h`, `8h`) strictly bounded by `0 < duration_secs <= min(cfg.approval_pass_ttl_hours, cfg.approval_reusable_pass_max_hours) * 3600`. Expiry is persisted as an immutable `expires_at` timestamp (unlike one-shot passes that recompute from live config), and an optional `max_uses` cap may bound total reuses.

### 2.3 Opt-in tool eligibility (`ToolDef::reusable_pass_allowed`, default `false`)

Because a reusable pass does not bind exact call arguments, an open-ended tool such as `run_cmd` or `fs_write` placed in `approval_tools` would otherwise turn one approved harmless call into hours of arbitrary command execution or file writes. Eligibility is therefore **strictly opt-in per tool definition, fail-closed by default**:

- Add `pub reusable_pass_allowed: bool` (default `false`) to `ToolDef` (`crates/ua-tools/src/registry.rs`). Every tool without an explicit opt-in is **refused at grant time and ignored at gate time**, regardless of hub or organization configuration.
- **Hard compile/test invariants (never opt-in eligible):**
  - Open-ended execution or arbitrary-content write tools (`run_cmd`, `fs_write`, `vault_write`, `task_update`, `memory_save`, and any future command/arbitrary-file-write tool) must stay `reusable_pass_allowed = false`.
  - Every tool with `ToolDef::always_gated == true` (`git_merge_task`, `deliverable_release`, `budget_override_request`, `harness_config_apply`, `dispatch_task`, `managed_secret_delete`, `github_credential_clear`, `mcp_server_revoke`, `org_*`, `sessions_lifecycle`).
  - Every tool with non-empty `ToolDef::secret_args` or `ToolDef::gates_in_handler`.
  - `config_revision_commit`, `config_revision_rollback`, `relay_manage:send`, and any custom handler gate (`crates/ua-tools/tests/it/approval_contract.rs`) whose binding pins an exact commit SHA, diff digest, or target revision.
  - A registry invariant test (`crates/ua-tools/tests/it/approval_contract.rs`) asserts that no tool with `always_gated`, `secret_args`, or `gates_in_handler` may set `reusable_pass_allowed = true`, and pins the exact 7 Slice 1 compiled opt-in tools (`board_post`, `computation_execute`, `git_worktree_add`, `python_lint_and_format`, `task_add`, `task_comment`, `vault_journal`).
- **Two-layer opt-in (hub + org):**
  - Hub config defaults to `approval_reusable_passes_enabled = false`, `approval_reusable_pass_max_hours = 8.0` (hard ceiling `8.0` hours), and `approval_reusable_pass_default_max_uses = 10` (`1..=100`, hard ceiling `100`).
  - Per-organization allow-list `orgs.approval_reusable_pass_tools` defaults to `[]` (`organization.v4.approval_reusable_passes`), updated via `org_settings_update` (`org_owner`, `always_gated`) strictly as a subset of the 7 compiled opt-in tools.
  - Slice 1 enables `pass_scope = "session"` only; `repo` and `session_and_repo` are refused fail-closed in validation (schema `CHECK` allows all three forward-compatibly).

### 2.3a Separation of duties and live authority checks

A pass that outlives a single call must enforce stricter authority rules than a one-time approval:

- **No self-granted reusable passes (unconditional).** Even in a non-default organization where an `org_owner` may self-approve a single one-time request, or in `default` when `approval_owner_dispatch_self_approve_enabled = true` allows a hub owner's live browser session to self-approve a one-shot `dispatch_task` request (`self_approved: true`), granting a reusable pass is **always refused when `approver == requester`**. Every reusable pass requires a distinct authorized approver.
- **Opt-in hub-owner `dispatch_task` self-approval (`#3467`, default off):** When `approval_owner_dispatch_self_approve_enabled = true` (default `false`, enforced at resolve and consume so turning it off disables only self-approval while keeping the independent-approver path intact; also exposed as `owner_dispatch_self_approve_enabled` on cookie-authenticated `GET /api/session` so the Control Center hides Start controls when off), a verified hub owner in `default` may resolve their own pending one-shot `dispatch_task` approval from a direct top-level Control Center browser request (`UiSessionFence`: dedicated direct-browser capability granted only at the cookie auth boundary, preserved at call depth `0` so both direct `approval_resolve` and `coordination_manage(action="needs_you")` see it, and stripped across nested calls (`depth > 0`) and spawned tasks, `org_id == "default"`, `fence.user_id` matches the caller's `User` principal and the pending request's `(requested_by_kind = "user", requested_by_id)`, `is_hub_owner`, and `require_live_hub_owner_session`), provided the live policy document names no separation-of-duties rule covering `dispatch_task` (including wildcard/glob or omitted-`tool` rules) and matches the non-null park-time policy digest. Decision-side browser proof is enforced; the request side is not proven to come from a browser. Missing or mismatched browser proof, nested/spawned calls (including a policy `rate_limit` rule covering `approval_resolve`, which runs the handler in a spawned task and fails closed), non-browser credentials (bearer, OAuth, CLI, Slack), other tools, non-default orgs, missing park-time policy digest, or `pass_scope = "session"` keep the `self_approval` refusal. If a self-approved pass is later disabled at consume time, it is skipped rather than wedging a distinct independently-approved pass for the same payload. Recorded as `self_approved: true` on `agent.approval.resolved`.
- **Live approver and requester authority re-checked on every spend:**
  - **Approver authority loss:** At spend time inside `gate_via`, re-verify that `(approved_by_kind, approved_by_id)` still holds approval authority in `org_id` (active hub-owner human in `default`, or active `approval_roles` member in non-default organizations; matching `policy_authorizations`'s `authorizer_not_human` rule). If the approver has lost that role or left the organization, the pass immediately stops working, records `agent.approval.refused` (`reason = "not_eligible"`, `detail = "authorizer_not_eligible"`), and the call parks a fresh `pending` request.
  - **Requester revocation, pause, retirement, or departure:** At spend time inside `gate_via`, re-verify that `(requester_kind, requester_id)` is still active and authorized in `org_id` (not paused, retired, revoked, or removed from the organization's membership/principal table) and, for `session` / `session_and_repo` scopes, that the bound session/credential has not been revoked. If any check fails, the pass stops working immediately and refuses fail-closed.

### 2.4 Storage (`ua-store`, 1 additive schema slot)

Keep `approvals` rows 1:1 for one-time requests and store reusable passes in a separate tenant-scoped table in `crates/ua-store/src/approvals.rs` (`approvals.v6.reusable_passes` + `ua_store::org::tenant_part("organization.v1.tools.approval_passes", &["approval_passes"])`):

- Columns: `id`, `org_id`, `source_approval_id` (same-org FK/trigger to `approvals.id`), `tool`, `requester_kind`, `requester_id`, `requester_label`, `scope_kind CHECK IN ('session','repo','session_and_repo')`, `scope_session_key`, `scope_repo`, `status CHECK IN ('active','revoked','expired')`, `use_count`, `max_uses`, `created_at`, `expires_at`, `approved_by`, `approved_by_kind`, `approved_by_id`, `approved_transport`, `revoked_by`, `revoked_at`, `reason`.
- Indexes: `(org_id, status, tool, requester_kind, requester_id)` and `(org_id, source_approval_id)`.
- Separating `approval_passes` from `approvals` avoids altering `approvals.status` transitions (`pending -> approved -> consumed`), keeps `agent.approval.resolved` on the originating `approval_id` clean for offline receipt verification (`verify.rs` Check 8a), and allows independent pass listing and revocation.

### 2.5 Gate precedence, revocation, and ledger events

Inside `approvals::gate_via` (preserving `approval_contract.rs` call sites):

1. **Exact-args `denied` row wins** (`RefusalReason::Denied`, unchanged).
2. **Exact-args live one-time `approved` pass consumes first** (unchanged).
3. **Eligible reusable pass check:** if `cfg.approval_reusable_passes_enabled` and `tool_def.reusable_pass_allowed` is `true`, query active `approval_passes` in `org_id` matching `(tool, requester_pair, scope)`.
   - Re-verify live approver authority and live requester/session status (§2.3a); if either has been lost, refuse spending (`agent.approval.refused`, `reason = "not_eligible"`) and park a fresh `pending` request.
   - If a matching pass is past `expires_at` (or `use_count >= max_uses`), mark it `expired`, ledger `agent.approval.refused` (`reason = "expired"`, `pass_id`) once, and continue to park a new `pending` request.
   - If live, increment `use_count` in the same `BEGIN IMMEDIATE` transaction and append **`agent.approval.consumed`** carrying `pass_id`, `pass_scope`, and **this call's** `payload_sha256` (so N reuses produce N hash-chained ledger events, each binding the exact arguments executed).
4. **Otherwise reuse/park `pending`** exactly as today.

**Revocation & expiry:** Revoking a pass (`approval_pass_revoke` or Control Center Revoke button; allowed for authorized approvers and for the requester on its own pass) sets `status = 'revoked'`, `revoked_at = now` immediately and appends `agent.approval.pass_revoked`; the next gated call sees no active pass and parks `pending`.

**Ledger & egress allow-list (`export_schema.rs` + `org_guard.rs`):**

- `agent.approval.pass_granted`: `pass_id` (`Int`), `source_approval_id` (`Int`), `tool` (`Label`), `scope_kind` (`Enum(&["session","repo","session_and_repo"])`), `max_uses` (`Int`), `expires_at` (`Timestamp`), `requester_kind` (`Enum(PRINCIPAL_KINDS)`), `requester_id` (`Id`), `approved_by` (`Label`), `approved_by_kind` (`Enum(PRINCIPAL_KINDS)`), `approved_by_id` (`Id`), `transport` (`Label`), `actor` (`Actor`).
- `agent.approval.pass_revoked`: `pass_id` (`Int`), `source_approval_id` (`Int`), `tool` (`Label`), `revoked_by` (`Label`), `revoked_by_kind` (`Enum(PRINCIPAL_KINDS)`), `revoked_by_id` (`Id`), `actor` (`Actor`).
- `agent.approval.consumed`: add optional `pass_id` (`Int`) and `pass_scope` (`Enum(&["once","session","repo","session_and_repo"])`) to the existing `export_schema.rs` allow-list.

### 2.6 Threat model & operator decisions needed before code

- **Cross-org / cross-requester escape:** Prevented by `(org_id, requester_kind, requester_id)` key + tenant triggers + refusal for unbound legacy callers.
- **Session spoofing:** Prevented by rejecting unverified `X-UA-Session` headers for `session` / `session_and_repo` scopes.
- **Argument-blind widening on open-ended or red-tier tools:** Prevented by default-deny opt-in (`ToolDef::reusable_pass_allowed = false`); tools that run commands (`run_cmd`), write arbitrary files (`fs_write`, `vault_write`), carry secrets (`secret_args`), or are `always_gated` / revision-bound can never receive or consume a reusable pass.
- **Stale authority & self-grant escalation:** Prevented by unconditionally refusing self-granted reusable passes (even for non-default `org_owner`) and re-checking live approver authority and requester active status on every spend.
- **Control Center D1 posture:** Granting a reusable pass requires the same human/`org_owner` authority as approving (and fresh WebAuthn assertion once `docs/operator-approvals.md` §8.1 lands); `/ui/inbox` lists active reusable passes with scope, use count, expiry, and one-click Revoke.

**Owner decisions before `#3185` Slice 1:**
1. Which bounded tools make up the initial opt-in allow-list (`reusable_pass_allowed = true`) — keeping `run_cmd`, `fs_write`, `vault_write`, `always_gated`, and `secret_args` permanently excluded?
2. Which scope kinds ship in Slice 1 (`session` only, `session` + `repo`, or all three including `session_and_repo`)?
3. Should `approval_reusable_passes_enabled` stay `false` by default (explicit opt-in in `config.toml`)?
4. What default hard ceiling for `approval_reusable_pass_max_hours` (`8.0` vs `24.0`) and optional default `max_uses`?

---

## 3. Calling process and harness provenance (`#3186`)

### 3.1 Strict trust boundary (normative)

Caller provenance is **client-asserted, informational audit/display metadata only**:

- It **MUST NEVER** feed `gate_via`, `peek`, `stale_pass`, `is_requester`, `approver_refusal`, `CallerOwner`, policy rules, or profile resolution.
- A behavioral test must prove that changing every provenance field on a presenting caller neither satisfies an unowned pass nor breaks a valid pass owned by that principal.
- Every UI surface showing provenance (`/ui/inbox`, `/ui/approvals/{id}`) must label it **"Client-asserted (unverified)"**.

### 3.2 Data type, out-of-band propagation, and ingress normalization

`CallerProvenance` (`crates/ua-core/src/identity.rs`) is carried out-of-band via `tokio::task_local!` (`ua_tools::approvals::with_caller_provenance` / `ua_store::approvals::current_caller_provenance`, mirrored onto `WriteTx::caller_provenance()` on entry to `Db::write` / `Db::write_async`), rather than as a field on `Caller`. A static guard test (`crates/ua-tools/tests/it/approval_provenance.rs`) confines every read of `current_caller_provenance()` and `.caller_provenance(` to the park/consume/refuse recording sites, `WriteTx` capture, and `Registry::call` spawn forwarding so authorization and policy code cannot depend on it. Missing provenance is stored as SQL `NULL`, omitted on API/tool rows, and displayed as `unknown` in the UI — never defaulted to `internal`.

```rust
pub struct CallerProvenance {
    pub source: ProvenanceSource,       // mcp_client_info | http_header | http_user_agent | cli | ui | slack | internal
    pub client_name: String,            // normalized Label, 1..=64 bytes
    pub client_version: Option<String>, // normalized Label, 1..=64 bytes
    pub harness: Option<String>,        // normalized Label, 1..=64 bytes (e.g. claude-code, codex, cursor, antigravity)
}
```

Slice 1 omits `process_hint` and never reads `X-UA-Process-Hint`.

**Critical egress constraint (`export_schema.rs`):** `agent.approval.*` ledger events are exported in clear and verified offline (`verify.rs` Check 8a). Any unlisted key, whitespace-containing value on a `FieldType::Label` field (`[A-Za-z0-9._:@/+-]`), or secret-shaped token would stub the entire ledger row (`CLASS_UNLISTED_PAYLOAD` / `CLASS_SCANNER_WITHHELD`) and break receipt verification. Therefore, normalization runs **at ingress before DB or ledger persistence**:

1. Run `ua_core::redact::redact_secrets` (reject/drop completely if redacted).
2. Normalize to `[A-Za-z0-9._:@/+-]` (replacing runs of whitespace with `-`, stripping disallowed characters, trimming leading/trailing `-`, truncating to `64` bytes, dropping empty strings).
3. Never capture raw `argv`, environment variables, absolute paths, usernames, or hostnames.

### 3.3 Adapter capture seams

| Transport / surface | Capture seam | What is recorded |
| --- | --- | --- |
| **MCP (Streamable HTTP & stdio)** | `crates/ua-server/src/mcp.rs` (`UaMcp::invoke` before `state.calls.spawn`, covering both Streamable HTTP and stdio `fixed_caller`) | `ctx.peer.peer_info()` -> `client_info.name` / `client_info.version` plus optional `X-UA-Harness` HTTP header (`source = mcp_client_info`), falling back to HTTP provenance headers if `clientInfo` is absent or rejected. Survives idle eviction and hub restart because `McpSessionRegistry` (`mcp_sessions.rs`) persists `InitializeRequestParams`. |
| **HTTP API** | `crates/ua-server/src/auth.rs` (`authenticate` middleware via `provenance_from_headers`) | Optional bounded headers `X-UA-Client`, `X-UA-Client-Version`, `X-UA-Harness` (`source = http_header`), falling back to normalized first product token of `User-Agent` (`source = http_user_agent`). Ignores `X-UA-Process-Hint`. |
| **CLI** | `crates/ua-cli/src/main.rs`, `crates/ua-cli/src/ops/kg.rs` | `source = cli`, `client_name = "ua-cli"`, `client_version = env!("CARGO_PKG_VERSION")`. |
| **UI / Slack** | `crates/ua-server/src/ui/mod.rs` (`Ui::call`), `crates/ua-server/src/slack_api.rs` (`execute`) | `source = ui \| slack`, `client_name = "control-center" \| "slack"` (and `CARGO_PKG_VERSION` for Control Center). |

### 3.4 Storage, UI/API display, and ledger export

- **Storage (`crates/ua-store/src/approvals.rs`):** Additive schema part (`approvals.v7.caller_provenance`, following `#3185`'s `approvals.v6.reusable_passes`) adding 4 nullable columns on `approvals`: `caller_provenance_source`, `caller_client_name`, `caller_client_version`, `caller_harness` (no new indexes or triggers). Recorded on initial `park` via `ua-store` helpers (`AND caller_provenance_source IS NULL`, never overwritten on retry; `sql_guard` stays `<= 16` in `ua-tools/src/approvals.rs`).
- **API & UI:** Returned as an optional `caller_provenance` object on `ApprovalRow`, `GET /api/approvals/{id}`, `/ui/inbox`, and `/ui/approvals/{id}` (labeled *"Client-asserted (unverified)"*, showing `unknown` when absent). Because approvals are strictly org-scoped, another organization's reader receives `404` / `not_found` (never sees another org's row or provenance).
- **Ledger & `export_schema.rs`:** Add optional typed fields `provenance_source` (`Enum`), `client_name` (`Label`), `client_version` (`Label`), and `harness` (`Label`) to `agent.approval.requested` and `agent.approval.consumed` (`agent.approval.refused` also records presenting-caller provenance in the hub ledger and remains `stub_exact` in evidence exports). Because approval events live in `row.org_id`'s ledger post-`#3106`, cross-org leaks cannot occur in org bundles; in hub bundles, provenance follows the same per-org redaction policy as `requested_by`.
- **Optional future follow-up (red tier, out of Slice 1 scope):** a per-harness policy flag (`always_ask_harnesses`) that disables `#3185` reusable passes for named harnesses (fail-closed if provenance is missing or matches the list).

### 3.5 Authoritative OAuth grant binding and ledger provenance (`#3425` Slice 2)

Unlike client-asserted `CallerProvenance` (§3.1), an OAuth caller's grant identity is **authoritative**: it is derived solely from the verified `oauth_grants` / `oauth_access_tokens` row at the auth boundary (`ua-server/src/auth.rs::caller_for`), carried directly on `Caller.oauth` (`Option<CallerOAuth>`, never serialized, enforced by `principal_guard`, and never deserialized because `Caller` omits `Deserialize`, enforced by `caller_guard`) across every `tokio::spawn`, `/mcp` handle/routed call, and MCP `tasks/*` background path, and never accepted from headers or tool arguments. `Registry::start_deferred` / `DeferredCall` (plus HTTP/MCP handlers) seed `OAuthCallContext` onto `WriteTx` from `Caller.oauth` for ledger provenance, and any OAuth caller whose grant id or 64-character hex digest is missing, blank, or malformed fails closed with `oauth_grant_missing` before policy/approval and at the gate rather than falling back to non-OAuth `IS NULL` matching.

- **Schema (`approvals.v10.oauth_grant_binding`):** Adds two nullable 64-character lowercase hex digest columns on `approvals` (`requested_by_oauth_grant_digest`, `consumed_by_oauth_grant_digest`) with SQLite `CHECK` constraints and no backfill of legacy rows.
- **Gate and lookup matching:** `gate_via_with_policy_detail`, `park`, `matching_pending_rows`, `peek_for_grant`, `request_with_options`, and `stale_pass_for_grant` all require `requested_by_oauth_grant_digest IS ?` (`= grant_digest` for OAuth callers; `IS NULL` for non-OAuth callers), composed with the requester principal pair and `policy_digest`.
- **Legacy pre-upgrade rows:** Open pending/approved one-shot rows with `requested_by_oauth_grant_digest IS NULL` fail closed for OAuth callers (never seen, retired, or consumed; the OAuth caller parks a fresh grant-bound request) while remaining usable by non-OAuth callers only. Reusable passes inherit per-grant isolation through `CallerOwner` v2 session anchors (`ua-mcp-owner-v2` for OAuth; `ua-mcp-owner-v1` unchanged for non-OAuth).
- **Ledger provenance and clear export:** `ua_store::ledger::append` stamps `oauth_grant_id` (`FieldType::Id`) and `oauth_client_id` (`FieldType::OAuthClientId`, accepting DCR ids and canonical CIMD `https://` document URLs only, never raw tokens or `client_name`) onto same-organization hub-written events attributed to the OAuth caller, leaving `actor` unchanged and exporting both fields in clear in `export_schema.rs`.

---

## 4. Slice plan and acceptance criteria

| Slice | Scope | Tier | Schema slot? |
| --- | --- | --- | --- |
| **Slice 0 (this doc)** | Design note `docs/approvals.md` covering `#3185` and `#3186` | green | No |
| **`#3186` Slice 1 — Caller provenance** | `CallerProvenance` + ingress normalization (`ua-core`), MCP/HTTP/CLI/UI capture (`ua-server`, `ua-cli`), `approvals.v7.caller_provenance` (`ua-store/src/approvals.rs`), `export_schema.rs` allow-list updates, `/ui/inbox` + `/ui/approvals/{id}` display | **red** (schema + `export_schema.rs`) | **Yes (1 slot)** |
| **`#3185` Slice 1 — Scoped reusable passes** | `approval_passes` (`approvals.v6.reusable_passes` + `organization.v1.tools.approval_passes` + `organization.v4.approval_reusable_passes`), opt-in `ToolDef::reusable_pass_allowed` (exact 7 tools, default `false`), no self-grants, live approver/requester/session re-checks, `session`-only matching in `gate_via_with_options`, `approval_pass_revoke`, per-use `agent.approval.consumed` ledgering, `export_schema.rs` + `org_guard.rs`, Control Center list/revoke | **red** (safety boundary + schema + `profiles.json` + `export_schema.rs`) | **Yes (1 slot)** |

### Acceptance tests

1. **Provenance recorded & non-authoritative (`#3186`):** MCP `initialize` `clientInfo` (both HTTP — including resumed sessions — and stdio) and HTTP provenance headers are normalized, persisted on `approvals`, shown in API/UI, exported in clear without stubbing Check 8a, ignored completely by pass matching/authorization, and never visible to another organization.
2. **One-time default preserved (`#3185`):** `approval_resolve` with no scope params behaves identically to today and passes all existing offline receipt tests.
3. **Reusable pass boundaries (`#3185`):**
   - Tools without `reusable_pass_allowed = true` — explicitly including `run_cmd`, `fs_write`, `always_gated`, `secret_args`, `config_revision_*`, and `relay_manage:send` — refuse reusable pass grants and ignore any forced row; a registry invariant test pins that no `always_gated` or `secret_args` tool may opt in.
   - Self-granted reusable passes are unconditionally refused, including for a non-default `org_owner`.
   - Removing the approver's approval role/human status, or pausing/retiring/removing the requester (or revoking its bound session), stops a live reusable pass on the very next call.
   - `session` pass requires a server-owned session anchor (rejects unowned `X-UA-Session`), never crosses org or requester pair, and logs one `agent.approval.consumed` event per call with that call's `payload_sha256`.
   - Expiry and `approval_pass_revoke` take effect immediately on the very next call.
4. **Repo guards:** `sql_guard` (`ua-tools/src/approvals.rs <= 16`), `principal_guard`, `org_guard`, `approval_contract`, `read_only_audit`, and `evidence_bundle` offline verification all stay green.
