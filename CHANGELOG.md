# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

### Fixed

### Changed

### Behaviour changes

### Security

## [0.2.0] - 2026-12-29

Everything on `main` since 0.1.1, newest task first.

**Upgrading is one way.** The first start of 0.2.0 changes the database, and
0.1.1 then refuses to open it. Take a backup with `ua backup` before you
upgrade: restoring it is the only way back, and anything written after it is
lost. Read "Behaviour changes" below first, and run `ua doctor` on a restored
copy. Afterwards, run `fs_index_symbols` once for each workspace, because the
code index starts empty.

### Added

- Propose per-organization limits and a repeatable fairness check for
  shared hubs (task #3442). Admission behavior is unchanged.
- Serialize `org_id` on `event_log_query` and `/api/events/stream` events, add `org_id` filtering with a uniform `org_forbidden` refusal (no org-existence oracle) across `event_log_query`, `/api/events/stream`, and `agent_activity`, prefix foreign-org originators in `/ui/activity`, attribute new `agents`-family, same-org `agent.lifecycle`, and `lifecycle_record` (including `handoff_hook`) ledger events to their own organization with org-scoped dedupe keys, and key `forget_reuse_candidates` by `(org_id, folded_label)` (task #3431 Part B).
- Add a factory drill runbook and a preflight that checks the expected
  revision and named test results before a supervised run (task #3430).
- A person who may decide approvals in their organization can now do so in the
  browser (task #3428). `POST /api/action/approval` and
  `/api/action/approval-pass` refused every person who is not a hub owner with
  403; they now pass a verified person on, and `approval_resolve` and
  `approval_pass_revoke` decide by the role, as they already did. The approval's
  page (`approver` in `GET /api/approvals/{id}`) reports that same rule. Agents
  are still refused at the endpoint. An organization with the default
  `allowed_profiles` gives its owner the `lead` profile, which still cannot
  decide approvals.
- The Needs you page tells a person with read-only access that nothing waits for
  them there, instead of showing a load error.
- A pending approval shows more about what it asks (task #3408,
  `docs/attention.md`). For `task_delete`: the title and status of the task and
  how many subtasks would go with it. For every request of an agent with a
  recorded id: what its live sessions say they are doing, marked as the agent's
  own words. Both are for display only, in `display.effect` and
  `display.requester` of `approval_pending` and `GET /api/approvals/{id}`; the
  approval still binds the call's arguments alone.
- Added exact run-attempt provenance binding (`attempt_binding.v1`, `#3397` S2):
  `deliverable_revise`, `session_handoff_seal`, `policy_authorization_record`,
  `git_merge_task`, and forge `close_merged` now validate and carry
  `(run_id, attempt, fence, binding_origin)` under R5 (`run_credential`,
  `live_run`, `carried_from_revision`, `operator_cited`), refusing non-operator
  citations of ended/fenced runs (`run_attempt_not_live`) and conflicting tuples
  (`run_attempt_mismatch`).
- Added clear structured export of `agent.dispatch.transition` (when free-text
  fields are empty), `v5` `recorded_run_*` artifact index fields, and offline
  `ua-verify` `attempt_trace` four-state verification (`proven-match`,
  `hub-assertion`, `mismatch`, `missing-legacy`) enforced alongside
  `policy_trace` under `--require-proven-match`.
- Check distinct agent identities, shared tasks and private note visibility
  through the factory fixture's HTTP router across two organizations
  (task #3429).
- The Approvals page is now **Needs you** (task #3407, `docs/attention.md`; same
  address). It opens with one list of what waits for the signed-in person:
  approvals they may approve, open questions, answered in place, and tasks that
  name them as next owner or are in the `operator-only` lane. New read-only
  `coordination_manage` action `needs_you`, for verified people only, with a
  total per source; a source that cannot be read is named. The Agents page shows
  what each session says it is doing. `/api/events/stream` accepts `channels`, a
  comma-separated list of up to 50 names, beside `channel_prefix`.
- Exercise a worker interruption between the disposable release target's
  commit and its reply, then verify retry and stale report handling through
  the factory scenario (task #3427).
- MCP `2026-07-28` `io.modelcontextprotocol/tasks` extension bridge (SEP-2663,
  Slice S4, task #3412, child of #3317): added `mcp_tasks_extension_enabled`
  (`UA_MCP_TASKS_EXTENSION_ENABLED`, default `false`); added
  `ToolDef::task_eligible` (default `false`) opting in only `dispatch_task`,
  `workflow_run`, `langgraph_workflow_run`, `run_cmd`, and
  `computation_execute`; added `Registry::start_deferred` so admission and
  pre-execution `approvals::gate` run before allocating task capacity; added
  tenant-scoped SQLite storage (`ua_store::mcp_tasks`, schema parts
  `mcp_tasks.v1` and `organization.v1.tools.mcp_tasks`) with hashed ownership
  digests only, 256 KiB payload capping, active concurrency caps (16 per owner,
  64 per org, 512 hub-wide), TTL expiry/pruning, and startup sweep of
  interrupted `in_process` tasks; added `ua_server::mcp_tasks::McpTaskBridge`
  wired into `UaMcp` (`discover`, `call_tool`, `get_task`, `update_task`,
  `cancel_task`) with strict `(org_id, owner)` isolation, same-org operator
  cancellation, and `tasks/update` approval non-bypass.
- Add a read-only SDK example that captures a hub-verified Actions run for
  the reviewed commit in the software factory drill (task #3420).
- Agents can ask a person something and keep working (task #3406,
  `docs/attention.md`). New `coordination_manage` actions: `question_ask`,
  `question_list`, `question_take_default`, `question_withdraw` and
  `question_answer`. Only a verified person answers. The answer is mailed from
  `hub-questions` to the asking session, else to the agent holding the task,
  else to the asker, and approves nothing. A session whose work all waits on
  an open question has `activity` `waiting_on_person`. Schema parts
  `questions.v1` and `organization.v1.questions` add `agent_questions`; the
  `agent.question.*` events never hold the question or the answer.
- Add a disposable release target for the software factory drill. It records
  each call and returns the original receipt on a retry (task #3419).
- Control Center React Knowledge Graph views (task #3409, Slice 7A of #2671 —
  completes 100% React Control Center navigation): added `/ui/app/kg`,
  `/ui/app/kg/entities/{id}`, `/ui/app/kg/review`, and `/ui/app/kg/graph`
  routes with Classic view fallbacks and emptied `CLASSIC` in `router.tsx`;
  local/global `kg_search` with bounded episode lookups (cap 32) and
  independent overview panels (`kg_ontology_get`, `kg_review_queue`); entity
  detail with `resolved_from` survivor banners, predicate-grouped facts,
  world/record-time timeline, and React cross-surface neighbour links; governed
  review queue with explicit click-only `kg_fact_review`, `kg_entity_merge`,
  and `kg_ontology_publish` actions (per-call CSRF, `202` pending-approval
  banners linking to `/ui/app/approvals/{id}`, and inline `403` refusals);
  pure-React JSX inline-SVG `kg_path` and `k_hop` (`graph_traverse`) renderer
  capped at 36 nodes / 72 edges with strict `safeSegment` / `safeInternalHref`
  validation; verbatim untrusted-data framing on all four screens; 401 cache
  clearing out of every `Promise.allSettled` helper; tightened the `Activity`
  `auth_revoked` 20-repeat race regression test; updated `docs/ui.md`; and
  rebuilt embedded assets in `crates/ua-server/static/app/`.
- Sessions say what they are doing (task #3405, `docs/attention.md`).
  `task_claim` takes an optional `session_id` and shows the claimed task on
  that session. The new `coordination_manage` action `session_status_set` sets
  a session's task and a one-line `doing`. `session_list` and `agent_context`
  return `doing`, `doing_at` and a computed `activity`. Schema part
  `sessions.v3.doing` adds two columns; a changed value appends
  `agent.session.status`, which never holds the line itself.
- MCP `2026-07-28` OpenTelemetry GenAI MCP server spans, SEP-414 trace
  propagation, and OAuth CIMD dual-mode coverage (task #3403):
  - Pinned OpenTelemetry Semantic Conventions (`OTEL_MCP_SEMCONV_VERSION =
    "1.39.0"`, `OTEL_SEMCONV_SCHEMA_URL =
    "https://opentelemetry.io/schemas/1.39.0"`) on exported OTLP `Resource`
    metadata in `ua-server` behind `--features otel`, keeping `rmcp` spans
    excluded from export.
  - Added `attach_mcp_parent` extracting W3C `traceparent`/`tracestate` from
    JSON-RPC `params._meta` (SEP-414) first with HTTP header fallback, gated to
    authenticated callers only (`#3041`).
  - Instrumented `UaMcp` handlers (`server/discover`, `tools/list`,
    `tools/call`, `resources/list`, `resources/templates/list`,
    `resources/read`, `prompts/list`, `prompts/get`) with compliant `mcp.*` and
    `gen_ai.*` server span attributes, hashed 16-hex `mcp.session.id` digests,
    template-only `mcp.resource.uri`, bounded tool/prompt/error names, and
    optional `ua.mcp.mrtr_round` without exporting raw tokens, session IDs,
    handles, `requestState`, arguments, results, or query strings.
  - Added end-to-end OAuth CIMD + PKCE `S256` dual-mode `2026-07-28` tests and
    updated `docs/mcp.md`, `docs/telemetry.md`, and `docs/auth.md`.
- Control Center React Memory, Computations, and Activity views (task #3392,
  Slice 6A of #2671): added `/ui/app/memory`, `/ui/app/memory/{id}`,
  `/ui/app/computations`, `/ui/app/computations/{id}`, and `/ui/app/activity`
  routes with navigation links and Classic view fallbacks; read-only memory
  search/list and detail (`memory_get` with `count_access: false`, untrusted
  content framing, `superseded_by` and `computation:` cross-links); attested
  computations preserving the fail-closed display gate, 401 rethrow out of
  `Promise.allSettled`, click-only `computation_verify` with `202` pending
  approval banners, and React computation links from Approvals; Activity
  newest-page backfill (`event_log_query`), `fetch()` + `ReadableStream` SSE
  live stream over `/api/events/stream` handling dynamic channel names,
  `sdk.*` untrusted labels, `gap` warnings, and terminal cache clearing on
  `401`/`auth_revoked`, plus click-only `event_log_verify`; Vitest coverage,
  updated `docs/ui.md`, and rebuilt embedded assets in
  `crates/ua-server/static/app/`.
- Wired opt-in RFC 6962 SHA-256 Merkle checkpoints (`ledger/merkle.json`,
  `ua.evidence.merkle.v1`) into `ua.evidence.bundle.v4` export, offline DSSE
  signing, and unified offline verification, and enforced strict 64 lowercase
  hex `manifest.files` digests in `v4` (task #3390, Slice S4b + #3384 Part 2):
  - **Opt-in `--merkle` export (`v4` only; `v3` default unchanged):**
    `ua evidence export --format v4 --merkle` and `evidence_bundle_export`
    (`format: "v4"`, `merkle: true`) build an RFC 6962 SHA-256 Merkle tree over
    the exact exported JCS row bytes of `ledger/events.jsonl` (including
    redacted stubs while `entry_hash` preserves the ledger hash form), emit
    canonical JCS `ledger/merkle.json` with deterministic inclusion proofs for
    high-value events, record `manifest.merkle`, and include
    `ledger/merkle.json` in `manifest.files` and DSSE attestation subjects.
    Passing `--merkle` / `merkle: true` on non-`v4` exports fails closed with
    `merkle_requires_v4`.
  - **Unified Merkle verification & pinned prior heads:** `ua-verify` (Core and
    Extended) and `ua evidence verify --bundle` verify `ledger/merkle.json`
    roots (`merkle_root_mismatch`), inclusion proofs
    (`merkle_inclusion_invalid`), consistency proofs
    (`merkle_consistency_invalid`), metadata consistency with `manifest.merkle`
    (`merkle_metadata_mismatch`), malformed schemas (`invalid_merkle_file`),
    inconsistent file/manifest declarations (`missing_required_file`,
    `unexpected_bundle_file`), and verifier-pinned prior Merkle heads via
    `--pinned-merkle-size` / `--pinned-merkle-root` or `pinned_merkle_heads` in
    `--trust-file` (`pinned_merkle_mismatch`, `shortened_merkle_tree`).
    `"merkle_consistency"` is dropped from `verdict.not_checked` only when a
    pinned prior Merkle head is supplied and verified;
    `"external_transparency_log"` and `"rfc3161_timestamp"` remain honestly in
    `not_checked`.
  - **Strict `v4` `manifest.files` hex digests (#3384 Part 2):** Both the
    offline verifier (`ua-verify`) and the offline signer (`build_v4_subjects`,
    `build_v4_statement`, `build_v4_attestation_statement`, and
    `ua evidence sign --bundle`) enforce strictly 64 lowercase ASCII hex
    characters on every `manifest.files` digest in `ua.evidence.bundle.v4` (no
    whitespace padding, no trimming, no uppercase hex; refused with
    `invalid_file_digest`). Formats `v1`–`v3` remain unchanged.
  - **Frozen vectors, parity ratchet, and spec:** Added 8 deterministic `v4`
    vectors under `spec/evidence/vectors/v4/` (`v4-valid-hub-merkle`,
    `v4-merkle-root-mismatch`, `v4-merkle-inclusion-tamper`,
    `v4-merkle-consistency-tamper`, `v4-merkle-pinned-mismatch`,
    `v4-merkle-shortened-tree`, `v4-padded-file-digest`,
    `v4-uppercase-file-digest`) plus Merkle trust pins, updated
    `spec/evidence/SPEC.md` (§14.2, §14.4–§14.5) and `docs/evidence-export.md`,
    and expanded parity and bundle-level refusal tests.
- Control Center React Plans, Delegations, Agents, Messages, and Costs views
  (task #3385, Slice 5A of #2671): added read-only `/ui/app/plans`,
  `/ui/app/plans/{id}`, `/ui/app/delegations/{id}`, `/ui/app/agents`,
  `/ui/app/messages`, and `/ui/app/costs` routes backed by governed
  `plan_list`, `delegate_list`, `plan_get`, `delegation_manage`, `agent_list`,
  `session_list`, `message_list`, and `cost_rollup` tool calls over
  `/api/tools/{name}` with per-call CSRF tokens, URL-synced filters with
  unknown-enum normalization, parallel `Promise.allSettled` independent panel
  refusal alerts on Plans and Agents, distinct 403 vs 404 detail error states,
  client-side canonical positive-integer validation and recursive secret-key
  redaction on delegation details, verbatim read-only mail banner and
  newest-first HTML-escaped message bodies, exact micro-USD formatting and
  incomplete-run indicators on Costs, React navigation and `RunDetailPage`
  delegation cross-links, Classic view fallback links, Vitest coverage, and
  rebuilt embedded assets in `crates/ua-server/static/app/`.
- MCP `2026-07-28` MRTR `input_required` approval transport (SEP-2322, Slice S3,
  task #3381, child of #3317): added `mcp_mrtr_approvals_enabled`
  (`UA_MCP_MRTR_APPROVALS_ENABLED`, default `false`); enabled `rmcp`
  `request-state` and `elicitation` features in `ua-server`; added
  `ua_server::mcp_mrtr` with process-scoped CSPRNG HMAC-SHA256
  `RequestStateCodec` sealing over non-secret metadata
  (`{ approval_id, gate_tool, round, expires_at_ms }`), associated-data binding
  over `(org_id, owner_key, principal_digest, tool_name, keyed HMAC-SHA256 of
  canonical args)`, TTL clamped to `min(approval_pass_ttl_hours, 15 minutes)`,
  and a 3-round cap (`MAX_MRTR_APPROVAL_ROUNDS = 3`). Eligible `2026-07-28`
  requests advertising `elicitation.url` with a valid configured `public_url`
  receive `resultType: "input_required"` pointing strictly to
  `{public_url}/ui/approvals/{approval_id}` (never `Host` or
  `X-Forwarded-Host`); missing/invalid `public_url` falls back cleanly to
  `structured_error(approval_required)` while incrementing
  `mrtr_missing_public_url_fallbacks` and emitting a structured warning log.
  Client `inputResponses` is never trusted as an approval; every retry
  re-enters `Registry::call` -> `approvals::gate` in SQLite, `"decline"` /
  `"cancel"` ends the loop without executing, and invalid/tampered/expired/
  mismatched `requestState` fails closed with JSON-RPC `-32602`.
- Control Center React Runs and Routines views (task #3380, Slice 4A of #2671):
  added read-only `/ui/app/runs`, `/ui/app/runs/{id}`, and `/ui/app/routines`
  pages backed by governed `run_list`, `run_get`, and `routine_list` tool calls
  over `/api/tools/{name}` with per-call CSRF tokens, URL-synced Runs filters
  (agent, kind, client-side status over the newest 200 runs), client-side
  `run_id` length validation (`<= 128`), recursive secret-key redaction in run
  detail fields matching `ui/mod.rs`, routine fire receipt tables with task and
  workflow-run links, React navigation links, Classic view fallback links,
  Vitest coverage, and rebuilt embedded assets in
  `crates/ua-server/static/app/`.
- React Control Center Work parity (`/ui/app/work`): added inline task creation
  (`task_add`), the guided `?example=welcome` flow and two-assistant handoff
  prompts, full task metadata and untruncated notes via `platform_object_get`,
  diff-only task editing (`task_update`, including `clear_due_at`), appending
  notes, threaded comment reply metadata, and full dependency management
  (`dependency_list`, `dependency_add`, `dependency_remove`, and incoming
  `graph_neighbors` blockers) using existing governed tools.
- Added opt-in Evidence Bundle v4 (`ua.evidence.bundle.v4`) export, offline
  DSSE/in-toto signing, SPKI PEM key export, unified verification, and pinned
  bundle vectors (task #3376, Slice S3 of #3318):
  - **Opt-in export (`v3` default unchanged):** `ua evidence export --format v4`
    and `evidence_bundle_export` (`format: "v4"`) emit `ua.evidence.bundle.v4`
    bundles serialized with RFC 8785 safe-integer JCS (keeping `entry_hash` and
    `ua.evidence.checkpoint.v1` digests in ledger hash form, and refusing
    out-of-safe-range integers with `integer_out_of_safe_range` and floats with
    `unsupported_json_float`).
  - **Offline DSSE signing & SPKI PEM export:** `ua evidence sign --bundle`
    writes `<bundle>/attestation.dsse.json` for `v4` bundles using canonical
    JCS in-toto Statement v1 (`predicateType:
    "https://anonb3ll.dev/evidence/bundle/v4"`) and PureEdDSA over raw DSSE PAE
    bytes (keeping `manifest.sig` for `v1`–`v3`), enforcing
    `manifest.canonicalization == "rfc8785-jcs"` and full bundle-file JCS
    canonicality before signing. Added offline `ua evidence key-export-pem`
    (`--key-file` or `--public-key`) emitting RFC 8410 Ed25519 SPKI PEM without
    opening or creating a hub database (built to the DSSE v1.0, in-toto
    Statement v1, and RFC 8410 SPKI formats; not yet tested directly with the
    `cosign` binary).
  - **Unified verification & handoff:** `ua-verify` (Core, Extended, and
    `handoff`) and `ua evidence verify --bundle` verify `v4` bundles including
    byte-for-byte RFC 8785 safe-integer JCS enforcement across `manifest.json`
    and every listed structured JSON/JSONL file (`bundle_not_canonical_jcs`,
    `integer_out_of_safe_range`, `unsupported_json_float`, explicitly excluding
    opaque `anchor/commit` and unhashed `producer.json`),
    DSSE envelope/PAE/statement canonicality, subject bijection, full
    `verify_predicate_matches_bundle` cross-checks, Check 1–12 and Check 10b
    attested computations, legacy `manifest.sig` ignorance, and honest
    `not_checked` reporting (`merkle_consistency`, `external_transparency_log`,
    `rfc3161_timestamp`).
  - **Spec, vectors, and docs:** Frozen deterministic `v4` bundle vectors in
    `spec/evidence/vectors/v4/bundles/` and `expected.json`, updated
    `spec/evidence/SPEC.md` (§14), `docs/evidence-export.md`, and
    `docs/evidence-v4-design.md` with the settled `predicateType` URI.
- Pure-Rust RFC 6962 / RFC 9162 Merkle tree primitives and pinned vectors in
  `crates/ua-verify` (task #3375, Slice S4a of #3318): added `ua_verify::merkle`
  with domain-separated SHA-256 `leaf_hash`, `node_hash`, `mth`,
  `mth_from_hashes`, `mth_hex`, inclusion proof generation and bit-walk
  verification (`PATH(m, D[n])`), consistency proof generation and verification
  (`PROOF(m, D[n])`), and `UaV4MerkleFile` (`ua.evidence.merkle.v1`)
  verification against canonical leaf bytes and optional `PinnedMerkleHead`
  anchors with zero new crate dependencies. Added pinned MTH, inclusion, and
  consistency test vectors in `spec/evidence/vectors/v4/merkle.json` and
  exhaustive round-trip and tamper tests in
  `crates/ua-verify/tests/merkle_vectors.rs`.
- Added Evidence Bundle v4 cryptographic canonicalization and attestation
  primitives to `crates/ua-verify` (task #3373, Slice S2 of #3318):
  - `ua_verify::jcs`: RFC 8785 JCS for the `v4` schema (UTF-16 code-unit key
    sorting and safe integers in `[-(2^53 - 1), 2^53 - 1]`; floating-point
    numbers are refused with `unsupported_json_float` and out-of-range integers
    with `integer_out_of_safe_range`), adding zero new dependencies.
  - `ua_verify::dsse`: DSSE v1.0 envelope types, a single shared `dsse_pae`
    builder for signing and verification, strict RFC 8032 PureEdDSA
    verification over raw PAE bytes, in-toto Statement v1 and `UaV4BundlePredicate`
    validation (with one consistent `invalid_attestation_envelope` refusal code
    for bad base64 in `payload`, duplicate `keyid` refusal, revoked co-signer
    reporting, and `manifest.sig` ignored for `v4`), and zero-dependency SPKI
    Ed25519 PEM encoding/decoding.
  - Pinned primitive vectors in `spec/evidence/vectors/v4/primitives.json` and
    blocking invariant tests in `crates/ua-verify/tests/{jcs_vectors,dsse_vectors}.rs`.
    Existing `v1`–`v3` bundle export and verification are unchanged.
- MCP `2026-07-28` sessionless context handles (Slice S2, task #3368, child of
  #3317): added `mcp_stateless_handles_enabled`
  (`UA_MCP_STATELESS_HANDLES_ENABLED`, default `false`); added SQLite schema
  parts `mcp_handles.v1` (`mcp_handle_keys` + `mcp_context_handles`) and
  `organization.v1.tools.mcp_handles`; implemented `McpHandleRegistry` with
  HMAC-SHA256-authenticated `uah_<id>.<mac>` handles, constant-time
  verification, persisted signing key across hub restarts, per-process
  `Zeroizing` live-handle cache with serialized mint/rollback coordination,
  single-live-handle enforcement (`409` / `-32020` on explicit
  `X-UA-Context-Handle: new` or `profile_activate` after restart, while plain
  `session_start` without a handle header runs without a handle and adds
  `context_handle_note`), sliding idle expiry (60 s write throttle) + 24 h hard
  cap + 4,096-handle LRU cap; wired explicit opt-in issuance, fail-closed `400`
  / `-32602` anti-downgrade validation, HTTP `500` / `-32603` fail-closed
  storage error reporting (preserving the live cache entry), `hdl:` approval
  anchor liveness checks in `ua_store::approvals::session_anchor_is_live`, and
  immediate handle revocation on `session_end`, `restore --revoke-sessions`
  (both full and sessions-only/rehearsal modes), and agent lifecycle transitions
  (`agent_pause`, `agent_terminate`, `agent_retire`, `agent_forget`) via shared
  `principal_digest`.
- Dual-mode MCP `2026-07-28` outbound `mcp_gateway` client (task #3364, child of
  #3317): `mcp_gateway` now probes downstream Streamable HTTP and stdio MCP
  servers with `2026-07-28` (`server/discover`, per-request `_meta`, and
  SEP-2243 `Mcp-Method`/`Mcp-Name` headers, sessionless over HTTP) and falls
  back to the legacy `initialize` + `Mcp-Session-Id` handshake (`<= 2025-11-25`)
  when the downstream returns a `server/discover` version list without
  `2026-07-28`, returns any JSON-RPC error other than the modern rejections
  `-32020`/`-32021` (covering servers such as Go SDK v1.0.0 that return code
  `0`), or (on stdio) closes immediately or stays silent past the bounded probe
  timeout (`min(10 s, timeout / 2)`), re-verifying `binary_sha256` before the
  second stdio start. Transport/HTTP failures (`401`/`403`/`429`, non-JSON
  `5xx`) and modern rejections (`-32020`/`-32021`) fail closed without fallback,
  while preserving `address_scope` pinning, managed secret redaction, write
  approval binding, `tool_sha256` drift enforcement, and the 20-page
  `tools/list` cap.
- MCP `2026-07-28` dual-mode foundation (Slice S1, task #3363, child of #3317):
  upgraded `rmcp` from `=3.11.0` to `=3.12.1`; added `mcp_protocol_2026_enabled`
  (`UA_MCP_PROTOCOL_2026_ENABLED`, default `true` as an off-switch; turning it
  off restricts `/mcp` to `<= 2025-11-25` and requires already connected
  `2026-07-28` clients to reconnect) while preserving `2025-06-18` /
  `2025-11-25` sessionful behavior unchanged; implemented
  `UaMcp::supported_protocol_versions` and `UaMcp::discover`
  (`cacheScope: "private"`, numeric `ttlMs: 300000`, `serverInfo`, multi-org
  stdio fail-closed check); enforced fail-closed HTTP `400` rejection on
  cross-mode header mixing (`2026-07-28` + `Mcp-Session-Id`), disabled
  `2026-07-28` requests, and missing stateless protocol metadata; and added
  dual-mode `server/discover` + `2025-06-18` fallback negotiation to
  `McpProbeClient` (`ua connect --check`, `ua ops usage`).
- Require an active (non-suspended) organization inside `skill_registry` `install` audit writes (before swapping staged files into place) and close remaining in-transaction active-organization write-gate gaps across `ua-graph` (`code_links`), `kg_model_extract`, `approvals`, `deliverables/files`, `relay`, `node_queue/acceptance`, `workflows`, `evidence` (`state_sync_verify`), and `governance/lifecycle` (`agent_rename`) (#3362).
- Require an active (non-suspended) organization inside `ua-graph` write paths (`communities`, `entity`, `facts`, `ingest`, `interchange`, `merge`, `ontology`, `write`), `skill_registry` / `skill_sources` write transactions, and `code_views::refresh` / `code_views::mark_refused`, while keeping `ua-graph` read paths (`query.rs`) and `MigrationGraph` backfills on the existence-only check (#3360).
- Cap the SQLite WAL file size on reset (`PRAGMA journal_size_limit = 33554432`) on the writer connection so long-reader spikes are truncated back down instead of remaining at their high-water mark (#3359).
- Update `system_doctor`'s `database` check to run a non-blocking `PRAGMA wal_checkpoint(PASSIVE)` probe and degrade on uncheckpointed WAL pages rather than file size alone, noting when a large WAL file only reflects a past peak (#3359).
- Enable `flaky-result = "fail"` in `.config/nextest.toml` `[profile.ci]` after verifying four consecutive override-free CI runs (29,066 test executions across 32 shard JUnit reports, 0 flaky), so retries remain diagnostic without hiding new flakes (#3357).
- `system_doctor` `search_provider` check now shares `web_search`'s configuration and keyless DuckDuckGo (`ddg`) provider resolution instead of reporting `DORMANT` when no API key is set (#3356).
- Removed the per-test `nextest` `ci` retry overrides after verifying both historical flake causes were resolved and removing wall-clock sleep jitter from the `events` burst re-check test (#3347).
- Added an OAuth sign-ins view (`/ui/app/sign-ins`) to the React Control Center listing active OAuth grants with client name, agent label, scope, and last use, with one-at-a-time revocation through `oauth_device_manage` (#3353).
- Recorded per-grant `last_used_at` on `oauth_grants` (`oauth.v4.grant_last_used_at`) and allowed verified org operators (using the existing `holds_org_operator` + live browser session fence authorization) to revoke an OAuth grant directly without a self-approval deadlock (#3353).
- `ua connect --check` now verifies RFC 9728 and RFC 8414 OAuth discovery readiness on `--auth oauth` harness configurations instead of failing with HTTP `401`, ignores ambient `UA_TOKEN` unless `--token-env` or `--token-file` is passed explicitly, and still runs the full MCP handshake when an explicit token override is supplied (#3352).
- `fs_symbol_history` lists the vault notes that name the code in backticks,
  for callers that may search the vault (task #3334).
- `coordination_manage(action="code_index_forget")` lists indexed workspaces the
  hub is no longer configured to read, and lets an operator drop the index of
  one by name (task #3354).
- Code links forge pagination tests (task #3322): added fake-forge HTTP
  integration tests in `crates/ua-tools/tests/code_links.rs` covering two-page
  commit listings (100 + 25 files recorded exactly once with zero duplicates or
  drops) and cross-page `merge_too_large` refusal past `MAX_FILES_PER_MERGE`
  with early pagination stop and zero partial links written.
- Added org-scoped resolver index `idx_approvals_org_resolver` on
  `approvals(org_id, resolved_by, id)` via schema part
  `approvals.v8.resolver_index` (keeping `idx_approvals_org_status` intact),
  letting `GET /api/platform/provenance-graph?query=by_human` read one
  resolver's approvals newest-first without a temporary B-tree on both fresh
  and upgraded stores (task #3297 item 2).
- Added a 30-second per-request SQLite wall-clock deadline (`progress_handler`
  on `Db::read_mut_async`, always cleared on exit or panic) to
  `GET /api/platform/provenance-graph`, returning `503` with
  `code: "query_deadline_exceeded"` when a slow read exceeds its budget
  (task #3297 item 3).
- Added partial expression index `idx_approvals_org_resolver_window` on
  `approvals(org_id, resolved_by, COALESCE(resolved_at, updated_at, created_at), id) WHERE status IN ('approved', 'consumed')`
  via additive schema part `approvals.v9.resolver_window_index` (keeping
  `idx_approvals_org_status` and `idx_approvals_org_resolver` intact), and
  split the optional `since`/`until` predicates in
  `approved_task_ids_for_resolver` so windowed `query=by_human` reads
  range-seek the expression index in reverse effective-timestamp order without
  a temporary B-tree and count only in-window accepted approvals against the
  2,000-row cap (task #3297 follow-ups).
- `fs_contracts` (task #3289): which code serves an HTTP route and which code
  calls it, within and between the repositories a caller may read, and where
  environment names are set and read. Rust, Python, TypeScript, JavaScript and
  Go. `orphans=true` lists routes without a use and calls without a route. It
  covers the workspace and `read_roots`; views elsewhere are only counted.
  Hosts, queries and path segments that look like keys are never stored, nor
  are the values and defaults written with an environment name. A default handed
  over in another way (returned by a later statement, or given to a helper whose
  name does not say `env`) is indexed like any other string if it is a path. See
  [docs/code-intelligence.md](docs/code-intelligence.md#contracts-between-repositories-cg7).
- `ua code bench --contracts` scores it over two repositories.
- Shared token budgeting (`max_tokens`), stateless index-bound continuation
  cursors (`cursor`), and lossless tab-separated `format: "compact"` output
  across `fs_call_graph`, `fs_reference_candidates`, `fs_search_symbols`, and
  `fs_list_symbols` (code graph CG5, task #3287): trims only whole rows while
  preserving counts, `degraded_reasons`, and `absence`, refuses budgets too
  small for one row with the exact minimum needed, refuses `cursor` with
  `fs_call_graph(to=...)` as well as cross-tool, mismatched-query, and
  post-reindex cursors, and leaves default answers byte-for-byte unchanged when
  none of the three arguments is set.
- `ua code bench` now measures `format: "compact"` answer tokens alongside
  default JSON tokens (`tokens.compact` and `tokens.compact_ratio`) and records
  the fixture results in `docs/evals/code-bench.md`.
- "Why is this code the way it is?" (task #3286): when a pull request that a
  task links is merged, the hub records which functions and types the merge
  changed. The new read-only tool `fs_symbol_history` takes a symbol or a path
  and returns the tasks that changed it, newest first, with commit, goal, runs
  and approvals, then the notes that name it and the facts drawn from them, all
  cited. `context_pack` adds the same history for code named in backticks.
  `system_doctor` gains a `code_links` row, and `coordination_manage` gains
  `code_links_withdraw` and `code_links_retry` for operators. Earlier merges are
  not filled in. See `docs/graph.md`, "Code symbols".
- Memory notes index the code names they hold in backticks (task #3286). Run
  `ua memory backfill-entities --org <id>` once to index older notes.
- Worktrees in the code index (task #3285): `fs_index_symbols` on a worktree
  gives it its own view, and files it has in common with another checkout of
  the repository are stored once. A path in a worktree is answered from that
  worktree, and moving the main checkout does not change it. Answers name the
  `view` they came from. `fs_search_symbols` takes an optional `path`.
- Code answers say whether the index is behind (task #3285): every tool that
  reads the code index compares the files its question covers with the disk
  first and returns `freshness` with `current`, `stale` or `unknown`, counts
  and paths. It writes nothing; run `fs_index_symbols` when it says `stale`.
- `[code_index] refresh_secs` (task #3285) refreshes the checkouts that are
  already indexed in the background, at most 500 parsed files at a time. It is
  off by default.
- `fs_change_impact` (task #3284): send a diff, applied or not, or a list of
  files, and get the declarations it changes, their callers by distance and the
  tests that reach them. What could not be compared or was left out is said,
  and an answer never claims that a change is safe. `ua code bench` scores it.
- `fs_call_graph` (tasks #3283, #3288): who calls a symbol, what it calls, and
  one call chain between two symbols, from the code index. Each row is `scoped`
  (one declaration fits) or `syntactic` (only the name matches), test callers
  are marked, and everything left out is counted. `fs_index_symbols` stores
  call sites and imports in new tables (`code.v3.calls`) and reads files
  indexed before this once more.
- `ua code bench` (task #3288): caller recall and precision, index cost and
  answer size on a labelled source tree. The fixture's floors gate CI.
- Early test results on pull requests (task #3270): the `likely-tests` CI job
  runs the tests a change most likely breaks, picked by
  `scripts/likely-tests.py`, beside the full shards. The merge gate is
  unchanged.
- React Control Center approvals inbox (`/ui/app/approvals`) and detail
  (`/ui/app/approvals/{id}`) screens with live SSE updates
  (`agent.approval.`), offline poll fallback, client-asserted caller provenance
  labelling, separate attestation receipt strip, and second-approval parked
  state handling (task #3263).
- `POST /api/action/approval-pass` compat route (`approval_pass_revoke`,
  verified human only, CSRF-protected, unknown fields refused) and
  `reusable_passes` on `GET /api/approvals` (task #3263).
- `ua kg bench` now includes the live `extraction` section (task #3257 Slice S3):
  ingests synthetic memory notes (organization-visible, private, and
  non-default organization) and vault notes through `kg_ingest` on a scratch
  hub, checks hash-gate idempotency on unchanged re-ingest, scores structural
  entity and episode-cited fact precision and recall against `floor.json`
  (1.0 / 1.0, above the 0.98 / 0.95 gate), and folds private and
  cross-organization extraction isolation checks into `leaks`. All six
  `ua kg bench` sections are now live.
- `GET /api/platform/provenance-graph` now serves the derived read-only
  `schema_version: "1.0"` provenance graph over `evidence_report` in a single
  pass with one ledger chain verification per request (task #3257 Slice S2,
  zero schema changes and zero new MCP tools): governed through
  `event_log_query`, org-scoped with `EventReader` visibility, rejecting
  unknown and cross-mode parameters (`400`), supporting task/project/time-window
  scope (reporting applied `limit`), `query=by_human` (bounded to 2,000
  accepted approvals for that resolver via exact historical `resolved_by`
  lookup in `ua-store`), and `query=by_release` (up to 100 deduplicated sorted
  task IDs, reporting `omitted_task_count` without naming hidden IDs), with
  deterministic `canonical_hash` and `scope_hash`.
- Agent sandbox rows (task #3255): `ua doctor` and `system_doctor` say
  whether the sandbox of each installed agent harness (Codex, Claude Code) is
  on, partly on, off or unknown, and which setting says so. The check is
  read-only, prints no settings contents, and `ua doctor --strict` does not
  count it. A Codex `requirements.toml` makes its row unknown, and the Claude
  Code row says when a command can be retried outside the sandbox.
- `task_update` now accepts an optional `run_usage` object and records it
  atomically into `cost_events` (`source = "harness_reported"`) in the same
  write transaction with no schema change, enforcing `cost_record` profile
  permission, the run fence, and matching budgets (task #3249 item (b)).
- Added optional `--identity-map <json-path>` to `ua import python-hub` (`IdentityMap`: `label_map`, `register_retired`, `register_agents`) so operators can fold legacy nonconforming agent labels and pre-register retired automation or dormant roster labels before `identity.v1.backfill` runs without modifying `event_log` or storing deployment labels in source (#3241).
- Implemented C3c Slice 3 bounded single-step `repeat` (`docs/workflow-graph.md` §5b, #3232): added `repeat.over` and `repeat.until` (`max_iterations` in `1..=16`, static total execution cap `256`, cumulative `8 MiB` run output cap, canonical digest normalization, `loop.index`/`loop.item`/`loop.prev` substitution, explicit `idempotency_arg` guard requiring `{{ loop.index }}`), per-iteration approval payload binding (`iteration: k` on repeated steps only), empty `over` `repeat_stop` skip and scope reconstruction, mid-repeat resume, and per-iteration G4 deterministic replay keys (`wf:{run_id}:{step}:{k}`).
- React Control Center, first page (task #3231): `/ui/app/work` lists tasks as
  a sortable table or a board, keeps filters and the open task in the URL,
  shows notes, comments and dependencies, changes status, adds comments and
  updates live. It is built from `web/`, embedded in the binary, and sits
  beside the existing pages. Building the hub needs no Node.
- Implemented C3c Slice 2 workflow skip persistence and conditional steps (`docs/workflow-graph.md` §§4-5, #3230): added `when: { step, is }` (`done | failed | skipped`) validation and digest binding, deterministic fixed-point persistence of `workflow_node_skips` (`need_failed`, `need_skipped`, `condition`) via lease-fenced `ua_store::workflows::record_skip` (`agent.workflow.step_skipped`), `report.skips` (omitted when empty for linear parity), and natural (non-seeded) L41/L42 terminal-failure resume and reconciliation tests.
- Added `docs/steering-halts.md`: design note for automated steering halt/cancellation rules (`silence_watchdog`, `duplicate_claim_guard`) covering safety boundaries, composite silence signals, deterministic duplicate-claim winner/loser precedence, board-claim griefing immunity, three-phase stop confirmation, circuit breaker, schema/audit contract, and slice plan (#3226).
- Implemented steering halts Slice 1 (telemetry, schema, and `warn`-only mode with zero cancellations): added `dispatch.v7.output_activity` (`dispatch_runs.last_output_at` stamped alongside lease renewal when child output advances), `organization.v3.steering_halt` (`org_settings_update` opt-in settings defaulting off / `warn`), `steering.v2.actions` + `organization.v1.steering_actions`, `agent.steering.halt` clear evidence export schema, and `warn`-only `silence_watchdog` and `duplicate_claim_guard` detectors (#3226).
- Implemented C3c + G4 Slice 1 (`docs/workflow-graph.md` §4 & §5c, tasks #3224 and #3208):
  - Added `crates/ua-store/src/workflows.rs` with the shared additive schema slot `workflows.v4.graph_and_attempts` (`workflow_checkpoints.iteration`, `workflow_node_skips`, `workflow_step_attempts`) and `organization.v1.workflows_v4`, migrating all 11 workflow engine SQL sites out of `ua-tools` and moving workflow ledger events (`agent.workflow.*`) to the run's own organization partition (retiring `workflows/engine.rs` from `sql_guard` and `org_guard::LEGACY_DEFAULT_EVENT_FILES`).
  - Added `ToolDef::idempotency_arg` and declared `idempotency_key` on `task_add`, `task_update`, `delegate`, and `memory_save`.
  - Added two-transaction lease-fenced write-ahead attempt logging (`workflow_step_attempts`) for state-changing workflow steps, deterministic `wf:{run_id}:{step_name}:{iteration}` idempotent replay (Case A), fail-closed `step_outcome_unknown` resume blocking (Case B), and terminal-failure precedence checks.
  - Added `workflow_step_reconcile` (`done` / `failed` / `not_run`, excluded from `STEP_TOOLS`, placed in `REVIEWER_DENIED_TOOLS` and `OPERATOR_ALLOWED_TOOLS` in `profiles.json`) and forwarded `report.code` on `indeterminate` runs in `langgraph.rs`.
- `message_list`, `coordination_manage(action="message_inbox")`, and `session_packet` (`prior_handoff`) now include `handoff_binding` on a bound handoff message when read by its verified recipient (honoring session restriction, non-sender/non-producer, non-superseded seal, and organization boundaries), omitting the field for all other readers so non-recipients see no difference before and after a seal (#3222).
- Approvals now record optional, strictly non-authoritative client-asserted
  caller provenance (`approvals.v7.caller_provenance`, `docs/approvals.md` §3,
  task #3186 Slice 1) from MCP `clientInfo` (Streamable HTTP, resumed sessions,
  and stdio), HTTP headers (`X-UA-Client`, `X-UA-Client-Version`,
  `X-UA-Harness`, or `User-Agent` fallback), CLI, Control Center UI, and Slack,
  with ingress secret stripping and label normalization, clear evidence-bundle
  export on `agent.approval.requested` and `agent.approval.consumed`, and
  `Client-asserted (unverified)` display on `/ui/inbox` and `/ui/approvals/{id}`.
- **Scoped reusable approval passes (`#3185` Slice 1, red tier):** Added opt-in, default-off (`approval_reusable_passes_enabled = false`) `session`-scoped reusable approval passes (`approvals.v6.reusable_passes`, `organization.v1.tools.approval_passes`, `organization.v4.approval_reusable_passes`). Eligibility requires both compiled tool opt-in (`ToolDef::reusable_pass_allowed`, set on the 7 bounded tools `board_post`, `computation_execute`, `git_worktree_add`, `python_lint_and_format`, `task_add`, `task_comment`, `vault_journal`; never combinable with `always_gated`, `secret_args`, or `gates_in_handler`) and explicit per-organization allow-listing via `org_settings_update(approval_reusable_pass_tools = [...])` (default `[]`). Enforces server-verified session anchors (`cred:` or `mcp:`, never raw `X-UA-Session`), resolved `(org_id, requester_kind, requester_id)`, unconditional refusal of self-grants (including for non-default `org_owner`), live approver/requester/session re-checks on every spend, per-use `agent.approval.consumed` ledgering, immediate revocation via `approval_pass_revoke` and Control Center `/ui/inbox`, and `export_schema.rs` allow-lists for `agent.approval.pass_granted` and `agent.approval.pass_revoked`.
- Attested computations Slice 1 (`computation.v1` + `organization.v1.computation`, deterministic `SqliteAttester` with zero-LLM 7-step fail-closed verification, salted `result_commitment` with 128-bit OS-CSPRNG `result_salt`, `agent.computation.{executed,verified,failed}` clear-export egress rules with `FieldType::Watermark`, and governed tools `computation_execute`, `computation_verify`, `computation_get`, `computation_list`) (task #3158).
- Attested computations Slice 2 (green tier): `"computation"` evidence ref kind in `memory_save`, `context_pack` attestation gating (`attested_computations` vs metadata-only `unattested_computations`, `stale_after` staleness flagging, and 128-bit fenced `## Attested Computations` hook rendering), and Control Center `/ui/computations`, `/ui/computations/{id}`, `/ui/computations/{id}/verify`, `/ui/inbox` attestation badges/refusal banners, and `/ui/memory/{id}` computation links (task #3158).
- Attested computations Slice 3a (red tier): `StoreDefinitionResolver` wiring org-governed `metric_definitions` (published, superseded, and retired pinned versions; drafts refused; `definition_lifecycle` surfaced beside verdicts) into `computation_{execute,verify,get,list}` and `context_pack`, custom `tool_calls` watermark replay, strict exact-key `ReceiptScopeSpec` parser separating `cost_operator` / `own_principal` from `tool_calls` unrestrictedness with dataset cross-checks, TOCTOU-free `metric_scope_on_conn` inside Path B write transactions, and attested `cost_events` execution (`cost_spend_microusd` and custom cost metrics). Also rejects `stale_after_days: 0` during `metric_import` (including `dry_run`) and refuses publishing older drafts even after a newer revision is retired (task #3158, follow-up to #3123).
- Attested computations Slice 3b (red tier): evidence bundle format `ua.evidence.bundle.v3` (`computations/definitions.json` with closed-enum `unavailable_reason` for older catalog versions, egress-withheld definitions, and non-default org custom definitions in hub bundles, `counts.computation_definitions`, `agent.computation.*` rows in `evidence/rows.jsonl`), offline `verify_computations` (Check 10b) + `BundleVerdict.computations` / `computations_detail` (refusing tampered definitions/verdicts while keeping authentic failed/unattested receipts at exit 0 with `Unverified` + warnings and omitted definitions at exit 0 with `Partial`), identifier egress-shape rejection on `metric_propose` / `metric_import`, and lockstep updates to `ua-verify` (core verifier + handoff corroboration) and `spec/evidence/SPEC.md` while keeping full `v1`/`v2` compatibility. **Compatibility:** verifiers from `v0.1.x` and earlier cannot read `ua.evidence.bundle.v3` bundles (they refuse fail-closed as `invalid_manifest`, exit 1, because `ManifestCounts` uses `deny_unknown_fields` and rejects `counts.computation_definitions` before format dispatch) (task #3158).
- Evidence bundles name who was assigned a task and who claimed it (task
  #3155): `agent.delegation.created`, `agent.delegation.claimed` and
  `agent.task.claimed` export in clear with typed fields only. Task titles,
  results and reasons stay hash-only stubs. A build of `ua evidence verify`
  from before this rule refuses a bundle that carries these rows (release
  0.1.1 already refuses any `ua.evidence.bundle.v3` bundle); `ua-verify`
  accepts it.
- Added Slice 1 declarative metric definitions, deterministic SQLite compiler, and read-only `metric_list` / `metric_query` tools (`crates/ua-store/src/metrics.rs`, `crates/ua-tools/src/families/metrics.rs`) covering the 6 first-wave operational metrics (`tasks_by_status`, `done_task_cycle_days`, `tool_call_count`, `tool_call_error_rate`, `delegation_completion_rate`, `approval_queue_pending`) with unconditional org/dataset/`CALL_SCOPE` visibility fences, `as_of`/`since` UTC canonicalization, Monday ISO UTC `time_grain`, deterministic `ORDER BY`/`truncated` grouped limits, `explain` mode, and lossless Apache Ossie `0.1.1` YAML/JSON export (#3123).
- Added org-governed declarative metric definitions (`metrics.v1`, `organization.v1.metrics`), the `metric_propose`, `metric_import`, `metric_publish`, and `metric_retire` tools (draft-only Ossie `0.1.1` YAML/JSON and OKF stage-2 Markdown import, verified-human `OrgAdmin` publication emitting `agent.computation.definition_published`, immutable historical versions queryable by `semantic_model_version`), and the built-in `cost_spend_microusd` metric in the `ua_hub_cost` semantic model with sticky-API effective billing and `cost_rollup` parity (`#3123` Slice 3).
- Releases carry the standalone evidence verifier on its own, as
  `ua-verify-<target>.tar.gz` for the same three platforms as `ua` (task
  #2999). Each archive holds the binary, a guide (`docs/verify-evidence.md`),
  the bundle specification and two sample bundles, one valid and one altered.
  `SHA256SUMS`, its signature and the build provenance cover it. `ua-verify
  --version` prints the version.
- User-defined session profiles Slice 1 (`[profile_definitions.<name>]` in `config.toml` with strict registry validation at startup, `ProfileCatalog` + exact capability subset containment replacing `Profile::rank()`, retirement of all 8 hardcoded `Profile::` behavioral sites into declarative constraints/actions, and unified `Registry::visible_to` + `Registry::admit` overlay resolution). An unknown profile name in `[profiles]` or `oauth_profile` now stops the hub from starting instead of silently falling back. A policy `profile_defaults` entry that lowers an agent now also applies to the Control Center and compatibility API access checks, so an agent lowered to `research` can no longer use `POST /api/approvals/request` (task #2743).
- User-defined session profiles Slice 2: tenant-scoped `org_profiles` and append-only `org_profile_revisions` tables (`profiles.v1`, `organization.v1.profiles`), governed tools (`profile_definition_list`, `profile_definition_get`, `profile_definition_put`, `profile_definition_delete`, `profile_definition_rollback`) with `org_owner` authority, unconditional independent human approval (even when `approval_tools` is empty, `reusable_pass_allowed = false`, self-approval refused), explicit non-default organization ceiling (union of allowed built-ins excluding `coordinator`, `operator`, and `acp-session`, enforced at commit and resolution), explicit `allowed_profiles` management in `org_settings_update` with reference/ceiling guards, clear `agent.profile.revision` evidence export, and live version-keyed per-organization profile catalog resolution across tools, offices, seats, memberships, skill assignments, and policy overlays (task #2743).

### Fixed

- Explain v5 policy exports, Merkle options and offline signature files
  in the evidence command help (task #3437).
- Build MCP MRTR approval links (`mcp_mrtr::approval_url`, task #3386) from the
  normalized parsed `public_url` rather than the raw string, rejecting inner
  control characters (tabs/newlines), and avoid cloning `tools/call` arguments
  when no MRTR `requestState` can be sealed.
- Added integration test coverage verifying `resources/read` and `prompts/get`
  reject unexpected `requestState` with `-32602`, added an explicit same-owner
  org-only isolation assertion in `mcp_mrtr` unit tests, and corrected the
  cross-org replay test comment in `mcp_mrtr_approvals.rs`.
- Clear loaded React Control Center query data and the approvals ETag cache
  app-wide whenever any query or mutation receives HTTP `401` (or an SSE
  `auth_revoked` event), refetch the session on window focus, and replace the
  page outlet with a signed-out screen linking to `/login?next=...` while
  leaving other pages' cached data intact on `403`/`404` (task #3387).
- The tamper tests for computation receipts look for a 15-digit value, which
  a random token or digest on the page cannot contain (task #3383).
- Allow bare filenames in `ua` CLI atomic file writes (`write_atomic_file`,
  task #3384 part 1) by resolving an empty parent directory to `.` while still
  rejecting non-file paths such as `.`, `..`, `/`, and empty strings.
- Document in `docs/mcp.md` that `mcp_handle_keys` stores plaintext HMAC key
  material in the hub SQLite database (same class as `ui_keys`), so the
  database file must remain operator-only at rest.
- Control Center shell polish (task #3374): aligned classic and React
  navigation (`Computations` in React nav, `OAuth sign-ins` in classic nav),
  added CSRF-protected `POST /logout` sign-out and consistent signed-out
  `Sign in` visibility on `/ui/app/approvals`, switched React approval links
  in the task drawer and OAuth sign-ins page to SPA router links, scoped the
  Work SSE subscription to `/work`, and fixed a broken markdown line in
  `docs/ui.md`.
- Hardened CI `embeddings` and `otel` jobs against warm-cache link failures and
  silent hangs (tasks #3372, #3366):
  - Cached `~/.cache/ort.pyke.io` in the `embeddings` job keyed by `ort-sys`'s
    pinned version and checksum from `Cargo.lock`, invalidated stale
    `target/*/build/ort-sys` and `target/*/build/ort-sys-*` build-script
    outputs when the ONNX Runtime library is absent from cache, and asserted
    library presence after the first build so warm-cache rebuilds cannot fail
    with missing `libonnxruntime` or silently skip caching.
  - Switched the `otel` job's test steps to pinned `cargo-nextest` with per-step
    `timeout-minutes: 15` so `.config/nextest.toml`'s `slow-timeout` names and
    terminates any hung test with its output instead of hitting the 40-minute
    job limit.
- A source file that does not parse no longer makes every code answer `stale`
  for good (task #3355). `freshness` names it in `unparsed` and
  `unparsed_paths` instead, and the background refresh does not parse the same
  contents again.
- `fs_change_impact` gives `copy` as the reason for a copied file in a diff,
  not `not_text`. Calls left out by name are counted one by one, also when two
  are on one line and fit declarations at different steps (task #3350).
- Exclude retired agents (`agent_lifecycle.state = 'retired'`) from
  `org_registry_read` and `system_doctor`'s `org_registry` check so retiring an
  identity clears `active_identity_without_office` without requiring
  `agent_forget` (task #3348).
- Workflow pin checker (`scripts/check-workflow-pins.sh`) now parses workflow
  YAML with PyYAML (`yaml.compose_all`) instead of line-by-line regex matching,
  catching multiline, flow-style, duplicate, and anchor-merged `uses:` entries
  on `jobs.<id>.uses` and `jobs.<id>.steps[].uses` while ignoring `uses:` text
  inside `run:` blocks, comments, and unrelated fields, and failing closed when
  PyYAML is missing or a workflow fails to parse; added
  `scripts/check-workflow-pins-selftest.sh` (task #3346).
- Check typed tool arguments (`check_args`) and `delegate`'s business rules
  (caller kind, agent labels, priority, callback, deadline, idempotency key,
  and the Delegation Spec Standard) before parking or consuming a registry
  approval, so a malformed gated call fails `invalid_argument` immediately
  instead of wasting a human approval (task #3339).
- A pull request landed by rebase is linked to its task with the changes of all
  its commits, not only the last (task #3334). This needs a GitHub token for the
  organization, and merges recorded earlier are not read again.
- Warn in `ua doctor` and `system_doctor` when a configured or active registered
  downstream MCP server's `read_profiles` names a profile that does not exist
  (validating built-ins, legacy aliases, `[profile_definitions]`, and default-org
  `org_profiles`).
- Redact secrets in `routines.notes` and `routines.title` on write in
  `routine_add`, matching task write-time redaction.
- Reword the first next step printed after a fresh `ua init` so `ua serve` says
  to start the hub rather than restart one that is already running.
- Remove the unused `ua_store::handoff_bindings::bundle_ordinals` helper and
  reuse `ua_store::graph::DEADLINE_REASON_CODE` in `ua-tools` instead of
  defining a duplicate constant (task #3324).
- CLI output (task #3315): a command whose stdout reader goes away
  (`ua tools --names | head`) exits quietly with status 141 (as a shell
  reports SIGPIPE, so `set -o pipefail` still sees it) instead of panicking with
  "failed printing to stdout: Broken pipe". `ua serve`, `ua mcp` and every
  other command write log lines without ANSI colour when stderr is not a
  terminal, or when `NO_COLOR` is set. The startup warning about a hub with
  no tokens now says that a token issued with `ua token issue` works without
  a restart.
- First run (task #3314): the README's Quick start installs, puts
  `~/.local/bin` on `PATH`, runs `ua init` and starts the hub; it says that
  the install line needs `curl` (and exits 0 without it), that a running hub
  must be restarted to read new config, that the release binaries include
  `embeddings`, and which embedding model `ua init` downloads. First run
  makes a first governed call over `/mcp` (`ua connect claude --check`, or
  any MCP client with the shown config) and documents approving from the
  Control Center, over an SSH port forward, or at a terminal with
  `ua call approval_resolve`. The next steps `ua init` prints are the
  README's First run, in its order, with the same agent label (`builder-1`),
  and a test keeps them in step. The README's "Not yet ported" list no
  longer names tenancy and the usage ledger, which are in.
- `POST /api/inbox/session` records the harness as the session kind for ids
  the `hub-inbox` hook sends as `<harness>:<id>` (`codex`, `devin`, `cursor`,
  `agy`, `hermes`) instead of `claude_code` for every session; bare ids keep
  `claude_code` (task #3308).
- `docs/stack.md` matches the code again: schema parts are about 400 lines,
  `UA_LOG_FORMAT=json` writes JSON logs, agent, node, user and organization
  ids are v7 UUIDs, ed25519-dalek is a dependency, and the React app in
  `web/` is listed. `docs/self-host.md` names the current builder image
  (task #3307).
- `fs_reference_candidates` reads its rows, counts, index status and file records in one read snapshot, so an index run that commits during the request can no longer return reference rows together with `absence: "declared_without_references"`, or a `total` below the number of rows. `absence` is also null whenever a returned row is a reference. (#3296)
- `fs_reference_candidates` and `fs_call_graph` check for changed files by size first and hash a file only when its size still matches the index record. (#3296)
- The code index no longer counts a use of a name on its own declaring line as part of the definition: one-line recursion now gives a `reference` row. The extractor version moves to 2, so the next `fs_index_symbols` run re-reads every file. Until that run, `fs_call_graph` counts every indexed file under `files_without_calls` and answers `degraded`. (#3296)
- `fs_call_graph` counts the calls it does not follow past the first step
  because only their name matches, as `omitted.name_only_past_first_step`
  (task #3284). They were left out without being counted.
- The anomaly check's memory reading uses `bool::then_some`, which the clippy
  in Rust 1.101 asks for; results are unchanged (task #3273).
- `ua doctor`'s `tailscale_exposure` check now inspects `Self.CapMap` from
  `tailscale status --json` when `OperatorUser` matches the hub user: it stops
  warning on the operator setting alone when the tailnet policy does not grant
  the `funnel` node attribute to the machine, while failing closed (warning) if
  `funnel` is granted or `tailscale status --json` cannot be read, and
  continuing to report any tailnet-only serve entries targeting the hub port
  (task #3269).
- Retired `/api/session-capture` route (task #3261): `POST /api/session-capture`
  now returns `404` (`route_not_ported`) pointing callers to
  `POST /api/tools/memory_save` instead of falling through to the UI CSRF gate
  with `403`, restoring the `memory_save` fallback in session-capture hooks.
- Skill registry profile assignments now resolve and validate the target
  profile inside the write transaction (`profile_target_on_conn`), closing
  the TOCTOU race where a profile deleted before commit could leave a
  dangling `skill_assignments` row (task #3259).
- Updated `profile_definition_delete`'s tool description to accurately state
  that deleting an override of a built-in or default-org `config.toml`
  profile removes the override and reverts to the underlying definition
  (task #3259).
- `ua evidence verify` now reports `invalid_computation_definitions` (matching
  `spec/evidence/SPEC.md` and `ua-verify`) when `computations/definitions.json`
  contains malformed JSON, and refuses non-null `published_by_pair` on
  `withheld_by_egress` and `version_not_in_catalog` definition entries
  (task #3259).
- `GET /api/platform/provenance-graph?query=by_human` now applies `since` and
  `until` to the resolver approval lookup via
  `COALESCE(resolved_at, updated_at, created_at)` before applying the 2,000-row
  cap (so newer out-of-window approvals no longer crowd out older windows),
  accepts positive integer `task_id` / `parent_task_id` values stored as numeric
  strings in approval payloads to match `evidence_report`, and documents both
  windows in `docs/sdk.md`.
- Exempted hub-reserved system senders (`pr-watch` and `hub-*`, matching `messaging.rs`) on `message_index.sender` in `ua org identity-preflight`, while keeping all other principal reference columns strict (#3241).
- Added a regression test pinning that `queue_close_merged` leaves a task with an unresolved dispatch run open (`blocked`) and notifies with the unresolved-run refusal until cancellation is confirmed (task #3229).
- Guarded raw `json_each(tags)` predicates across `ua-memory` (`note.rs`, `maintenance.rs`) and `ua-store` (`memory_lexical.rs`, `memory_conflicts.rs`) with `MEMORY_NOT_DELETED_M`/`MEMORY_NOT_DELETED_S`/`MEMORY_NOT_INDEX_M` and `json_valid(..., 3)` so one malformed `memory.tags` row cannot fail listing, search, maintenance, backfill, or contradiction queries (#3228).
- Corrected `scripts/changelog-compile.sh`'s header comment to cite `docs/operations.md` section 10 instead of section 9 (#3228).
- `handoff_receipt_grant` now refuses with `handoff_task_deleted` if the released task itself no longer exists in the organization, and emits `ordinal_warning` when an older task in the organization was deleted after release (covering both root and cascaded subtree deletions) or a post-release `org` checkpoint snapshot recorded a different task ordinal, so operators know to export a fresh evidence bundle before granting while offline `ua-verify` continues to fail closed (`#3223`).
- One active-organization check for every tenant write
  (`ua_store::org::require_active_org`, task #2790): a suspension that commits
  while a call is already running now stops that call's write
  (`organization_suspended`). Before, eleven families' in-transaction checks
  only looked for the organization's row, so `task_add`, `plan_create`,
  `routine_add`, `batch_notify`, `graph_canvas_write`, `evidence_append` and
  others could still write into an organization suspended mid-call.
- The routines, notify, graph canvas and workflow families refuse an unknown
  organization with `unknown_organization` (`denied`), like the others, instead
  of `invalid_argument`. The registry refuses it first, so tool callers see no
  change (task #2790).
- An upgrade stopped between a table rebuild's commit and its record no longer
  opens in the older build (task #2790). The schema parts that commit their own
  work were recorded only afterwards, so for that moment the older
  build took the rebuilt database for its own, and its writes to the rebuilt
  tables failed. Such a part is now recorded as started before it runs: the
  older build refuses the database, and starting the newer one finishes the
  upgrade. A part that fails and changed nothing still leaves the database to
  the older build.
- `ua import` run again after it stopped at that same point gives agents and
  nodes added to the source since then their ids and name history (task #2790).
  They were copied without either.
- Custom session profiles in lean (`--no-default-features`) builds now accept and ignore valid `allow_actions` entries for compiled-out managers admitted by the profile (such as `mcp_gateway`), while continuing to fail closed on unknown action names, denied managers, or managers absent from the profile, and preventing compiled-out managers from entering `manager_actions` via `extends + allow_tools` (task #2743).

### Changed

- Run standalone policy verification controls in the factory preflight
  and document strict offline verification of a v5 hub export (task #3436).
- `fs_search_symbols` takes several words (task #3379): `agent identity` finds
  `agent_identity`, and `verify agent identity token principal` ranks the
  declarations that hold at least half of the words in their name, qualified
  name, signature or docstring. These rows follow the substring matches, and
  `words` says what was searched and how many rows it added. A query without a
  space answers as before. `ua code bench` scores it as `search_recall`.
- Release builds compile the workspace crates with one codegen unit (task
  #3371), which makes the `ua` binary smaller. The binary had reached its
  115 MB size budget.
- Unified offline evidence bundle verification onto `crates/ua-verify`
  (task #3370, Slice S1 of #3318): moved the 8 open-schema extended checks
  (`policy_revisions`, `policy_citation`, `receipt_covers`, `artifact_trace`,
  `evidence_rows`, `hub_cross_check`, `org_pinned_checkpoint`, and Check 10b
  `computations`) into `ua-verify` behind `ConformanceProfile::{Core, Extended}`
  and a zero-dependency `EgressPolicy` trait. Both `ua-verify` and
  `BundleVerdict` JSON now report a `not_checked` array listing the four
  inherent offline limits (`hub_ledger_live_comparison`,
  `omission_after_checkpoint`, `wall_clock_time`, and `sql_reexecution`) plus
  any unconfigured optional checks (`egress_allow_list` in `ua-verify --extended`,
  and the extended checks in core mode). Replaced the duplicated
  `ua-store/src/evidence_bundle/verify.rs` and deleted
  `ua-store/src/evidence_bundle/anchor.rs` with a thin `StoreEgressPolicy`
  adapter delegating `ua evidence verify --bundle`, `ua evidence sign --bundle`,
  and compliance pack evaluation to `ua-verify` while preserving `v1`–`v3`
  verification behavior and `ua-verify`'s zero-workspace-dependency isolation
  (`spec/evidence/SPEC.md` §11 and `tests/boundary.rs`). In core mode, a pinned
  hub head is now still checked even when the bundle format is unknown
  (reporting a refusal with exit `1` instead of exit `2`).
- `fs_call_graph` and `fs_change_impact` read up to 50 files edited, added or
  removed since the last index refresh, so a new caller shows in the next
  answer without `fs_index_symbols` (task #3361). `freshness` counts them in
  `read_now`. With more edits the answer still says `stale`. Nothing is
  written.
- CI workflows (task #3327): every Rust build cache is saved only from main;
  pull requests restore main's cache and no longer write their own, which
  were evicting main's under the 10 GB Actions cache cap. Every job has a
  `timeout-minutes`. The `sdk`, `sdk-live` and `web` workflows cancel only a
  pull request's superseded run, never a run on main. Tool downloads retry
  (`curl --retry 5 --retry-all-errors`) and so do crate downloads
  (`CARGO_NET_RETRY=10`). The workspace shards run nextest's new `ci` profile
  (`.config/nextest.toml`): a failed test is retried twice, a pass on a retry
  is reported as flaky instead of failing the shard, two known flaky tests get
  four retries, and each shard uploads its JUnit reports (kept 7 days). The
  shards are split with `--partition hash:K/4` instead of the deprecated
  `count:`, so a test stays on its shard as tests are added;
  `check-shard-coverage` still proves the split is exact. `binaries.yml`
  builds release binaries without a build cache, and the manual mixed-workload
  benchmark never saves one when it builds a baseline commit.
- Releases (task #3331): the `publish-npm` job runs only when the repository
  variable `NPM_PUBLISH` is `true`, so a publish run without it is green and
  leaves the SDK unpublished. `docs/operations.md` ("Releasing") says how to
  turn it on, with npm trusted publishing (OIDC) as the intended credential.
- Shared dependencies (rmcp, still pinned to `=3.11.0`, serde-saphyr, base64,
  reqwest, rustls, url, regex, globset, tokio-util, axum, libc) are declared
  once in the workspace `Cargo.toml`; crates keep their own features and the
  resolved versions are unchanged (task #3307).
- The Docker builder image is pinned to `rust:1.100.1-trixie`, the exact
  release CI uses, and the Cloud Build image moves to the same release.
  `scripts/check-rust-version.py` now compares the full X.Y.Z of container
  images, so a floating `rust:X.Y` tag fails the check (task #3307).
- Documented in `docs/sdk.md` that keeping the `event_log_query` gate on
  `GET /api/platform/provenance-graph` (exposing evidence-derived task titles,
  approvals with `reason`, PR URLs/commits, and `device` from
  `tasks.source_host` to `research` and `operator` while refusing `public` and
  remote profiles) is intentional legacy-hub parity, and pinned those fields in
  the profile-matrix API test (task #3297 item 1).
- The code index reads every file once more after this upgrade
  (`code.v6.contracts`, extractor version 3). Until then answers say
  `older_extractor`; run `fs_index_symbols` once per workspace.
- The schema part `graph.v5.code_symbols` rebuilds the two graph tables once at
  the first start, keeping every row (task #3286). Take a backup first.
- The first `fs_index_symbols` after upgrading from a build without the code
  graph is slow once, because every file is read again (task #3283).
- The schema part `code.v4.views` replaces the code index tables and starts
  them empty (task #3285). Run `fs_index_symbols` once per workspace after
  upgrading; until then the code tools answer `nothing_indexed` and say so.
- `fs_reference_candidates` answers now say how sure they are (#3277, ua-rust#561): `total` (the count before the 100-row limit) and `truncated`, `index` (`files_indexed`, `files_with_truncated_refs`, `files_without_records`, `latest_indexed_at`), `changed_files` (result files edited or removed since indexing), `degraded` with `degraded_reasons` (`nothing_indexed`, `references_truncated`, `files_without_records`, `files_changed`), an `evidence` tier on every row (`syntactic`), and `absence` (`nothing_indexed`, `name_not_indexed`, `declared_without_references`) when no reference was found. An empty answer is never presented as proof that a symbol is unused.
- CI and release builds use Rust 1.100.1 instead of the newest stable, so a new
  Rust release no longer changes lints or the release compiler until a pull
  request raises the version. `scripts/check-rust-version.py` keeps the
  workflows and the container images on the same release (task #3274).
- Replaced the classic server-rendered `/ui/inbox` and `/ui/approvals/{id}`
  handlers and templates with `302 Found` redirects to `/ui/app/approvals` and
  `/ui/app/approvals/{id}`, preserving query strings for notification deep
  links and switching navigation links to `/ui/app/approvals` (task #3263).
- **Task dependency creator display names (#3260):** `dependency_add`, `dependency_list`, and the Control Center task detail page (`/ui/tasks/{id}`) now resolve non-default organization dependency `created_by` immutable principal IDs (`agent`, `node`, and `person` -> `principal_names.kind = 'user'`) to their human-readable display names within the edge's organization (current name after rename, last held name when forgotten or removed), preserve migrated `legacy_created_by` labels verbatim, and fall back safely to the raw principal ID when no `principal_names` interval exists.
- CI test shards report every failure in one run (task #3254): `check-shard`
  no longer stops at the first failing test, and it still lists, uploads and
  runs the `--no-default-features` tests when the default tests fail. A
  failing test still fails the shard and the `check-shards` gate.
- `ua doctor` and `system_doctor` name keys in `policy.yaml` that are not
  settings, such as a misspelled `action` or a rule that lost its indentation.
  They were ignored without a word. Which calls are allowed or refused does not
  change (task #3251).
- Added an org-scoped SQLite index on `handoff_bindings (org_id, message_id)`
  (`handoff.bindings.v3.message_index`, task #3243) so
  `valid_binding_for_message` uses an index lookup rather than scanning the
  table.
- Graduated workflow crash/lease-expiry safety gap G4 out of `docs/dispatch-leases.md` §11 into §10 invariants L40–L43 and updated `docs/workflow-graph.md` for C3c/C3d completion (task #3233).
- The README quick start installs the released `ua` binary with `install.sh`
  and keeps building from source as the alternative (task #3227).
- Dropped the stale unregistered `review_and_notify` entry from `STEP_TOOLS` in `crates/ua-tools/src/families/workflows/engine.rs`.
- A pull request merged on GitHub now links to its sealed handoff
  (`docs/artifact-handoff.md`, task #3221). The one task its pull-request link
  resolves on the project's merge branch is written to the new exportable
  `agent.github.pr_merged` row whether or not a handoff links; its cited
  binding is frozen with `merge_evidence` `"forge"` in the additive
  `handoff.bindings.v2` column; `ua.handoff.v2` statements carry
  `merge_evidence` and `ua-verify` checks a `forge` receipt only against a
  clear `agent.github.pr_merged` row (and a v1 or `"git"` receipt only
  against `agent.git.merged`), with a forge `trust_limit` that says the hub
  relied on GitHub's report. An unlinked release warns on that pull request's
  own merge notice, matched by repository and pull-request number, with the
  constant `UNLINKED_WARNING` text.
- Named the structured filter predicate field `operand` in `docs/metrics.md` (`metric_query` `filters`) so `approval_contract.rs`'s secret-name check stays strict without special-casing read-only filters (#3123).
- Cut over `metrics_snapshot`, `perf_summary` totals, `delegation_stats` completion rates, `check_anomalies` tool error rate, `mcp_health_telemetry`, and Control Center `/ui/inbox` pending summary chip to source counts and rates from the built-in metric registry (`#3123` Slice 2).
- Agent rows are keyed by the agent's id, and `agent_lifecycle` and
  `session_profiles` by the name inside its organization
  (`identity.v2.agents.rebuild`, slice I8a of `docs/identity-migration.md`,
  task #2790). The upgrade rebuilds the three tables in one transaction and
  keeps every row. It has no down-migration: an earlier build refuses the
  upgraded database, so take a backup first.
- Node rows are keyed by the node's id, and `node_claim_ops` and
  `node_acceptance` by the name inside its organization
  (`identity.v2.nodes.rebuild`, slice I8b of `docs/identity-migration.md`,
  task #2790). The upgrade rebuilds the three tables in one transaction and
  keeps every row. It has no down-migration: an earlier build refuses the
  upgraded database, so take a backup first.
- Agent labels and node names are local to one organization (slice I9 of
  `docs/identity-migration.md`, task #2790): two organizations can each have an
  `agent-1` or a `node-1`, with separate ids, credentials, lifecycle and work,
  and no refusal says that another organization holds a name. `ua import` copies
  a name another organization holds in the target. A label hub configuration
  names stays the default organization's, and is refused elsewhere with
  `label_reserved` instead of `agent_label_taken`.
- Hub recovery (`agent_retire`, `agent_forget`, `node_retire` and `node_forget`
  with `any_org=true`) takes `org_id` and `agent_id` or `node_id`, and refuses a
  name (`ambiguous_target`). For another organization's agent or node the answer
  carries the id instead of the name (task #2790).
- `agent_activity` gives each event's `org_id` and can filter by it, and
  `metrics_snapshot` counts another organization's agent as `<org_id>/<label>`
  (task #2790).
- All-organization graph cutover for task dependencies and goal links (task
  #2717): `tasks.v4.depends_on_graph_all_orgs` and
  `goals.v4.serves_goal_graph_all_orgs` migrate remaining non-default
  organization rows from `task_dependencies` and `task_goal_links` into
  `graph_edges` (`depends_on`, `serves_goal`), freeze both legacy tables
  across all organizations, and surface migration summaries in
  `system_doctor` for default-organization readers. Non-default organization
  dependency and goal-link writes and retractions now use `ua-graph` and
  require an active verified immutable principal id (`AgentId`, `NodeId`, or
  active member `UserId`, refusing label-only or deactivated callers with
  `principal_id_required`). Non-default organizations now also enforce the
  graph limits (`graph_max_live_edges_per_node` default 5,000,
  `graph_max_nodes_per_org`, `graph_max_edges_per_org`, and write-time
  cycle-check bounds returning `cycle_check_bound_exceeded`). For newly
  created non-default organization dependencies, `created_by` in
  `dependency_add`, `dependency_list`, and the task detail page records the
  creator's immutable principal id (migrated legacy rows keep their recorded
  label).

### Behaviour changes

- `/mcp` now refuses the `X-UA-Session` header with HTTP `400` (`-32602`) on
  MCP `2026-07-28` requests even when `mcp_stateless_handles_enabled` is
  `false` (this takes effect immediately because `mcp_protocol_2026_enabled`
  defaults to `true`; task #3368).
- A policy file with a key that is not a setting (a misspelled `action`, or a
  rule that lost its indentation) now fails the load instead of being ignored
  with a warning (task #3307). The error names each key by position, never
  its value; as with any invalid file, governed calls are refused with
  `policy_unavailable` until it is fixed, `ua doctor` fails the `policy_file`
  check and `system_doctor` reports `MISCONFIGURED`.
- `fs_repo_map` no longer builds the index. It is now marked read-only, so
  members with a read-only role may call it, and on an empty index it answers
  `nothing_indexed` (task #3285).
- In a workspace that holds several repositories, qualified names of Python and
  JavaScript symbols no longer start with the repository's directory
  (task #3285).
- `files_without_records` is gone from `fs_index_status` and
  `fs_reference_candidates` (task #3285). A page cursor is refused only when
  the view that answers has changed.
- `profile_definition_list` and `profile_definition_get` are now denied for
  `developer`, `lead`, and `reviewer` profiles (`coordinator` and `operator`
  retain definition read access; all profiles retain `profile_status`) (task
  #3259).
- `profile_activate` (`sessions::bind`) and session profile resolution now
  enforce `orgs.allowed_profiles` uniformly (including default-organization
  `config.toml` custom profiles) inside the write transaction alongside an
  `_on_conn` catalog re-check, failing closed (`profile_not_allowed`) with no
  silent fallback to `developer` for existing disallowed `session_profiles`
  rows (task #3259).

### Security

- No agent can register under a name the hub sends its own messages as
  (`system`, `pr-watch` or anything starting with `hub-`, in any letter case), so
  an agent's message can no longer pass as the hub's (task #3435). Before, only
  unverified senders were stopped. Heartbeats, sessions, profile changes, node
  registration and reassignment, agent tokens (tool and `ua token issue`),
  renames and `message_send` now answer `reserved_sender` and write nothing. An
  agent that already holds such a name keeps working, and the new
  `reserved_labels` check in `ua doctor` warns about it (so `ua doctor --strict`
  fails until it is renamed or retired).
- Bound OAuth `AuthIdentity` resolution to each grant's `family_id` and `client_id` (failing closed if either is blank) and upgraded OAuth `CallerOwner` derivation to `ua-mcp-owner-v2`, hashing the per-grant digest so distinct OAuth clients sharing an `oauth_identities` agent label cannot share or hijack MCP sessions (`Mcp-Session-Id`), stateless `2026-07-28` context handles (`X-UA-Context-Handle`), MCP tasks (`tasks/*`), or `session`-scoped reusable approval passes. Non-OAuth callers keep the `ua-mcp-owner-v1` digest unchanged across upgrades; only pre-upgrade (`ua-mcp-owner-v1`) persisted OAuth MCP sessions, context handles, and task bindings fail closed on reload and require a fresh `initialize` handshake or handle mint.
- Closed the admission-versus-gate policy snapshot race in `Registry` ->
  `approvals::gate`: if the live policy document changes between admission
  evaluation and approval-gate consumption, the gate fails closed
  (`binding_changed`, `detail: "policy_changed_during_admission"`) without
  spending a pass, and wired immediate `notify_pending` on `git_merge_task`
  one-time approval reparks.
- Added gateway policy identity and immutable policy binding for approvals,
  standing policy authorizations, and merges (tasks `#3416`, `#3397` S1):
  - Recorded evaluated `(policy_digest, policy_revision, policy_binding_mode,
    policy_rule)` on `tool_calls`, `approvals`, `policy_authorizations`, and
    `agent.git.merged` via additive schema part `policy_binding.v1`, plus one
    deduplicated `agent.policy.observed` ledger event per newly observed
    uncaptured policy-file digest (`unregistered_drift`; `unregistered_builtin`
    does not append a ledger event; hubs configured with an uncaptured policy
    file write that one event on their first call, so catch-up imports must
    finish before that).
  - Re-evaluated the live policy at approval and policy-authorization consume
    time: when the canonical policy document digest changes between request and
    spend, retired the stale one-shot or reusable pass (and stale pending
    cards), parked a fresh pending approval request under the live policy,
    recorded a deduplicated refusal carrying both digests, and returned
    `binding_changed` (`detail: "policy_changed"`) naming the new approval ID.
  - Added opt-in `require_captured_policy = true` (default `false`) and
    uncaptured policy drift reporting in `ua doctor` and `system_doctor`
    (never-captured with flag off stays `Pass`/`LIVE` with a capture hint;
    drift after a captured revision reports `Warn`/`DEGRADED`; either state
    with `require_captured_policy = true` reports `Fail`/`MISCONFIGURED`,
    while exempting `config_revision_manage(action="capture", kind="policy")`,
    `approval_pending`, `approval_resolve`, and `system_doctor` at admission so
    operators can diagnose drift and approve/run policy capture while non-capture
    approvals remain refused).
  - Added opt-in evidence bundle format `ua.evidence.bundle.v5` (`--format v5`)
    and offline `ua-verify` `policy_trace` (`proven-match` / `hub-assertion` /
    `mismatch` / `missing-legacy`) with `--require-proven-match` (refused with
    `--handoff-target`/`--handoff-receipt`, and capped at `hub-assertion`
    `bundle_authorship_unverified` when bundle authorship is not verified),
    keeping `v1`–`v4` formats immutable and classifying pre-`v5` time-inferred
    bundles as `missing-legacy`.
- Hardened OAuth 2.1 authorization and redirect handling across DCR and CIMD
  clients (tasks #3422, #3423, #3424):
  - Restricted `redirect_uri` registration and authorization to `https` with a
    non-empty host or loopback `http` (`localhost`, `127.0.0.0/8`, `::1`),
    rejecting arbitrary custom schemes (MCP 2026-07-28), embedded userinfo,
    backslashes, whitespace/control characters, and malformed authority
    separators that URL parsers otherwise repair (`https:/...`, `https:...`,
    `https:///...`, `http:/...`).
  - Updated the `/oauth/authorize` consent page to display the `client_id` and
    full `redirect_uri`, label the client name as self-reported and unverified,
    show an explicit warning for loopback redirect URIs, and refuse hostless
    redirect URIs.
  - Stopped redirecting `/oauth/authorize` request errors to a client before
    the caller is signed in as a hub owner, closing unauthenticated open
    redirects for both DCR and CIMD clients.
- Hardened `ua.evidence.bundle.v4` Merkle pin verification across `ua-verify`
  and `ua evidence verify --bundle` (task #3411): when multiple prior Merkle
  heads are supplied via `--trust-file` (`pinned_merkle_heads`) and/or CLI
  `--pinned-merkle-size` / `--pinned-merkle-root`, the verifier now verifies
  every fitting pin (`pinned.tree_size <= tree_size`) against the exported
  leaves rather than checking only the largest pin, while still rejecting
  conflicting roots at any size and refusing any pin larger than the bundle
  with `shortened_merkle_tree`. Updated `spec/evidence/SPEC.md` §14.4 and
  `docs/evidence-export.md`.
- Owner-only evidence bundle and export modes (task #3323): `ua evidence
  export` (and `export_bundle` / `export_bundle_anchored`) now creates the
  bundle directory, missing parent directories, and all bundle subdirectories
  with mode `0700`, tightens a pre-existing empty output directory to `0700`
  (refusing symlinks), and creates every bundle file directly with mode `0600`
  via `ua_store::private_fs` instead of the process umask. Offline
  `ua evidence sign` / `checkpoint` atomic writes and workspace file exports
  (`export_tasks`, `export_memory`, `export_journal`,
  `export_migration_manifest`, `export_data`) likewise create new parent /
  `exports/` directories `0700` and files `0600`.
- Owner-only hub home and database (task #3313): a hub home is created
  `0700` and a new database `0600` with explicit modes, whatever the umask,
  by whichever command creates it first (`ua serve`, `ua init`, `ua call`,
  ...); SQLite gives the `-wal` and `-shm` files the database's mode, and
  missing parent directories are created `0700` too. `ua init` and
  `ua serve` remove group and other access from an existing home, config
  (inside the home) and database files that an older build left wider
  (`0755` home, `0644` database), and print or log each change; a path they
  cannot change is reported, never fatal. A home that is the account's own
  home directory is left alone.
- Passkey dependencies move to `webauthn-rs` 0.6.3 and `crypto-glue` 0.2.3, which use the fixed `rsa` 0.10.0 release. The `cargo-deny` exception for RUSTSEC-2023-0071 is removed (task #3265).

## [0.1.1] - 2026-12-24

A patch release: 0.1.0 plus the fixes below. The other work on `main` since
0.1.0 is not in it.

### Fixed

- `ua init --with-policy` wrote its starter rule without YAML indentation, so
  the rule matched every tool and the hub refused every call with "requires a
  valid episode_id" (task #3246). **If you ran it with v0.1.0**, indent the
  lines under `rules:` in `policy.yaml` as in `docs/policy.md`, then restart
  the hub.
- Opening the hub's bare address in a browser now goes to `/ui` instead of
  answering 401 (task #3245).
- `ua backup`, `ua restore` and `ua doctor` accept the two tables Litestream
  adds to a replicated database (task #3244).

## [0.1.0] - 2026-12-22

The first release. The project is alpha: tools, schemas and configuration can
change between 0.x versions. The items below are everything `main` contained
at this version, newest task first.

### Added

- Run `ua-cli` unit and feature-contract tests under `--features embeddings` in
  the `embeddings` CI job, and validate `deploy/` templates (Docker Compose
  overlays, Dockerfile `buildx --check`, `systemd-analyze verify`, launchd
  plist parsing / macOS `plutil -lint`, Litestream/workflow/Cloud Build YAML,
  and `shellcheck`) in CI (tasks #2736, #3213).
- Normalized raw Pi and ACP cache/thought token fields in
  `ParsedUsage::from_receipt_json` (`ua-cost`, task #3197) using the same
  normalization rules as `parse_pi_jsonl` and `parse_acp_jsonl`, while keeping
  hub snake_case fields cache-inclusive.
- Added built-in nudge-only event-driven steering reactor (`idle_watchdog` and `publish_nudge`) with per-organization opt-in via approval-gated `org_settings_update`, org-bound narrow-grant system caller through `Registry::call`, SQLite restart deduplication, configurable per-worker-per-claim cap (default 3), self-trigger suppression, and clear `agent.steering.nudge` evidence export (#3195).
- Atomic worker generation rotation (`docs/team-board-and-steering.md` §5,
  epic #3191, task #3194): added `sessions.v2.lineage` (`parent_session_id`,
  `generation`, self-parent and cross-organization parent triggers on
  `agent_sessions`), `ua_store::sessions`, `coordination_manage(action="session_rotate")`
  (atomic board `RETIRE`, handoff sealing anchored to workflow head and latest
  deliverable revision, generation lineage, direct live node-item and
  dispatch-run resolution with cancellation intent, `dispatch_run_halts`, and
  `session_rotated` credential revocation, post-commit stop +
  `finalize_cancellation_with_class`, and `agent.session.rotated` clear export
  schema), plus rotation-time-ordered handoff inheritance in `session_packet`
  for `uas_...` session credentials.
- Token-count budgets, mission/subtree rollups, and Pi/ACP usage parsers
  (`docs/team-board-and-steering.md` §4, epic #3191, task #3193): extended
  `policy.yaml` `budgets[]` with optional `limit_tokens`
  (`input_tokens + output_tokens` across all billing classes, including
  subscription runs, without double-counting cache or reasoning breakdowns) and
  `include_descendants` on `scope: task`
  budgets, added `task_id` + `include_descendants` mission/subtree scoping to
  `cost_rollup`, `GET /api/costs`, and `budget_status` (with `total_tokens` in
  rollups and `committed_tokens` / `limit_tokens` in `agent.budget.*` export
  schemas), and added Pi (`--mode json`) and ACP JSON-RPC/receipt usage parsers
  to `ua-cost::usage` and `node_receipt`.
- Mission Gist Board and multi-agent steering design (`docs/team-board-and-steering.md`,
  epic #3191, task #3192): added `board.v1` + `organization.v1.board` schema
  parts, `ua_store::board` append-only scoped storage, `board_post` /
  `board_read` / `board_grep` / `board_unfold` tools with deterministic
  `evidence=` validation, code-anchor folding, TTL claims, parameterized
  boolean grep, `G<n>` detail unfold, `agent.board.posted` clear export schema,
  and compact `session_packet` board projection.
- Narrowed mention-projection reconcile error swallowing in `kg_entity_merge` and `kg_entity_unmerge` to `graph_quota_exceeded` and `node_edge_limit_exceeded` only (matching `kg_entity_upsert`), so unexpected SQL or integrity errors propagate and roll back the transaction atomically (#3183).
- Wire `OpenAiCompatExtractor` into step 3 of `kg_ingest` (both the MCP tool
  and the scheduled ingest pass) so newly ingested or changed episodes run
  model extraction over server-loaded source note content whenever both hub
  `[kg.extract]` and organization `kg_model_extraction` are enabled; completed
  model runs record their own `kg_ingest_log` row (`extractor = "model"`) so
  quota hits, transient endpoint errors, or notes ingested before enabling
  model extraction are retried automatically while unchanged completed episodes
  make zero outbound calls, and the scheduled ingester checks its cancellation
  token between episodes (task #3181).
- Document that `kg_model_extract` with `dry_run = true` still invokes the
  outbound extractor and consumes the organization's in-process
  `kg.extract.max_episodes_per_hour` quota (which resets on hub restart), and
  that manual `kg_ingest` sends the caller's own ingested `private`/`team`
  notes while the scheduled job sends `org`-visible notes only (task #3181).
- Visibility-scoped live fact lookups (`find_visible_live_fact_edge` and `find_visible_live_literal`) in `assert_or_attach_episode_fact` so visible live facts are matched in SQL rather than shadowed by hidden private-episode rows (#3180).
- Made `kg_ingest` entity resolution (`by_name`) class-aware using predicate `domain` and `range_class` (with ontology subclass checks) so same-label entities in different classes resolve to the matching class instead of skipping facts (#3180).
- Fix `fs_query_ast` truncation and walk bounds (task #3177): only set
  `truncated: true` when a `(limit + 1)`-th capture exists rather than on exact
  `limit` matches, and enforce the wall-clock deadline and a walked-entry cap at
  the top of the candidate walk so non-matching or oversized file directories
  stay bounded.
- Fixed a UTF-8 char-boundary panic in `ua_graph::extract::contains_word_ci` when scanning multi-byte actor names without a preceding ASCII word boundary (#3176).
- Fixed `vault/graph_index::note_title` truncation to respect `DISPLAY_LABEL_MAX_BYTES` on a UTF-8 char boundary instead of taking 200 chars (#3176).
- Wired `memory_entity`/`refers_to` mention projection reconciliation into `memory_conflict_resolve` (`supersede_a`, `supersede_b`, `both_valid`), `kg_entity_merge`, and `kg_entity_unmerge` (#3176).
- Harden knowledge-graph entity merge and unmerge (task #3175): check survivor
  live fact visibility symmetrically to prevent hidden-fact dedupe probing and
  visible fact loss, enforce predicate domain and range when merging a subclass
  into a superclass, and canonicalize subsequently-merged endpoints on unmerge.
- Harden organization evidence bundle exports (task #3174): include
  `agent_tokens`, `agent_sessions`, and `principal_names` (with case-insensitive
  foreign exclusion) when computing `default`-only legacy `sdk.*` originators,
  and guard ephemeral org windows when `from_org_seq` falls after `window_to`
  or `window_to` precedes the organization's first hashed event.
- Harden knowledge-graph interchange (`kg_export` / `kg_import`): drop closed facts carrying non-null `validTo` on import (`closed_fact_not_importable`), filter class-scoped `kg_export` facts in SQL before `LIMIT` for accurate truncation reporting, preserve inner errors from the `kg_import` dry-run savepoint, cap new episode inserts per `kg_import` call (`MAX_IMPORT_EPISODE_INSERTS = 2,000`), and document curator promotion when re-importing `include_proposed` exports (#3171).
- Push predicate filters into SQL in `list_outgoing_fact_edges` and `list_incoming_fact_edges` before `LIMIT` so `skip_hubs_over` evaluates filtered degree rather than unfiltered hub edges (#3170).
- Wire the `latency` section into `ua kg bench` (reporting warm `kg_search` `p50_ms`/`p95_ms`/`max_ms` against the 150 ms p95 floor, with `--latency-100k` for a synthetic 100,000-fact hub) (#3170).
- Configurable Streamable HTTP `/mcp` session idle timeout
  (`mcp_session_idle_timeout_s` / `UA_MCP_SESSION_IDLE_TIMEOUT_S`, default
  `1800` seconds = 30 minutes; `0` disables idle eviction) and caller-scoped,
  organization-scoped `SessionStore` resumption (`mcp_session_resume_ttl_s` /
  `UA_MCP_SESSION_RESUME_TTL_S`, default `86400` seconds = 24 hours; `0`
  disables resumption) so long-lived MCP clients recover transparently across
  idle evictions and hub restarts without cross-caller, cross-organization, or
  cross-grant session reuse (task #3169).
- Qualified symbol index v2 (task #3168): add `code_symbols.qualified_name`,
  per-file records (`code_symbol_files`) for content-hash incremental re-index
  (storing mtime for status), bounded syntactic reference candidates
  (`code_symbol_refs`) and the
  read-only tools `fs_index_status` and `fs_reference_candidates`; search
  matches qualified names, unchanged files are left untouched, deleted files
  are removed, and schema parts `code.v2.index`, `code.v2.qualified_names` and
  `organization.v1.tools.code_v2` carry the tenant rules.
- Code intelligence design and structural query tool (task #3165): add
  `fs_query_ast`, a read-only tree-sitter S-expression query over workspace
  source files with bounded captures, file and time limits, sandboxed paths
  and honest parse-failure reporting; document the layered code-intelligence
  architecture in `docs/code-intelligence.md`.
- Enforce a running byte budget during inline organization evidence bundle
  export (task #3164): stream `event_log` rows in `collect_ledger_events` and
  charge serialized file bytes as each row and staged artifact is produced so
  oversized windows fail closed early with `bundle_too_large` instead of
  buffering the entire bundle in memory.
- Knowledge-graph bench temporal QA (task #3163, K3 of `docs/knowledge-graph.md`):
  `ua kg bench` gains `facts` and `questions` fixture arrays and a
  `temporal_qa` section that asserts entity and literal facts through
  `kg_fact_assert` / `kg_fact_review`, covering world-time windows,
  bitemporal invalidation, contradictions, proposed/active review, evidence
  sources, private endpoints and hidden sources, and cross-organization
  facts, then scores `world_at` and `as_of` question sets against exact
  fixture fact keys. The `leaks` section now also checks hidden and
  cross-organization facts and conflict routing against hidden facts; the
  temporal-QA floor ratchets to 1.0 in `floor.json`, with the fixture fields
  and first run recorded in `docs/evals/kg-bench.md`.
- Fix `memory_save` idempotency replay overwriting the cached receipt's
  `similar` array (task #3162): `create()` and `update()` now build the
  complete receipt (including initial `similar` and `redacted` counts) before
  recording `idempotency_keys`, and replays return the stored receipt
  verbatim instead of self-matching the newly created note when an embedder
  is active.
- Add Slice 0 design note `docs/attested-computations.md` specifying `ua-rust`'s
  attested computation layer over `#3123`'s declarative metric registry (OKF
  v0.3 §10 and `usecases/ossie` stage-2 alignment, `agent.computation.executed`
  receipt schema and SQLite read/write watermark transaction semantics,
  zero-LLM deterministic `SqliteAttester` ABI and linked
  `agent.computation.{verified,failed}` verdict events, offline
  `ua evidence verify --bundle` packaging, `context_pack` and Control Center
  display gates, draft-until-published OKF import, and Slices 1–3 acceptance
  criteria) (task #3158).
- Added Open Knowledge Format (OKF) v0.3 bundle export and import (`kg_export format=okf` and `kg_import format=okf`) behind versioned adapter `okf/0.3` (`ua_graph::okf`), sharing K9's snapshot, dry-run savepoint, resolution, and visibility-fence machinery: exports ontology, visible entities, visible memory notes, visible indexed Wiki pages (with export-only `[[wikilink]]` conversion leaving vault files untouched), per-directory `index.md`, `x-ua-edges` / `x-ua-facts` extensions, newest-first `log.md`, explicit per-section truncation markers (`truncated`, `truncation`, `x-ua-truncated`) when export bounds are reached (with `wiki_vault_read_denied` when the caller's profile lacks `vault_read`, so `wiki/` is omitted without reading vault bodies, and fail-closed fact/node visibility filtering for `log.md`), lossless org-to-org entity/fact/ontology round-trip within export bounds, and OKF §11 tolerant import (#3157).
- Open Knowledge Format (OKF v0.3) profile for vault pages and memory notes
  (task #3156): `ua-memory`'s `okf` module reads a note's front matter as an
  OKF concept; `vault_read`, `memory_get`, `memory_list`, `memory_search` and
  `context_pack` return an `okf` block (type, lifecycle status, declared trust
  tier from current `verified` events, staleness). Retired concepts rank lower
  in `memory_search` and are left out of `context_pack` (listed in
  `okf_retired`); stale ones are flagged and down-weighted. A declared trust
  tier never raises a rank. `memory_promote` pages carry OKF `status`,
  `generated` and `sources`. See `docs/memory.md` section 8.
- Organization-scoped `evidence_bundle_export` MCP/HTTP tool (task #3155):
  read-only `ua.evidence.bundle.v2` (`org` class) exporter capped at 2 MiB
  inline with strict `checkpoint_id` class/organization opacity, frozen
  snapshot reuse, and handler-level `require_org_operator(OrgRole::Auditor)`
  authority gating.
- Strictly typed `export_schema.rs` egress allow-list entries for
  `agent.git.merged`, `agent.github.policy_authorization.{recorded,consumed}`,
  and `agent.task.workflow` (`check` / `verify` rows), plus server-derived
  metadata-only `client_asserted` provenance rows in `evidence/rows.jsonl` for
  redacted `sdk.*` events verified offline in `ua-store` (task #3155).
- Add the `ua kg` CLI (`ingest`, `search`, `export`, `import`, `bench`) wired through `Registry::call`, including atomic `--out` / OKF `--out-dir` bundle writes, dry-run-by-default imports (file, stdin, or OKF directory), multi-org fail-closed local auth, and offline throwaway-hub `ua kg bench` (#3152).
- Add typed `kg_*` methods and Zod response schemas for all 18 knowledge-graph tools to `@unified-agent/client` (`sdk/typescript`) with unit and live conformance tests (#3152).
- Document structural ingestion's `range_class` object-creation behavior in `docs/knowledge-graph.md`.
- Add the Control Center Knowledge Graph surfaces at `/ui/kg` (hybrid search & vocabulary overview, `/ui/kg/entities/{id}` entity page with facts by predicate, timeline, resolved evidence source links and neighbours, `/ui/kg/review` review queue with CSRF-protected accept/reject/merge/publish actions, and `/ui/kg/graph` bounded `kg_path` and `k_hop` SVG view), all routed through `Registry::call` (#3152).
- Knowledge-graph interchange tools `kg_export` (JSON-LD with PROV-O provenance
  and bitemporal axes, Apache Ossie 0.1.1 YAML/JSON vocabulary behind versioned
  adapter `ossie/0.1.1`, and export-only RDF Turtle) and `kg_import` (JSON-LD
  and JSONL with `dry_run = true` default, K2a tiers 1-2 entity resolution,
  historical `valid_from <= now`, `source_kind = 'import'`, and structured
  `created`/`merged`/`dropped` reports) (task #3151).
- Knowledge-graph communities (K8, task #3150): deterministic seeded Leiden
  communities over org-visible active entity-to-entity facts weighted by
  confidence, `community` nodes with `member_of` edges and deterministic
  summaries (top entities by PageRank, top predicates, date range, fact ids),
  versioned rebuilds that close prior `member_of` edges, `agent.kg.communities_rebuilt`,
  the scheduled `kg_communities_interval_s` job, and the `kg_search`
  `mode = "global"` community leg with fenced summaries.
- Knowledge-graph model extractor, tier-3 resolution, and review queue
  (task #3149, slice K7): added the `Extractor` trait and OpenAI-compatible
  client over `ua-ingress` (`UA_KG_EXTRACT_API_KEY` only, off by default,
  double-gated by `[kg.extract]` and `orgs.kg_model_extraction`), raise-only
  `orgs.kg_accept_threshold`, `system_doctor` `kg_model_extractor`
  diagnostics (`unconfigured` when opted in without hub config), nonce-fenced
  untrusted prompt scrubbing and ontology validation, tier-3 trigram and
  deterministic multi-signal entity scoring with proposed `same_as` edges,
  and the `kg_review_queue` and `kg_model_extract` tools.
- Knowledge-graph retrieval tools `kg_search` (lexical alias FTS5 + rendered
  fact sentence BM25, optional semantic embeddings via `ua-memory`, bounded
  Personalized PageRank over visible facts, RRF fusion, and `explain` shortest
  paths with OS-CSPRNG fenced evidence), `kg_path` (bounded bidirectional
  shortest path with fenced evidence), and `kg_entity_timeline` (chronological
  world-time entity fact history), plus active KG facts inside `context_pack`
  and `ua kg bench` multi-hop QA scoring (task #3148).
- Memory §5 graph leg and knowledge-graph mention projection (task #3147,
  K5 of `docs/knowledge-graph.md`):
  - Distinct live `org`-visible mention keys in `memory_entities` are
    projected into `graph_nodes` (`kind = 'memory_entity'`,
    `external_id = '<kind>:<value>'`) and deterministically linked to
    resolved, organization-visible canonical `entity` nodes via `refers_to`
    edges (reconciled on `memory_save` and `kg_entity_upsert`, with
    idempotent batch catch-up in `ua_graph::projection::project_org_mentions`).
  - `memory_search`'s graph leg follows active `refers_to` edges (respecting
    `as_of`, `merged_into` survivors, caller `VisibilityScope`, and
    eligible-only hub cutoffs) to surface cross-alias and cross-kind note
    neighbors with `refers_to` provenance in `explanation.graph_via`.
  - Private-only mention keys are never projected as organization-visible
    nodes, and hidden notes or private/cross-org entities never bridge or
    shift visible recall.
- Knowledge-graph ingestion foundation and vault `links_to` indexing
  (task #3146, K4 Slice 1 of `docs/knowledge-graph.md` and `docs/graph.md` C2):
  - Added deterministic structural extractor (`ua_graph::extract`) covering
    YAML front-matter ontology predicates, `[[wikilinks]]`, PR and task
    references, repositories, projects, branches, URLs, and known agents /
    organization members, with code-fence/inline-code immunity, hard
    per-episode caps (64 entities, 128 facts, 32 aliases, 16 KiB span budget)
    reported explicitly on truncation, and the `#3119` replace fail-safe
    guard (`>10` and `>75%` closed rows refused unless forced).
  - Indexed vault notes as `vault_note` nodes and `[[wikilink]]` edges as
    `links_to` (`vault:wikilink` scope) incrementally on `vault_write`,
    `vault_move`, and `vault_journal`, plus full-vault sync guarded by the
    `#3119` fail-safe (`sync_vault_for_hub`).
  - Wired `vault_query` to run Personalized PageRank through
    `ua_graph::seed_expand` over indexed `vault_note` / `links_to` rows
    (`graph.source = "graph"`), keeping the disk walk as a fallback for
    unindexed notes.
  - Added `kg.v4.ingest` (`kg_ingest_log`) + `organization.v1.kg_ingest`,
    `episode` nodes and domain-owned `derived_from` lineage edges, the
    `ua_graph::ingest` transaction-per-episode pipeline (content-hash gate,
    entity resolution with private-note non-leakage, K3 fact assertion and
    idempotent source attachment, `#3119` replacement fail-safe, hourly org
    rate limit, and `agent.kg.episode_ingested` ledger events), the `kg_ingest`
    MCP tool, and the scheduled background ingester (`kg_ingest_interval_s`).
- Knowledge-graph facts (task #3145, K3 of `docs/knowledge-graph.md`):
  bitemporal entity facts (`graph_edges(kind = 'fact')` with
  `assertion_scope = predicate_id`), literal facts (`kg_literals`) and
  evidence (`graph_edge_sources`) in the `kg.v3.facts` schema part with
  `organization.v1.kg_facts` tenant triggers. `kg_fact_assert` validates the
  published ontology's domain, range and literal datatype, world and record
  time, and noisy-or confidence from sources (capped at 0.99 for model
  extraction); agents propose facts unless the predicate has `auto_accept`
  and the assertion is not model-extracted, while operators write active
  facts. `kg_fact_review` accepts or rejects proposed facts with reviewer
  authority and refuses self-review; `kg_facts` reads with `as_of`/`world_at`
  filters plus endpoint and episode-source visibility. A `cardinality = one`
  active assertion with a later world start invalidates the old fact
  bitemporally, copying its live sources; a same/older start writes a
  proposed `contradicts` edge between the two object entities (or a
  `meta_json` note for literals). Conflict routing, duplicate refusals and
  review gating apply the same visibility rule as reads: a fact hidden from
  the caller is left alone and never named. Events `agent.kg.fact_asserted`,
  `agent.kg.fact_accepted` and `agent.kg.fact_invalidated` land on the
  affected organization's ledger and carry ids and counts only outside the
  default organization. Closing an episode closes its source rows and
  unbacked facts (unless a person asserted them directly).
- Knowledge-graph entities (task #3144, K2a of `docs/knowledge-graph.md`):
  `kg_entity_upsert` resolves a described entity to an existing one, by a
  live key and then by one exact normalised name within its class, or
  creates it with a stable `<Class>:<ULID>` id; `kg_entity_get` reads an
  entity with its class ancestry and live names, following a merge to the
  survivor. Names (label, aliases, keys) live in a new `graph_node_aliases`
  table with a trigram search index; they are retired, never edited or
  deleted. Private entities are never read or matched by other callers, and
  events of non-default organizations carry ids only.
- Knowledge-graph bench (task #3144, K2b of `docs/knowledge-graph.md`):
  `kg_bench` example (`ua kg bench` once the `ua kg` CLI lands) resolves a
  synthetic two-organization fixture through `kg_entity_upsert` and scores
  pairwise entity-resolution precision, recall and F1, per-category
  accuracy, and leak checks (no caller resolves to, is offered or can read
  another organization's or another caller's private entity). CI holds the
  floor in `crates/ua-tools/bench/kg/floor.json`; sections for later slices
  report `not_built`. See `docs/evals/kg-bench.md`.
- Knowledge-graph resolution visibility (task #3144, K2b): tier 2 matches
  only entities with the requested visibility, team and owner. An
  organization-visible `kg_entity_upsert` no longer lands on the caller's
  private namesake, and a private upsert no longer adds its names to an
  organization entity (which published them to the organization). The kg
  bench gains a private-name leak check and three cases, and its floor
  ratchets to precision, recall and F1 of 1.0.
- Knowledge-graph entity merge (task #3144, K2b): `kg_entity_merge` folds one
  entity into another (an active `same_as` edge, `merged_into`, names copied
  to the survivor, facts and literal facts closed and re-written there with
  their sources) and `kg_entity_unmerge` restores exactly what that merge
  moved, as new rows, recorded in the new `kg_merge_moves` table. Both need
  reviewer authority; the entities must be in the same visibility partition,
  and every fact moved must be visible to the caller (`merge_scope_denied`).
  Events of non-default organizations carry ids and counts only.
- Knowledge-graph ontology registry (task #3143, K1 of
  `docs/knowledge-graph.md`): `kg_ontology_get`, `kg_ontology_propose` and
  `kg_ontology_publish` list, draft and publish an organization's classes
  and predicates on top of a built-in core pack. Agents write drafts; only a
  verified human operator or the organization's owner publishes, and only
  published definitions resolve. A one-time upgrade
  (`graph.v4.knowledge_columns`) rebuilds `graph_nodes` and `graph_edges`
  to admit the knowledge kinds and columns, keeping every row, index and
  trigger.
- Add Slice 0 design note `docs/metrics.md` specifying `ua-rust`'s declarative
  metric registry (Apache Ossie `0.1.1` YAML definitions, OKF v0.3
  `usecases/ossie` stage-1/stage-2 guards, deterministic SQLite compiler with
  mandatory in-SQL tenant and reader scope injection, `metric_list` /
  `metric_query` contracts, confirmed hub consumers, and the `#3158` attested
  computation boundary) (task #3123).
- Context packs match notes by task, branch and project references.
  Saving or restoring a note extracts its entities locally (task #3113).
- The Control Center offers an editable example and two messages to guide
  connected assistants through drafting and reviewing a shared task
  (task #3104).
- Document a proposed release-to-handoff proof and test that an unrelated
  coordinator receives only redacted entries for the review message and
  sealed note in a migration manifest (task #3103).
- Check a detached sealed-handoff assertion offline with `ua-verify`.
  Report the hub claim separately from independent verification and
  refuse mismatched release evidence (task #3103).
- Link a release to the exact sealed handoff its reviewer received:
  `session_handoff_seal` takes `message_id` and `revision_id`,
  `task_check_record` takes `handoff_binding`, and `git_merge_task` freezes
  the link. An organization owner or admin can grant one auditor a signed,
  hub-attested receipt for one release (`handoff_receipt_grant`,
  `handoff_receipt_sign`, `handoff_receipt_revoke`, read with
  `handoff_receipt`). It names no participant and no content (task #3103).
- Add `ua evidence sign --handoff-grant` to sign such a receipt offline
  (task #3103).
- `git_merge_task` returns `handoff_warning` when no sealed handoff is linked
  to the release, in `dry_run` too, and keeps the merge event when storing the
  link fails (task #3103).
- Fix `ua-verify` refusing a valid handoff receipt whenever a task's position
  in its organization differed from its id (task #3103).
- Cost ledger slice S4 (`#3080`): added Claude Code, Codex, and Antigravity stream/receipt usage parsers (`ua-cost::usage`) with billing detection and sticky `cost_complete`, wired into the local dispatch supervisor and `node_receipt`.
- Added `ua usage measure` and `ua usage hook` CLI subcommands to measure local Claude Code (including subagent) and Codex transcripts once per message id and report `harness_reported` spend via `cost_record`.
- Added read-only `GET /api/costs` JSON endpoint and `/ui/costs` Control Center page backed by `Registry::call("cost_rollup", ...)`, supporting per-session and per-dimension rollups.
- Cost Ledger S3 hard-stop enforcement gates and run-scoped dispatch halts (`docs/cost-ledger.md` §§7.1–7.2):
  - Additive `dispatch.v6.run_halt` (`dispatch_run_halts`) and `organization.v1.dispatch_run_halt` schema parts, plus `ua_store::dispatch_halt::active_run_halt`, `raise_run_halt`, `clear_run_halt`, and `queued_node_items_for_run`.
  - Clean query split: admission gates continue consulting global/org `active_halt` only, while item claim, executor launch/supervise, lease reaper, and node heartbeat consult `active_run_halt(conn, org, run_id)` so a run-scoped halt stops only that run without blocking sibling runs in the same organization.
  - Atomic `BEGIN IMMEDIATE` budget gates in `task_claim` (admission and lease renewal), `task_update(status="doing")`, `dispatch_task`, `dispatch_resume`, `node_dispatch`, and in-flight `cost_record` (`budget_stop: true` with atomic run halt, queued node-item cancellation, and deduplicated `agent.budget.blocked` / `agent.budget.run_stop` events).
  - Structured `details` payload on `UaError::Denied` (`budget_exceeded`) matching `docs/cost-ledger.md` §7.2, and active task-lease / standalone node-item exposure in `open_active_runs`.
- Cost ledger slice S2 (#3078): fail-closed `budgets:` parser in `policy.yaml` (hub-operator managed with optional `org_id` selector, `run_reserve_usd` default `0`, strict unknown-key rejection), `budget_status` reporting live committed/remaining micro-USD plus `uncovered_unknown_runs` and `uncovered_unknown_microusd`, deduplicated `agent.budget.warning` emission from `cost_record` per `(org_id, budget_name, scope_kind, scope_id, period_key)`, approval-gated `budget_override_request` (requiring human `Authority::Operator` approval receipt) and `budget_override_revoke`, and evidence-bundle egress rules for `agent.budget.*` channels.
- Cost ledger slice S1 (task #3077): the `ua-cost` crate, the `cost.v1`
  schema part (`cost_events`, `budget_overrides`, born tenant-scoped, with
  `organization.v1.cost` adding the organization triggers), and the
  `cost_record` and `cost_rollup` tools. `cost_record` appends one spend
  event and its `agent.cost.recorded` ledger event in one transaction,
  attributed to the verified caller; money is integer micro-USD parsed from
  `cost_usd` (a decimal string or number), and an idempotency key is unique
  per organization (an identical replay returns `duplicate: true`, a changed
  payload is `idempotency_conflict`). A `run_id` is fenced to the principal
  that first recorded under it in the organization: another principal's
  report under it is refused (`run_fenced`) unless the caller is an
  operator, checked in the insert's transaction. `cost_rollup` totals the
  caller's organization by org, agent, task, session, run, provider, model
  or billing over `[since, until)` (default the current UTC month); a caller
  that is not an operator sees only its own spend. A run is keyed by its
  principal and `run_id` together, so two principals' runs never merge; a
  run stays incomplete once any event is, and stays api-billed once any
  event is. `agent.cost.recorded` exports in clear with an explicit field
  allow-list.
- Write-time secret redaction across `memory_save` (title, content, tags,
  evidence), `message_send` (body and typed handoff strings), `task_add` /
  `task_update` (title, notes, `append_note`, `evidence_ref`, `waiting_on`,
  `terminal_predicate`), `task_comment` (body), and their emitted ledger
  events, backed by shared `ua_core::redact::redact_secrets` and reporting
  `redacted: n` in tool results when secrets are scrubbed (task #3074).
- Org-scopable storage retention configuration (`Config::retention`, off by
  default; `[retention]` + `[retention.orgs.<org_id>]`) for `message_index`,
  `tool_calls`, and ended `agent_sessions`, executed in the lease reaper while
  keeping `event_log` append-only (minimizing `agent.message.*` ledger bodies
  when message retention is enabled for an organization).
- Policy presets (`#3073`, P1): a `policy.yaml` may declare `preset: observe | balanced | locked`. The preset expands deterministically at load time into `preset-*` baseline rules (the prefix is reserved for explicit rules), `locked` sets `default_action: deny`, and explicit settings may only tighten the preset: `enabled: false` and `default_action: allow` under `locked` are refused, an explicit `allow` rule whose tool pattern overlaps a preset `deny`/`require_approval` rule is refused, and additional rate limits only add bounds. Unknown presets fail closed. `ua doctor` and `config_revision_manage:show` report the declared preset and expanded rule count.
- Generic oversized-result handle at `Registry::call` (#3072): when a
  `read_only` tool on the pinned `RESULT_CAP_ELIGIBLE` agent-context
  read/list/search allowlist returns JSON on an interactive agent transport
  (`mcp`, `stdio`) whose compact wire size exceeds `tool_result_cap_bytes`
  (default 256 KiB; `0` disables), the hub redacts secrets and stores the
  pretty-printed JSON in `tool_outputs`, returning a bounded
  `{oversized: true, output_handle, bytes, preview, ...}` envelope readable
  with `tool_output_read`. Pass `full_output: true` to opt out and return the
  raw unredacted result inline (`full_output` is stripped before `admit` across
  all transports so approval payloads never carry it, and is advertised in MCP
  schemas for eligible tools; note that the stored handle copy is
  secret-redacted while `full_output: true` returns the raw value inline).
  Write tools, programmatic adapters (`http`, `cli`, `ui`, `internal`,
  `slack`), machine payloads (`node_config`), self-capping proxies
  (`mcp_gateway`), budgeted packets (`context_pack`, `session_packet`),
  exports, and cursor-paged/handle tools (`tool_output_read`, `run_cmd`,
  `task_list`, `event_log_query`) always return inline.
- Output handles for `run_cmd` and the `tool_output_read` tool, plus the
  `tool_outputs.v1` and `organization.v1.tools.tool_outputs` schema parts
  (task #3071). When `run_cmd` cuts its reply at 50 KB it now keeps each
  non-empty stream (secrets redacted, up to 4 MiB each) under one random
  `output_handle` and reports `output_streams` and `output_expires_at`.
  `tool_output_read` returns a line window (`offset`, `limit` up to 2000,
  `next_offset`) or only the lines containing a substring, within a 64 KiB
  reply. Only the caller that ran the command, in its organization, can read
  a handle; any other handle, including an expired one, is `not_found`.
  `tool_output_retention_hours` (default 24, at most 720; 0 stores nothing)
  sets the expiry, and each store purges a batch of expired rows.
- `context_pack` MCP resources: `ua://memory/context-pack`, `ua://tasks/{id}/context-pack`, and `ua://memory/context-pack/{query}`, routed through `Registry::call` with full profile and tenant enforcement (#3056).
- Hook delivery and 128-bit OS-CSPRNG per-pack fencing (`ua_memory::pack::render_hook_block`, `context_pack(format="hook")` omitting raw unfenced `items`, and `POST /api/inbox/session` with `source="compact"|"resume"` or `include_context_pack=true`): scrubs marker/delimiter occurrences from untrusted text, enforces the interim §6 injection rule (verified-human and caller-owned notes injected, others listed by id and escaped title; team-seat reach waits for `memory.scope.v2`), and prepends live task state (preferring the request/session `task_id` from the real task row, falling back to the caller's active `doing` claim: stage/goal/focus, graded checks, open PRs/heads, recent evidence events, open errors) on compaction/resume (#3056).
- Session-grant narrowing for `context_pack` (`ACP_SESSION_ALLOWED_TOOLS` + `SessionGrant::narrow` pinned to the grant's own `task_id`, refusing `query` or other task ids) (#3056).
- Contradiction workbench and `context_pack` contradictions section, slice P4b
  (task #3055). `memory.links.v1` adds `memory_entities` and `memory_links`
  (proposed contradictions included), the organization fences and tenant part,
  the accepted-relation mirrors for `supersedes`, `contradicts` and `evidence`,
  and the idempotent backfill. `memory_conflicts` lists open pairs whose two
  notes the caller can see, proposed ones marked, with an HTML-escaped
  rendering for a review inbox. `memory_conflict_resolve` accepts a proposal,
  supersedes A or B, sets both notes valid over different ranges, or dismisses
  the pair; the resolver must own both notes or be a person session with
  `team_lead` or above. `context_pack` gains the contradictions section after
  episodes: the far side of open accepted contradictions touching notes already
  included, deduplicated and under the same prefix budget rule.
- `memory_distill` and the `memory.episodes.v1` schema part, plus the
  `context_pack` episodes section, slice P4a (task #3054). `memory_distill`
  turns a session or dispatch run the verified agent caller owns into one
  episode note (`episode_key` `session:<id>` or `run:<id>`, partial unique
  index per organization): a repeat call updates it and two concurrent first
  calls leave one. It caps each field and the rendered note, records evidence
  naming the session or run (and the session's task), and hides no size or
  ownership failure. `context_pack` lists the caller's own episodes from the
  last 14 days after decisions, newest first, deduplicated against earlier
  sections and cut by the same prefix budget rule, honouring `as_of` and
  counting no access or recall.
- `context_pack` decisions section and `memory_feedback_events`, slice P3
  (task #3050): after the task and title sections, the pack lists notes
  tagged `decision` with salience 0.7 or more at `org` visibility that a
  verified human owns or confirmed (marked `helpful`), highest salience
  first, ties by note id, each note once. Under `as_of`, only confirmations
  recorded by then count; the budget's prefix rule runs across sections.
  `memory_feedback` now also writes one `memory_feedback_events` row per call
  (schema parts `memory.feedback.v1` and
  `organization.v1.memory_feedback_events`), in the same transaction as the
  counters, recording whether a verified human gave the signal.
- Mixed-workload benchmark harness (task #3034): the `bench_mixed` example of
  `ua-server` seeds a disposable two-organization hub with an active policy
  and drives registry calls, the HTTP API, the dispatch poll and event streams
  per client count, recording latency percentiles, throughput, CPU, peak RSS,
  WAL growth and SQLite VM work, with `summary` and `compare` subcommands.
  `tests/hot_query_work.rs` bounds VM work on the hot reads in CI, and the
  manual `bench-mixed` workflow runs the tiers with an optional baseline ref.
- TypeScript SDK streams tool progress (task #3030): `HubTransport` reads
  a `text/event-stream` response chunk by chunk when the fetch result has a
  readable body, so `onProgress` fires as each progress frame arrives rather
  than after the final response. A fetch without a readable body keeps the
  buffered path. New exports: `SseFrameParser` and the types
  `FetchBodyReader` and `JsonRpcFrame`.
- Readiness probe endpoint `GET /readyz` (task #3022, slice S1): unauthenticated
  and outside `guard::protect` host checks for kubelet/load-balancer pod-IP
  probes; returns `503 Service Unavailable` (`reason: "draining"`) immediately
  once the server shutdown token cancels (while `GET /healthz` stays `200 OK`),
  runs a bounded SQLite read probe (`Db::ping_async`) returning `503`
  (`reason: "store_unavailable"`) without leaking internal details when the
  store is wedged, and returns `200 OK` when ready.
- Structured JSON logging via `UA_LOG_FORMAT=text|json` (default `text`,
  fail-closed on unrecognized values) while preserving `CAPPED_TARGETS`
  suppression for `rmcp`, `tungstenite`, and `tokio_tungstenite` (task #3022).
- Composable Docker Compose override files
  (`deploy/docker/compose.litestream.yaml`,
  `deploy/docker/compose.proxy.yaml`, `deploy/docker/compose.airgap.yaml`)
  preserving the hardened loopback defaults and sibling workspace mount
  (task #3022).
- `coordination_manage(action="agent_rename")` (slice I10, §10 rows 11 and 18): renames an agent within the caller's organization while preserving its immutable `agent_id`, grants, seats, nodes, managed tokens, and ledger attribution, atomically rotating its `principal_names` interval and moving any bound `agent_lifecycle` row off the old label.
- Integration test coverage for §10 rows 11, 12, 16, and 18 (`identity_two_org`, `github_webhook`, and `ops_cli`).
- `context_pack` tool, slice P2 (task #3011): the memory to start a task with,
  cut to a token budget (4 characters per token over title and content).
  Notes carrying the evidence ref `task:<id>` come first, then notes matching
  the task's title and the query by the scoped BM25 leg of `memory_search`;
  ties break by note id, so the same state and `as_of` give the same pack.
  Every candidate passes the readers' eligibility filter, the pack stops at the
  first note that does not fit and never truncates one, each item cites its
  note id and section, and building a pack counts no access or recall. Every
  profile that allows `memory_search` allows it.
- Design federated browser sign-in for people across Google, GitHub OAuth Apps,
  and generic OIDC, covering `(issuer, subject)` identity keying, operator-bound
  bootstrap, rate- and row-bounded `/start` writes, PKCE/state/nonce-digest/JWKS
  invariants, GitHub verified primary email checks, fail-closed linking,
  `ua-ingress` SSRF policies, no-email org-scoped ledger events, and
  `ua login-revoke` integration (task #3007).
- Self-hosting design specification (`docs/self-host.md`, slice S0): defines
  the Kubernetes Helm chart (`StatefulSet` single-writer + `ReadWriteOnce` PVC
  + Litestream sidecar + `NetworkPolicy`), Docker Compose production override
  files (`litestream`, `proxy`, `airgap`), `/readyz` readiness probe and
  `UA_LOG_FORMAT=json` requirements, zero-network air-gap bundle with pinned
  `bge-small-en-v1.5` embedding model, FIPS-module TLS build (`rustls` on
  `aws-lc-rs` FIPS) with workspace crypto inventory,
  enterprise SSO/SCIM boundaries, upfront decisions (`D-1`–`D-4`), ordered
  slices (`S0`–`S6`), and acceptance matrix (`A1`–`A12`) (task #3006).
- Operator approvals design document (`docs/operator-approvals.md`) covering
  Slack, Microsoft Teams, and mobile push notifications with exact
  `(org_id, approval_id, payload_sha256)` binding, reconciling the `#2724`
  notify-only baseline and passkey step-up, framing upfront maintainer
  decisions D-1 and D-2, and defining delivery slices S0–S4 (task #3005).
- OpenTelemetry export design specification (`docs/telemetry.md`, task #3004,
  slice S0): defines the GenAI semantic convention mapping for governed
  `execute_tool` spans, permanent privacy and secret-redaction invariants,
  OTLP/HTTP-protobuf egress through `ua-ingress` (`policy::OTLP_EXPORTER`),
  `[telemetry]` configuration and subscriber reload/flush lifecycle, doctor
  checks, and the S0/S1/S2 delivery plan.
- Optional OpenTelemetry trace export through the guarded OTLP/HTTP transport
  (`--features otel`). Operators can enable a hub-wide collector, configure
  sampling, and inspect exporter status in the doctor. HTTP and MCP requests
  carry W3C trace context into governed tool spans.
- Design specification for the org-scoped cost ledger, integer microdollar
  accounting, `policy.yaml` budget warn/hard-stop enforcement on claim and
  dispatch gates, approval-gated operator overrides, and metered billing
  readiness (`docs/cost-ledger.md`, task #3003 Slice S0).
- `ua connect <harness>` configures Streamable HTTP `/mcp` entries (and
  optional Claude Code `SessionStart` hooks) across Claude Code, Codex, Cursor,
  Gemini CLI, Antigravity, GitHub Copilot, OpenCode, and Hermes with unified
  diff preview (`--dry-run`), symlink refusal, atomic replacement, and
  timestamped backups, never writing raw bearer tokens to disk (task #3002).
- `ua connect --check <harness>` validates the configured harness entry and
  executes a live Streamable HTTP `/mcp` conformance probe via `ua-ingress`
  (`policy::CONNECT_CHECK`), verifying `tools/list`, a governed `profile_status`
  call, and ledger visibility via `evidence_append` + `event_log_query`
  (task #3002).
- Design document for the hosted and self-hostable Ed25519 anchor witness
  (`docs/anchor-witness.md`, task #3001, Slice S0): specifies the
  `POST /v1/anchors/witness` protocol, `ua.evidence.witness_receipt.v1`
  canonical Ed25519 countersignature format, write-once GCS WORM storage
  (`ifGenerationMatch=0`, `roles/storage.objectCreator`-only IAM) with
  idempotency analysis, hub `ua-ingress` (`LEDGER_ANCHOR`) and
  `witness_countersig_ed25519` offline verifier alignment, upfront maintainer
  decisions (irreversible 7-year Bucket Lock, key custody, caller auth), and
  Slices S1–S3 delivery plan.
- Added the Slice S0 design specification for offline-verifiable `ua Evidence` entitlements (`docs/entitlement.md`), covering the `ua.entitlement.v1` Ed25519-signed licence format, zero phone-home verification on the existing `edition` seam, clock-driven grace/expiry degradation to read-only evidence with zero ledger loss, `system_doctor`/`ua doctor` reporting, and maintainer decisions on Apache-2.0 gating and signing-key custody (`#3000`).
- Release pipeline (task #2999): `.github/workflows/release.yml` builds the
  `ua` binaries for Linux x86_64 and aarch64 and macOS aarch64 (through
  `binaries.yml`, which gains the Linux aarch64 build), `SHA256SUMS` with a
  keyless cosign signature, a CycloneDX SBOM, SLSA build provenance and SBOM
  attestations, the `deploy/docker` image for linux/amd64 and linux/arm64,
  the npm candidates of `sdk/typescript` and a rendered Homebrew formula.
  Every run is a dry run unless a maintainer dispatches it on a `v*` tag
  with `publish=true`. `install.sh` installs a release into `~/.local/bin`
  after checking the checksum and, with cosign installed, the signature;
  `packaging/homebrew/ua.rb.template` is the formula template.
  docs/operations.md section 11 lists the maintainer's steps.
- Added `ua Evidence` compliance mapping packs (`packs/compliance/{soc2-cc6-cc7-cc8,eu-ai-act-art12,iso-42001}.yaml`), schema-checked offline report evaluator (`ua_tools::families::compliance_packs`), governed read-only operator tool `compliance_pack_report`, and documentation (`docs/compliance-packs.md`) mapping exported ledger channels, bundle artifacts, verifier claims, and known gaps to SOC 2 (CC6/CC7/CC8), EU AI Act Article 12, and ISO/IEC 42001 AIMS areas (`#2998`).
- An open, versioned spec for evidence bundles (`spec/evidence/SPEC.md`):
  layout, canonical serialisation, the hash-chain rules, checkpoint
  signatures, anchors, receipts and verifier exit codes, with 65 test vectors
  (one rule broken per vector) in `spec/evidence/vectors/` (task #2997).
- `ua-verify`, a standalone offline verifier that depends only on hashing,
  signature and encoding crates, never on `ua-store`, `ua-tools` or
  `ua-server`; a `cargo metadata` test holds that boundary, and both it and
  the reference verifier must reach each vector's documented result
  (task #2997).
- Governed MCP Resources for plans (`ua://plans`, `ua://plans/{id}`), vault notes (`ua://vault/notes`, `ua://vault/notes/{path}`), and organization registry/memberships (`ua://org/chart`, `ua://org/members`), all routed strictly through `Registry::call` inside `grant::scope` so profile visibility, org isolation, role checks, and `tool_calls` auditing match their backing tools (`plan_manage`, `vault_list`, `vault_read`, `org_registry_read`, `org_member_list`).
- Downstream MCP gateway per-tool SHA-256 definition pins (`tool_sha256` on
  `ServerSpec`) over canonical `(name, description, input_schema)`. Pinned
  calls verify the server's live `tools/list` definition before invoking the
  tool, refusing drift, disappearance, duplicates, or truncated tool lists
  with `tool_definition_changed` and auditing each refusal on
  `agent.mcp_gateway.call`; `mcp_gateway` live `list` reports each catalogued
  tool's `definition_sha256` and `pin_match` (task #2987 / #2720).
- Advertise and serve governed MCP Prompts (`prompts/list`, `prompts/get`) on `/mcp` and `ua mcp` for version-pinned organization skills (`skill:<name>@<version>`), routed strictly through `Registry::call` (`skill_registry` `list`/`get`) inside `SessionGrant` scope with zero-existence-leak profile filtering, per-organization isolation, yank enforcement, hash verification, and `tool_calls` auditing (task #2986 / #2720).
- `ua evidence anchor --discard-pending --reason <TEXT>` (backed by atomic `ua_store::ledger_anchor::discard_pending_anchor`) provides an explicit operator exit path for a permanently rejected or corrupt in-flight `pending_record_json`: refuses while an active claim lease is held, clears `pending_record_json`, and atomically appends an `evidence.anchor.pending_discarded` ledger event so the next anchor rebuilds cleanly from `last_anchored_seq + 1`.
- Include visible supersession lineage in `session_packet`: live notes in `memory` carry `supersedes` when they replace visible notes, and a separate `superseded_decisions` list records each replaced note with `superseded_by` while keeping superseded notes out of `memory` and enforcing caller read scope (`MEMORY_SCOPE_S`) on the lineage query (task #2982).
- Off-box ledger range anchoring and verification (task #2979 / #2899 item 1):
  - New `ledger.v2.anchors` schema part (`ledger_anchors` append-only local
    receipt log and single-row `ledger_anchor_state` operational health table).
  - Contiguous hashes-only range anchors (`AnchorRecord`: `version`, `from_seq`,
    `to_seq`, `count`, `first_prev_hash`, `first_hash`, `head_hash`,
    `anchored_at`) — no event payloads, actor labels, org names, or channels
    leave the box.
  - Operator-configured sink (`UA_LEDGER_ANCHOR_URL`, `UA_LEDGER_ANCHOR_HEADER`,
    `UA_LEDGER_ANCHOR_SECRET`, `UA_LEDGER_ANCHOR_INTERVAL_S`,
    `UA_LEDGER_ANCHOR_MAX_STALE_S`, `UA_LEDGER_ANCHOR_MAX_ATTEMPTS`) routed
    strictly through `ua_ingress::Outbound::pinned` under the new
    `ledger.anchor` policy (`Addresses::OperatorConfigured`, no redirects,
    cleartext credentials refused off loopback).
  - `ua evidence anchor` to publish the next unanchored range and
    `ua evidence verify-anchor` (`--from-sink`, `--anchor-file`, `--local`) to
    recompute hashes across anchored ranges and report match or divergence with
    exact `(from_seq, to_seq)` ranges, plus a non-blocking periodic publisher in
    `ua serve`.
  - `system_doctor` `ledger_anchor` check (zero network calls) that degrades on
    delivery failure, missing initial anchor, or unanchored events exceeding
    `ledger_anchor_max_stale_s` without ever blocking ledger writes, documented
    in `docs/operations.md`.
- Direct unit test `stage_refuses_enforced_profile_without_fs_read` covering
  `skill_registry::stage()`'s defense-in-depth `fs_read` profile guard and
  module-doc note on Unix `openat` + `O_NOFOLLOW` workspace reads (task #2978).
- The SSE isolation test in `ua-server` drains org-b's live stream and its
  `Last-Event-ID` backfill past org-a's unredacted `harness_config_closed`
  event, so both deliveries prove org-b never receives it (task #2970).
- **Added** a two-way direct `event_log` SQL reader ratchet (`crates/ua-core/tests/event_log_reader_guard.rs`) beside `org_guard` with a closed five-value reason vocabulary (`scoped`, `namespaced`, `after-auth`, `hub-wide`, `hub-internal`) documented in `docs/policy.md` (#2967).
- **Fixed** `harness_config` close events dropping non-default node names after `VISIBLE_EVENT` org filtering landed, verified tenant readability and cross-org isolation across `event_log_query`, `export_migration_manifest`, and SSE, and blocked disallowed or malformed companion `.md` front matter at `skill_registry` staging time (#2963).
- Changelog fragments (task #2953): a pull request adds its entries as
  `changelog.d/<task-id>.md` instead of editing CHANGELOG.md, so one landing
  no longer makes every other open pull request conflict.
  `scripts/changelog-compile.sh` folds the fragments into the Unreleased
  section and deletes them when a release is cut (`--check` only validates
  them), and the `vocab` CI job runs `scripts/changelog-gate.sh`, which fails
  a pull request that edits CHANGELOG.md unless it is a release compile or is
  listed in `scripts/changelog-grandfathered.txt`.
  `scripts/changelog-gate-selftest.sh` covers both scripts.
- Tool dispositions from the parity inventory (task #2926). The six
  `horizon2_*` tools and `org_proposal` are registered as deferred tools
  (`ua-tools` `families::deferred`): every call answers the new error
  `not_implemented` (reason code `tool_deferred`, HTTP `501`) with what the
  tool waits for, before any approval is parked, and reads and writes
  nothing. `GET /api/work-proposals` and `GET /api/work-proposals/{id}` read
  work proposals through `coordination_manage` with the Python hub's shapes;
  `/api/org-proposals*` and `/api/proposals` answer `501` naming their
  disposition. `docs/parity.md` records these, schedules the family reviews
  of `bug_worker_manage`, `red_team_qa` and `synthetic_workflow`, and keeps
  at Defer, unregistered, ten candidates for Drop that the maintainer has not
  approved: the GCP tools, the credential pool, `model_quota_status`,
  `deployment_claim`, `gemini_ask`, `pi_run_task`, `propose_skill_clusters`,
  `browser_derive_task_reference`, `cloud_worker_recover` and the LLM broker
  route.
- Scoped recall for memory notes (task #2847, parts A and B). The
  `memory.scope.v1` part adds `visibility` (`private` or `org`), an owner
  key (`owner_type`, `owner_id`; a user, agent or organization id, never a
  label) and `owner_verified`; a trigger refuses a private or verified note
  with no owner. `memory.scope.v1.backfill` makes every existing note
  org-visible, owns it by the membership its author names in the note's own
  organization, else its agent, else the organization, and verifies none.
- Every reader of memory is scoped: a caller sees its organization's `org`
  notes and the `private` notes it owns, by the same key its writes stamp.
  An unverified caller sees `org` notes only. This covers `memory_search`
  (both legs, the contradiction count and the explanation), `memory_list`,
  `memory_get` (links, versions, `supersedes`), every write path that reads
  its target (update, `supersedes`, `contradicts`, the similar-note check,
  idempotent replay), `memory_delete`, `memory_restore`, `memory_feedback`,
  `memory_prune_candidates`, `recall_maintenance`, `platform_object_get`
  (`memory_note`), `export_memory`, `session_packet`, learning-proposal
  dedupe, vault ingest, `state_sync_verify`'s memory counts and the graph's
  `memory_note` join. A note the caller cannot see answers exactly like a
  missing one. A `superseded_by` or `contradicts` link to a hidden note
  reads as absent. `memory_promote` copies only `org` notes.
  Lexical scores still use FTS5's whole-index statistics, so a hidden note
  can shift a visible note's lexical score and order (never its presence);
  `docs/memory.md` §3 records this as a v1 exception until task #2975
  scores from scoped statistics.
- `memory_save` takes `visibility`. `private` is written only for an owner
  a read can match (a verified human, or an agent whose credential names
  its id); anyone else is refused (`verified_identity_required`,
  `owner_required`). An organization whose default is `private` (or `team`,
  until teams exist) writes `private` notes, and refuses such a writer
  unless it passes `visibility: "org"`. `team` is refused until teams
  exist. Only a note's owner widens it, and a replacement is at least as
  visible as the note it supersedes. A private note's ledger events carry
  ids only.
- The people bootstrap re-owns notes to a new membership without verifying
  them. `ua memory attest-owners --org --author` is the operator's way to
  mark them verified, with one ids-only `agent.memory.owner_verified` event
  per note on the note's organization's ledger. A note's `revision` changes
  once, because its digest now covers its scope.
- Two-organization matrix scorecard (task #2792, slice L1): the 23 rows of
  `docs/organization.md` §10 run as named checks in
  `crates/ua-server/tests/two_org_matrix.rs`, through the registry and the
  HTTP router with an A caller and a B caller, each ending pass, fail or
  not-built. The test fails on any difference from
  `crates/ua-server/tests/fixtures/two_org_matrix.txt`, in either direction.
  Measured at this commit: 13 pass, 6 fail, 4 not-built.
- Added a read-only Control Center page at `/ui/approvals/{id}` so a
  notification can link to one approval. Resolving it still uses the
  existing inbox form (task #2724).
- An approved pass past its TTL is labeled expired on that page and offers
  no revoke. The stored status stays approved.
- Parking an approval sends one notify-only chat notice through the
  notification webhook: the tool name and a link to `/ui/approvals/{id}`,
  nothing else. It is off unless `approval_notify` and `public_url` are set,
  a retried call sends nothing more, a failed send leaves the approval
  pending, and the notice never includes the payload. `ua doctor` reports
  `approval_notify`.
- MCP Resources (`resources/list`, `resources/templates/list`, `resources/read`)
  for tasks (`ua://tasks/open`, `ua://tasks/doing`, `ua://tasks/{id}/packet`)
  and memory (`ua://memory/recent`, `ua://memory/{id}`,
  `ua://memory/search/{query}`), routed strictly through `Registry::call` inside
  `grant::scope` with profile, organization, visibility, and audit equivalence
  to the backing tools (task #2720).
- `docs/dispatch-leases.md`: the contract for wakes, claims, leases, fences,
  retries, cancellation, recovery and budget stops, with a named test for each
  invariant and the known gaps (task #2719). No behaviour change.
- Workflow definitions accept `needs` and check template references against
  direct and transitive dependencies (task #2717). `workflow_list` shows
  the resolved dependencies. Existing linear workflows keep their digests.
  The loader accepts up to 64 steps per workflow.
- Workflow steps run on a deterministic ready-set scheduler: the lowest-index
  step whose needs are all `done` runs next, so fan-out and fan-in work and a
  linear definition keeps its exact order and report. A new per-step
  `on_failure: continue` lets independent branches finish after a step fails
  (the run still ends with that failure's status); dependents of a failed step
  do not run, and resume re-derives the ready set from completed checkpoints
  without replaying a completed branch. `on_failure: stop` (the default) is
  omitted from the definition digest so existing runs stay resumable.
- Ledger verification now refuses an imported or pre-migration row
  (`hash_v = 1` or unhashed) that names an organization other than the default
  (task #2697). The hash of such a row does not cover `org_id`, so an edit in
  place went unnoticed before. No stored row, hash or export format changes.
- Tests for the Unix-socket listeners (task #2944): with no `[sockets]`
  configuration the hub binds no socket, a socket directory alone binds none
  either, and with every policy configured the node, runs, operator and
  client sockets bind while `mcp` never does; the production router served
  over a socket answers 401 to a request without a bearer and 403 to
  `POST /oauth/register`. The macOS `getgrouplist` comment now agrees that
  Apple reports the stored count, not the needed one. Tests and a comment
  only.
- Control Center run and routine pages (task #2936): `/ui/runs` lists runs
  from `run_list`, filtered by agent and kind (passed to the tool) and by
  status (matched on the newest 200 runs, as the tool has no status filter);
  `/ui/runs/{id}` shows one run from `run_get` with links to its task,
  delegation and dispatch run; `/ui/routines` shows each routine from
  `routine_list` with its trigger, paused state and five newest fire
  receipts (status, reason, created task, workflow run). All three are
  read-only, run through the registry as the request's caller, and show a
  refused read on the page. The header links Runs and Routines.
- `coordination_manage` action `handoff_ground` (task #2925): the receiver's
  check of a typed handoff, with the Python hub's report shape. Each claim
  (the `reviewed_head_sha` and each `evidence` item) gets a tier and
  `verified`, `mismatch` or `insufficient`: a message between the handoff's
  parties and who sent it (never its body), a task's status, a vault or memory
  note the caller's profile may read, and a commit, PR or CI run read from
  GitHub only for a repository bound to a project when the organization has a
  token (otherwise `insufficient`). A high-risk `next_action` needs a verified
  T0 or T1 claim, and a handoff that says an approval was given is never
  `verified` (`authorization: "not_checked"`, read from `next_action` too).
  A cited message is T0 only when a person sent it as a verified identity, an
  `expect` a resolver does not recognise (any `expect` on a message, commit or
  doc claim) is `insufficient`, `high_risk_met` is false when any claim is a
  `mismatch`, and a GitHub 404
  is `insufficient` (the token may not see the repository). Visibility is
  `message_list`'s. Unlike the Python hub it writes no
  `agent.message.grounding` event; its only write is the session heartbeat
  when `session_id` is given.
- `coordination_manage` accepts the Python hub's spellings `dependency_list`,
  `dependency_add`, `dependency_remove`, `handoff_list` and `lineage` (they run
  those tools on `params`, gated under the tool's own name) and `handoff` (a
  full governed call of the `handoff` tool, so `delegate`'s gates apply)
  (task #2925).
- Merge notices (task #2933): when close-on-merge matches a task to a merged
  PR (webhook, poller or `queue_close_merged`), the task's claimant and
  `next_owner` each get one `inform` message from `pr-watch`, idempotent per
  (repository, PR, merge commit, task, recipient). The result reports them
  under `notified` and `notice_errors`. This replaces the Python hub's
  pr-watch merge message.
- Hook inbox routes (task #2919): `POST /api/inbox/session` registers or
  refreshes the caller's session (idempotent on `external_session_id`) and
  restates its idle-wake opt-in without granting it; `GET /api/inbox/summary`
  returns the read-only unread digest (newest first, at most 20 rows, `unread`
  and `newest_seq` over all unread mail, never marks mail read); and
  `POST /api/inbox/session/owed` reports what a session owes at a turn end
  (unanswered `expects_reply` mail, `next_owner` tasks, claims with no other
  action path) and ledgers each distinct owed set once on
  `agent.session.owed.turn`. The owed check runs through the registry as the
  new `coordination_manage` action `session_owed_check`, so profile, action
  and policy admission (policy key `coordination_manage:session_owed_check`)
  apply before it reads or writes anything. The shapes match the Python hub, so the shared
  `hub-inbox` hook runs unchanged. All three take only a hub bearer token
  (static or managed): a Control Center cookie, an OAuth token or a `uas_`
  session credential answers 401. Another agent's or organization's session
  reads as missing.
- Scheduled verified backups: `ua backup --dir DIR` writes
  `ua-<UTC timestamp>.db` and its SHA-256 manifest into a private directory,
  re-verifies the snapshot with a dry-run restore pinned to its digest
  (deleting it on failure) before giving it its final name, keeps the newest
  verified snapshot of 7 days and 4 older ISO weeks (`--keep-daily`,
  `--keep-weekly`; an unverified or interrupted run's files never take a slot
  and are removed, and a snapshot whose manifest's size or digest does not
  match is neither counted nor removed but reported), refuses to overlap
  another run on the same directory, and copies the snapshot and manifest to
  Google Cloud Storage with gcloud or gsutil when `--gcs-uri` or
  `UA_BACKUP_GCS_URI` is set, encrypting the snapshot with `age` first when
  `--age-recipient` or `UA_BACKUP_AGE_RECIPIENT` is set; a failed offsite
  copy fails the run with the local snapshot kept. New templates
  `deploy/systemd/ua-backup.service`, `deploy/systemd/ua-backup.timer` and
  `deploy/launchd/com.example.ua-backup.plist` run it daily
  (docs/operations.md, "Scheduled backups").
- `agent_roster` in `config.toml`, the fleet roster `agent_list` reports
  (the Python hub's `UA_AGENT_LABELS`). `agent_list` now lists fleet agents
  only, as the Python hub does: roster labels (or, with no roster,
  well-formed non-human labels) plus node-bound agents, with roster labels
  never seen as `unknown` (`include_configured`). Attribution strings move to
  `unregistered`. The roster applies to the default organization only.
- `deploy/workflows/`: the Python hub's reviewed workflow definitions ported
  (`weekly-export`, `audit-triage-file-tasks`, `post-merge-verify`,
  `smoke-echo`; not the role workflow `build-review-example` or
  `review-and-PR`, whose `review_and_notify` tool this hub lacks), with a
  test that each loads and passes only arguments its tools accept. Point
  `workflow_dir` at it.

- People and Control Center memberships (slice M2a of
  `docs/identity-migration.md`; no schema). On the hub host, `ua serve` and
  `ua login-link` run a once-only bootstrap for each configured
  `human_identities` label: a user, an `org_owner` membership in the
  default organization and the `org_bootstrap` tombstone, so a removed
  membership is never recreated and a membership the bootstrap did not
  create is never adopted. A hub owner is decided by user id. Login chooses
  a membership by credential (login link or passkey, never by the typed
  name), every request re-validates it (a removed or renamed membership
  ends the session, even when undone within the same second: the session
  id carries the membership's generation, a counter, not a timestamp), and
  `POST /login/switch` moves a session to the same person's membership in
  another organization with a new session id and CSRF token. Hub authority
  is the user's, by id, on every request: only a hub owner's session acts as
  a human; any other person, such as a hub owner removed from
  `human_identities` whose membership stays, acts as a `member` (verified
  as itself, `reviewer` profile, no human authority, no OAuth consent).
  `GET /api/session` lists the person's memberships and says whether they
  are a hub owner. `ua login-revoke <name|user-id> [--passkeys]` revokes a
  person's sessions, login links, ceremonies and optionally passkeys by user
  id on the hub host (`docs/operations.md`, section 8). The `is_human`
  checks outside `ua-org` are pinned at 37 (from 42) by `authz_guard`; M2b
  takes them to zero.
  - Revocation is now atomic with respect to in-flight sign-ins: the five
    sign-in writes (login link, passkey sign-in, organization switch, passkey
    registration, OAuth consent) re-check their source in the same
    transaction that writes the new credential, so a `ua login-revoke` that
    commits between a request's check and its write refuses that write
    instead of leaving a new session, passkey or consent. It does not end
    OAuth grants the person approved earlier or agent tokens they issued, and
    other requests already authorized by a session can still complete
    (`docs/operations.md`, section 8).

- Ledger attribution by principal id (slice I7e of
  `docs/identity-migration.md`; no schema, no new hash form). An event a
  governed call writes under its caller's own label carries
  `actor: {org_id, kind, id}` in its payload, from the credential's verified
  principal (`Registry::call` scopes it over the writes in the call's own
  task, not tasks it spawns; `ledger::append` stamps it). A claimed label, a person, the CLI and system jobs stamp
  nothing; an event of another organization than the caller's carries
  `actor: null`; client channels are never stamped, and a hub payload's own
  `actor` object is refused (`actor_reserved`). `ua_store::attribution`
  reads who an event is attributed to: a stamped event by its id, through
  any later rename, and never by label or by a payload `actor` string when
  it has none; a legacy event (before the boundary, a hash-chained
  `identity.actor.stamped_from` event the first stamping append writes,
  exported in clear) by resolving its originator through
  `principal_names` at the event's own time, so a reused label never takes
  the old holder's events. Evidence bundles declare `actor` on every
  channel they export in clear. The graph's non-default-organization fence
  takes ids: `graph_edge_assert` / `graph_edge_retract` outside `'default'`
  record the caller's verified principal id, and the store accepts only an
  id a live principal of that organization holds.

- People, schema only (slice M1 of `docs/identity-migration.md`). Five
  parts, registered after the no-move guard sweep:
  `organization.v2.people` (`users`, global and nameless, never deleted;
  `org_memberships`, one per user and organization with an org-local name
  unique per organization, writing the name timeline with kind `user`;
  `org_bootstrap`, the once-only tombstone),
  `organization.v2.people.tenant` (the membership's organization
  triggers), `organization.v1.tools.ui_sessions` (`ui_sessions` gains
  `org_id`, `'default'` for every existing session, so no grant table lacks
  one), `organization.v2.tools.ui_auth` (a nullable, immutable `user_id` on
  `ui_sessions`, `login_links`, `passkeys` and `webauthn_states`; a
  session's user must be a member of its organization) and
  `identity.v1.people` (the parent checks of the 14 pairs a person can hold
  also accept a `('user', id)` pair naming the row's label's membership in
  the row's organization; seats and service identities stay agent-only).
  Nothing writes a user, membership or tombstone yet, no read changes, and
  enrolment and token issuance stay closed; the bootstrap and membership
  reads are M2. Adds an audit test that a rowid reused after a delete stays
  at the I6 watermark and unbound. Rollback: restore the backup and run the
  previous build.
- `oauth_codes(family_id)`, an additive schema part of its own
  (`oauth.v2.codes_family_index`, gate 1 follow-up, hub #2864). The grant's
  code lookups scan `oauth_codes` by `family_id` — the rehome check in
  `identity.v1.tools.credentials` runs that scan once per grant insert — and
  a code is never purged, so the table only grows. `oauth_codes` carries no
  organization of its own (its grant does), so no organization part adds an
  organization column to it, no no-move guard covers it, and the part does not
  interact with the guard sweep registered last.
- Role grants, seats and relay drafts are held by principal id (slice I7d
  of `docs/identity-migration.md`; no schema). `org_role_register` and
  `org_seat_register` bind the row to the agent that holds its label in the
  caller's organization when it is written (its `('agent', id)` subject
  pair), never a configured person's label and never from an argument. The
  registry's reads (`ua_org::offices_for_identity`, the new
  `role_for_identity`, and the "active identity without office" finding)
  match a bound row by its id only and an unbound row by its label, so a
  forgotten agent's grant or seat is not its label's next holder's.
  Granting or seating the label again rebinds the row to its holder now and
  reports a change; the `role.updated` and `seat.updated` events name the
  `previous_principal_id` and the new `principal_id`. `relay_manage` status,
  list and cancel match a draft by the requester `(kind, id)` pair it
  recorded, and by label only when it recorded none.
  Mailbox reads (condition D3), Zulip fetch cursors (I8c) and service
  identities stay by label.
- Credentials and sessions resolve by principal id (slice I7a of
  `docs/identity-migration.md`; no schema). `Caller` carries the verified
  `principal_kind` and `principal_id`, set only by the HTTP resolver from the
  credential row's own type (a managed token's agent id, a static token's
  default-organization agent row, an OAuth grant's subject id, a session
  credential's agent id or else its node id), never deserialized and never
  from a tool argument; a person's credential carries none until
  memberships exist. A credential bound to an id resolves through it, under
  the label its agent holds now, so a renamed agent keeps its tokens,
  sign-ins, session credentials and profile bindings; a credential whose
  agent row is gone is refused. Every writer-passed pair (approvals,
  releases, note authors, delegation senders, message senders, relay
  requesters, notifications, Zulip sends and cursors, the vault ingest
  ledger, role grants' `added_by`) is written from the caller's own pair,
  `NULL` for a claimed label. The vault re-mark and `update_role` write the
  pair with the label in the same statement. Revoking an OAuth grant
  removes its authorization codes, a code whose grant is revoked or gone is
  refused, `oauth_device_manage` reads and revokes only the caller's
  organization's grants, and an organization evidence bundle counts OAuth
  codes and tokens through their grant.
- Agent and node lifecycle act on the principal id (slice I7b of
  `docs/identity-migration.md`; no schema). Pause, resume, terminate, retire,
  unretire and forget resolve the agent's id once from its label and then
  read and write by it: the lifecycle row, the tokens, OAuth sign-ins and
  session credentials they revoke, the claims, node items and runs they
  stop, and, for forget, the owned-nodes check, the agent row, the
  lifecycle row and the profile bindings. A renamed agent's rows recorded
  under its old label are found, a row bound to another agent's id is never
  touched under the same label, and the label reaches only rows whose id is
  `NULL`. Forget deletes the agent row by id, closing its name interval, so
  the label registered again gets a new id that nothing of the old one
  names. OAuth sign-ins are revoked in the agent's own organization by
  `oauth_grants.org_id` and subject id, in every organization (before, only
  the default organization's were). A lifecycle row a rename left under an
  old label is moved to the agent's current one before a lifecycle write
  (`agent_lifecycle_conflict` when that name is taken). Node retire,
  un-retire and forget act on `node_id`, including the open-work refusal and
  the acceptance and harness configuration rows recorded under an earlier
  name; a row another node's id holds is never voided or closed, even under
  a name the node once had. A lifecycle row written for a label before it was
  registered, and left unbound by the birth propagation, is bound to the
  agent's id by its next lifecycle write.
  Role grants and seats (slice I7d) are still read by label and carry over
  to a label's next holder.

- Work is matched by principal id (slice I7c of
  `docs/identity-migration.md`; no schema). The claim gate and `is_retired`
  read the lifecycle row bound to the agent's id (the label's holder's, or
  the id the row naming the agent records), so a stop written before a
  rename by SQL holds under the new name; a label no agent holds still reads
  every row under it. A task claim, a node's owner, a delegation's
  destination and sender, and the operator claim release compare the id the
  row records, and the label only when it records none
  (`<id> = ? OR (<id> IS NULL AND <label> = ?)`): a renamed agent keeps its
  claims, nodes and delegations, and the label's next holder after a forget
  takes none of them (`node_owned_elsewhere` for the forgotten agent's
  node). The node count per agent and the session credential's node check
  are by id; `node_reassign` updates the row by `node_id`. Whether an
  approval's resolver is its requester compares the verified
  `(kind, id)` pairs when both sides have one, and the labels otherwise;
  people have no principal until memberships exist, so a person's approval
  is still compared by label; an agent's own deny or revoke also needs the
  label its request recorded, so a renamed agent's withdrawal, which the
  receipt would read as a human's, waits for a human. The approval gate matches a call to its
  requester's denial, pass or pending request the same way, so the label's
  next holder after a forget never spends the forgotten agent's approved
  pass. The delegation run fence and the dispatch
  run checks still compare recorded labels but are refuse-only: a recorded
  agent id that differs from the caller's refuses. `delegations.to_agent_id`
  stays label-resolved (condition D3).

- The identity backfill and principal-birth propagation (slice I6 of
  `docs/identity-migration.md`). The standalone schema part
  `identity.v1.backfill` mints an id for every `agents` and `nodes` row
  without one, opens each principal's `principal_names` interval (from its
  own creation time; with no start and a marker naming the ledger forget
  event for a pointable forget-and-reuse candidate), and fills every
  label-resolved reference id that is `NULL` by resolving its label in the
  row's own organization. What it cannot resolve is counted per table,
  column and class in `identity_backfill_unresolved` (`no_principal`,
  `forget_reuse`, and `forget_reuse_dangling` for reuses no forget event
  explains), which `system_doctor` reports. It records a rowid watermark per
  referencing table and adds a propagation trigger per reference (open
  question 15, option (a)): when an agent or node is born, rows written
  after the watermark whose label names it in the same organization take
  its id, unless the label has a closed interval that began at or before
  the row's write time. Writer-passed pairs are never filled. `ua org
  rehearsal-check` asserts the backfill (`identity_backfill`).

- Reference ids for the organization registry (slice I5d of
  `docs/identity-migration.md`). The schema part `identity.v1.org.registry`
  adds writer-passed `(principal_kind, principal_id)` pairs to
  `org_role_grants`, `org_seats` and `org_service_identities`, and
  `(added_by_kind, added_by_id)` to `org_role_grants`. They are never filled
  from a label (an authority input a person can hold), are checked against
  the label in the row's organization when a writer passes them, and stay
  `NULL` until I7a. Until M1 each names an agent only: a `node` or `user`
  pair is refused, even on a label an agent and a node share. Each pair has
  an index led by the organization. The registry keeps its `(org_id, label)`
  keys until I8d.

- Reference ids for the messaging family (slice I5c of
  `docs/identity-migration.md`). The schema part `identity.v1.tools.messaging`
  adds a label-resolved `message_index.recipient_id` and, as writer-passed
  `(kind, id)` pairs that stay `NULL` until a writer passes the
  credential's kind and id (I7a), the actor of every other messaging row:
  `message_index` `sender_*`, `relay_messages` `requested_by_*`, and
  `agent_kind` / `agent_id` on `notify_outbox`, `pending_notifications`,
  `zulip_sends`, `zulip_fetch_cursors` and `vault_ingest_ledger`. Each has an
  index led by the organization and the agreement check of I5a and I5b.
  `zulip_fetch_cursors` and `vault_ingest_ledger` gain `org_id` and the
  organization triggers, every existing row in the default organization
  (their tools are default-only), and move from the hub class to the tenant
  class.

- Reference ids for the work family (slice I5b of
  `docs/identity-migration.md`). Four schema parts after
  `identity.v1.tools.credentials`: `identity.v1.tools.work` adds nullable ids
  beside the labels of node owners, the node queue (dispatch items, claim
  operations, acceptance runs, commands and their notices), dispatch runs and
  receipts, task claims and runs, hold members, delegations, harness
  configuration, routine, workflow-run and plan-step owners and skill
  assignments to an agent, plus `(kind, id)` pairs for an approval's
  requester and resolver; `identity.v1.memory` adds `memory.author_id`;
  `identity.v1.deliverables` adds a release's requester and approver as the
  same `(kind, id)` pairs; `identity.v1.orgs` adds
  `orgs.memory_consolidator_id` and makes an organization's `id` immutable,
  refusing a rowid change and any REPLACE that would delete an organization
  row to resolve a collision on its `id`, `slug` or rowid. Each id has an
  index led by the organization and the same agreement check as I5a. The
  approval and release pairs, the note author and the delegation sender are
  writer-passed: checked (a relabel must move the id with it), never filled
  from a label a person might hold or a caller might claim, so they stay
  `NULL` until a writer passes the credential's kind and id (I7a). Whole-row replies leave the new ids out.
  Existing rows keep `NULL` ids until the backfill (I6).

- Reference ids for the credentials and sessions family (slice I5a of
  `docs/identity-migration.md`). The schema part
  `identity.v1.tools.credentials` adds nullable `agent_tokens.agent_id`,
  `agent_sessions.agent_id`, `session_credentials.agent_id` and `.node_id`,
  `session_handoff_notes.agent_id`, `session_wake.node_id`,
  `session_wake_offers.node_id`, `agent_lifecycle.agent_id`,
  `session_profiles.principal_kind` and `.principal_id`, and `subject_id` on
  `oauth_grants`, `oauth_codes` and `oauth_tokens`, each with an index led by
  the organization. Triggers fill each id from its label in the row's own
  organization as the row is written (`NULL` where the principal has no id
  yet), and refuse a set id that is not the one its label names there.
  The refusal reads the same for another organization's id, an id nothing
  holds and a same-organization id that disagrees with the label. A code or
  token cannot be moved to another organization's grant, and a grant cannot
  be replaced, re-inserted or re-keyed in a way that strands its bound rows
  in another organization. `oauth_grants` gains `org_id` and its
  organization triggers, so the evidence bundle's `auth_tokens` class now
  counts an organization's grants (OAuth codes and tokens still have no
  `org_id` and are not counted). Existing rows keep `NULL` ids until the
  backfill (I6); reads are unchanged.

- Stable agent and node ids, a name timeline and org-local case-insensitive
  name keys (slice I4 of `docs/identity-migration.md`, the expand step of
  `#2790`). Two schema parts: `identity.v1.store` adds `principal_names`, an
  append-and-close-only record of which name each principal held when;
  `identity.v1.principals` adds nullable `agents.agent_id` and
  `nodes.node_id` (UUIDv7, unique, immutable once set), the unique indexes
  `agents (org_id, label COLLATE NOCASE)` and `nodes (org_id, node COLLATE
  NOCASE)` beside the hub-wide keys, and triggers that open, rename and close a
  name interval with each insert, rename and delete. The procedure refuses
  while two rows of one organization spell one name in two letter cases,
  naming each pair by organization and rowid. A new agent or node gets its id
  at creation; existing rows keep `NULL` until the backfill (I6). Reads are
  unchanged. A same-organization case variant is refused `name_taken`, so an
  agent heartbeat or session start, or a node daemon registering under a name
  cased differently from the stored one, now gets `name_taken` instead of a
  silent second row; `ua import python-hub` refuses such a source the same way.
  Raw-SQL rowid replaces, id moves and id reissues are refused, and the
  timeline guards answer `clock_skew` and `name_stranded`.
  `ua org identity-preflight` now reports `classes` (separate counters and a
  reason per class), `blocking` and `allowed_remaining`, and a
  forget-and-reuse candidate must name its ledger forget event or it counts
  as `dangling`. `ua org rehearsal-check` reports a refused migration as a
  failed `migrate` check.

- Identity-migration rehearsal tooling (slice I3 of
  `docs/identity-migration.md`). `ua org identity-preflight` reports, read-only
  and as counts unless `--names` is given: case-variant agent and node name
  collisions, names outside the charset, and label references split into
  `no_membership_yet`, `dangling` and `ambiguous`, plus forgotten labels
  registered again. `ua org rehearsal-create` restores a backup into a fresh
  private home, revokes its sessions and OAuth grants, and sets the
  `ledger_meta` key `rehearsal`. `ua serve` and every other hub command refuse
  a store that carries it. `ua doctor` reports it, and `ua restore` warns about
  a backup taken from one. `ua org rehearsal-check` migrates a marked copy and
  checks row counts, organization distributions, integrity, the ledger and the
  unknown-part fence; `--fence-only` reports the fence alone. No schema part is
  added.

- File deliverables can be submitted from a task worktree, verified by SHA-256
  and released to a configured directory after an independent human approves
  the exact revision and destination. The release records approval and
  completion evidence and moves the task and workflow to done.

- A verified human operator can cancel an unpublished file release by its
  approval ID. Cancellation discards the saved bytes, frees the reserved
  destination and records an audit event. A later attempt needs fresh approval.

- Evidence checkpoint signing and the public-key store (S2 of
  `docs/evidence-export.md`): `evidence_key` holds Ed25519 public keys only,
  `evidence_checkpoint` holds one row per checkpoint with its canonical digest
  and the operator's signature. `ua evidence key-generate|key-add|key-retire|
  key-revoke|checkpoint|sign|attach|verify` runs the offline signing step. The
  hub never holds a private key: it writes the digest, the operator signs it
  offline, and `verify` recomputes the digest, checks the ledger anchor and
  checks the signature against a pinned key, exiting non-zero unless the
  signature is valid. The signed digest carries the domain tag
  `ua.evidence.checkpoint.v1`; key and checkpoint changes are ledgered; the
  offline commands do not open a hub database. Red tier — ledger semantics.
- GitHub webhooks per organization: `POST /api/github/webhook/{org}` (the
  organization's id) checks a delivery against that organization's own
  webhook secret only, and handles it for that organization only. The bare
  `POST /api/github/webhook` stays the default organization's route (also
  reachable as `/api/github/webhook/default`) and checks only
  `github_webhook_secret_env`. Configure each organization's GitHub webhook
  with its own URL (`docs/github.md#security-model`).
- `github_webhook_max_in_flight` (default 16, clamped to 1-256): one cap on
  deliveries being read or handled across both webhook routes. Over it a
  delivery waits up to `github_webhook_busy_wait_ms` (default 2000) for a
  slot, then is answered 429 `busy` with `Retry-After: 1` before its body
  is read, and nothing is recorded. A delivery holding a slot must send its
  whole body within `github_webhook_read_timeout_ms` (default 10000) or is
  answered 408 `timeout` and its slot freed, so senders that declare a body
  and never send it cannot hold the cap. GitHub does not redeliver a
  refused delivery on its own: enable the poller as a backstop and
  redeliver by hand (`docs/github.md#security-model`).
- Webhook routes whose secret another route shares are refused (fail
  closed). At startup and after every webhook-secret change the hub
  compares the hub configuration's secret with every organization's stored
  one (by keyed fingerprint under each row's key) and the stored ones with
  each other; every matching route, the bare route included, answers
  401 `bad_signature` until each has its own secret. The hub logs an error
  naming the organizations, and `system_doctor` counts the refused routes.
  Only the serving hub runs the check. If it fails (a database error),
  every route is refused while the hub retries it in the background with
  a backoff capped at one minute, until one succeeds.
- Every webhook refusal takes the same steps: one database read with the
  same query for any organization id, one AES-GCM decryption (a dummy one
  when there is nothing to decrypt) and one MAC. Equal work, not constant
  time: SQLite's time to find or miss a row is not equalised.
- `github_credential_set` kind `webhook_secret` refuses a value that another
  organization already stores, or (outside the default organization) the
  hub's `github_webhook_secret_env` value: 409 `webhook_secret_in_use`,
  naming no organization. Compared by keyed fingerprint under each stored
  row's own key, never by plaintext, after the approval gate (a
  replacement answers nothing before its approval), and each refusal is
  ledgered as `github.credential.refused` with the attempted value's keyed
  fingerprint only. Set and clear still refuse every caller until
  memberships exist, so this waits for that path.
- Workspace crates `ua-core`, `ua-store`, `ua-tools`, `ua-server`, `ua-cli` and
  `ua-import`.
- Crate `ua-ingress` (`docs/ingress.md`): one address classifier
  (`ua_ingress::addr`, with a public class and a stricter global-unicast-only
  class) and one guarded outbound HTTP client (`Outbound`)
  built from a named policy per destination class. The client ignores proxy
  settings, follows redirects only when the policy allows (checking every
  hop), caps every body read, checks addresses at connect time through its
  resolver and again on the connection's peer address, sends a secret header
  only to the origin it was built for, and bounds connect, request and total
  time. An unknown policy is refused. Slack slash-command replies are its
  first consumer (policy `slack.response_url`); their refusals and failure
  reasons (`response_url_refused`, `timeout`, `transport`, `status`) are
  unchanged. A ratchet test counts `reqwest` client builders, address
  classifiers and inbound delivery tables outside the crate; the counts may
  only go down.
- `ua-ingress` hardening before any policy follows redirects: a hop to
  another origin carries only `Accept` and `Accept-Language` (every other
  header stays with its origin, whatever its name), a 307 or 308 that would
  resend the body to another origin is refused, and a redirect from https to
  http is refused unless a policy allows it (none does). The ratchet also
  counts connections dialled by hand, inline address range checks, and
  delivery tables recognised by name marks or columns instead of a fixed
  list. No change for Slack replies, which follow no redirect.
- Slack's replay keys (signed bytes, Socket Mode envelopes) and delivery
  ids (`trigger_id`, `event_id`) moved onto `inbound_deliveries` (source
  `slack`; kinds `request_sha`, `trigger`, `event`). Slack never takes a
  stale delivery on again (`Stale::Duplicate`): a command admitted and
  never finished is refused as a repeat and reported by the startup sweep
  as before. Every HTTP response and Socket Mode acknowledgement, every
  reply text and every ledger event is unchanged. `slack.inbound.v1.copy`
  carries the old rows across with their states; `slack_seen_signatures`
  and `slack_seen_deliveries` stay, unread and unwritten, until a later
  release drops them. `ua_ingress::inbound` gains `abandon_all_accepted`
  (the startup sweep) and `claim_of`, and an expired row is now kept
  through its expiry second (as both families did before). Downgrading past
  this change while Slack takes traffic lets a Slack retry of a command the
  newer build already ran run again for about a day (`docs/ingress.md`,
  Limits).
- `ua-ingress::inbound`: one inbound-delivery table, `inbound_deliveries`
  (parts `ingress.inbound.v1`, `organization.v1.ingress`; a tenant table
  from birth), with `record`, `accept`, `finish`, `release` and `sweep` and
  the states `seen`, `accepted`, `finished`, `abandoned`. The GitHub
  webhook's delivery-id and body-hash checks moved onto it;
  `github.inbound.v1.copy` carries the rows of `github_deliveries` and
  `github_delivery_bodies` across, and those two tables stay, unread and
  unwritten, until a later release drops them. `ua-ingress` now depends on
  `ua-store`.
- `ua-ingress`: once a redirect chain leaves the request's origin, the
  caller's headers and secret headers are dropped for the rest of the
  chain, including a hop back to the original origin (only `Accept` and
  `Accept-Language` travel from then on), so an intermediate origin cannot
  choose which path on the original origin receives them.
- Hash-chained event ledger in SQLite, with verification that fails on an
  unhashed row inside the chain. An imported unhashed prefix must be exactly
  as long as the import recorded.
- Tool registry and a call wrapper that checks the profile, the policy file
  and the approval gate, then records the call.
- MCP over stdio and Streamable HTTP, an HTTP/JSON API, bearer tokens, and the
  `ua` binary.
- Tool families for tasks, messaging, agents and sessions, files and commands,
  git, plans, delegation, memory, policy, a vault, web and code intelligence,
  and observability.
- Control Center UI and a compatibility API.
- OAuth 2.1 authorization server, passkeys and browser sessions.
- `ua import python-hub`, which copies a database from the original hub. A dry
  run reports counts without writing. A re-run resumes. The source ledger is
  checked, and a refusal happens before any target write. Now also imports
  `work_proposals`, `work_proposal_items`, `task_holds`, `task_hold_members`
  and `project_repo_bindings`, clears `tasks.current_run_id` and
  `current_run_agent` (since `dispatch_runs` are not imported) with separate
  count and capped task-id reporting, never copies `org_id` on any mapped
  table including `harness_config_bundles`, refuses duplicate active holds and
  duplicate trimmed project slugs in `--dry-run` as well as real imports, and
  clears invalid `project_repo_bindings.default_branch` values to `NULL`
  instead of dropping the binding.
- Dispatch runs and an executor. An approval binds the resolved workdir, argv
  and prompt. An operator can cancel a run. A previous process's orphans are
  reaped, including on macOS.
- Workflow engine, cron routines and autonomous cycles.
- Security audit, skill review, injection triage and session tools. Applying
  an audit remediation requires approval and is recorded.
- Node registry: register, heartbeat, list, retire, reassign and forget.
- Node work queue: approval-bound dispatch, long-poll claims, receipts,
  commands, follow-ups and permission prompts.
- Planning canvas and capability tools.
- Managed secrets (encrypted at rest; no tool returns a value), an MCP server
  registry and `mcp_gateway`.
- Governance controls: agent lifecycle, task holds, claim release and work
  proposals.
- Platform routes used by the TypeScript SDK: runs, platform objects and
  client evidence.
- Continuity records: task workflow, session handoff notes, and queue closure
  (park, fold, unpark) in its own task columns.
- Node session credentials and device acceptance.
- Public relay (`relay_manage`). The gates refuse a draft; they do not rewrite
  it. A send repeats the approved text.
- Idle-session wakes, a provider-account registry and a Pi harness.
- GitHub connector limited to bound repositories: CI checks, a signed webhook
  with replay protection, and polling when no webhook can reach the hub.
- Harness config bundles served at `/api/node/config`, and a skills registry.
- A security contact in `SECURITY.md`, and `NOTICE`.
- A Cloud Build runner that builds the pushed head.
- Slack ingress, off by default: `POST /api/slack/commands` and
  `POST /api/slack/events`, mounted only with `slack_enabled = true` and
  `UA_SLACK_SIGNING_SECRET`. Each Slack (`team_id`, `user_id`) pair in
  `[[slack_identities]]` runs the nine coordination commands as the human
  identity it is mapped to, through the governed call path, recorded with
  the new `slack` transport; `/approve` needs the mapping's `can_approve`
  opt-in and then follows `approval_resolve`'s rules. Slash-command results
  go to `response_url` on `hooks.slack.com` only. Repeated event ids and
  trigger ids are dropped (`slack_seen_deliveries`), and a command accepted
  before a stop with no recorded outcome is ledgered at startup as
  `agent.slack.request.abandoned` (outcome unknown). Messages run only when
  marked (`!task …`, or `/task` after a mention), and direct messages only
  when delivered to the app's bot. Interactions and bot-token posting are
  not included.
- Slack Socket Mode, off by default (`slack_socket_mode = true` plus the
  app-level token in `UA_SLACK_APP_TOKEN`, never the config file): `ua serve`
  opens an outbound WebSocket to Slack, so a hub with no public URL can serve
  Slack. Envelopes go through the same admission and execution as the HTTP
  routes; a redelivered envelope is acknowledged and runs nothing (its
  envelope id goes into the replay table). Slash-command answers ride in the
  acknowledgement. The socket URL must be `wss` on `slack.com`; reconnects
  back off with jitter, and a refused token stops the transport with one log
  line. `system_doctor` reports the transport's state. Behind the new
  default-on cargo feature `slack-socket` (tokio-tungstenite, on the existing
  rustls stack).
- The TypeScript SDK under `sdk/typescript` (`@unified-agent/protocol` and
  `@unified-agent/client`; not published), with workflows that typecheck,
  test and check codegen, and run the live conformance suite against a
  `ua serve` built from the commit.
- Operations commands: `ua init` (private `$UA_HOME`, a validated
  `config.toml`, an optional starter policy and token), `ua doctor` (read-only
  checks of config, permissions, policy, SQLite and the ledger, with `--json`
  and `--strict`), `ua backup` (an online snapshot, safe while `ua serve` runs)
  and `ua restore` (verifies the backup, keeps a pre-restore copy, and needs
  the hub stopped). `ua-store` gained `check_database`, `backup_database` and
  `restore_database`. Docker, systemd, launchd and Litestream templates are in
  `deploy/`, with `docs/operations.md`.
- Zulip, off until `zulip_site`, `zulip_email` and `zulip_api_key` are set:
  `zulip_send_message` (retired unless `zulip_retired` is turned off) and
  `zulip_fetch_messages` (a cursor per agent, channel and topic; messages are
  labelled untrusted). The API key is never logged, ledgered or stored.
- Slack request signature check (v0 HMAC, five-minute window, replayed bodies
  refused) and `slack_parse_command` for the nine coordination commands. The
  Slack routes above build on both.
- `ua-org`, a new crate holding `authz`: the operator, dispatch, hub-view
  and mailbox authority checks go through it, with today's rules kept as
  named transitional authorities, and a guard test holds the remaining
  ad-hoc checks to counts that only go down.
- Callers and ledger events name their organization: `Caller.org_id` and
  `Caller::system_for`, and `EventInput::new` takes the `org_id` first (no
  `Default`). Every caller and every event is in the default organization;
  nothing reads the value for authority, and no serialized output a tool
  returns changes.
- Organization groundwork (`docs/organization.md`, `organization.v1`): the
  `orgs` table with one seeded `default` organization, and `org_id` and
  `hash_v` columns on `event_log`, in the schema part `organization.v1.store`.
  Every event belongs to `default` and keeps the existing hash form
  (`hash_v = 1`); `org_id` is not covered by that hash yet, so it is not
  tamper-evident. Ledger verification refuses any other `hash_v`, and the
  store refuses to open, or append to, a ledger whose newest row has a newer
  `hash_v` than this build writes (a rollback fence). No tool and no
  permission changes.
- Procedure schema parts: a part that runs a Rust function once, records its
  version, arguments and the SQL it generated (`schema_procedures`), and
  refuses a version or argument change under the same name. A `standalone` procedure runs outside
  the shared migration transaction. `ua_store::org::tenant_part` builds the
  part that gives a crate's tables `org_id` and its guard triggers.
- A test that classifies every table for organization scoping and fails on
  an unclassified one.
- The software factory acceptance scenario as a scored test
  (`crates/ua-server/tests/factory_scenario.rs`): each step of the scenario in
  `docs/software-factory.md` is a set of named checks, each `pass`, `fail` or
  `not-built`, compared against a checked-in scorecard
  (`tests/fixtures/factory_scenario.txt`) that only moves forward. Status
  page: `docs/software-factory-status.md`. Tests and docs only.
- The first existing table family with an organization key: the code
  family's `code_symbols` gets `org_id` (existing rows backfilled to
  `default`) and its `org_exists` / `org_immutable` triggers in the schema
  part `organization.v1.tools.code`. `fs_index_symbols`, `fs_list_symbols`,
  `fs_search_symbols` and `fs_repo_map` read and write only the caller's
  organization's symbols, and indexing for an organization `orgs` does not
  hold is refused (`invalid_argument`) before anything changes. A hub with
  only the default organization sees no change in any tool result or event.
  As with every new part, a database that has applied it is refused by an
  earlier build (the unknown-part fence).
- Graph canvas boards and revisions have organization-scoped keys and
  triggers. Existing boards and history migrate to `default`. Organizations
  can use the same board names independently, with separate board quotas and
  revision retention. Canvas tool results and event payloads retain their
  existing shapes.
- Web search cache rows (`web_search_cache`) have organization-scoped keys
  and triggers (`web.v2.tenant_keys`, `organization.v1.tools.web`). Existing
  cached entries migrate to `default`. Organizations cache identical queries
  independently, and one organization's TTL eviction does not remove another
  organization's cached entries.
- Skill registry versions, assignments and staged publishes
  (`skill_versions`, `skill_assignments`, `skill_publish_staging`) are
  organization-scoped. The standalone rebuild `skill_registry.v2.tenant_keys`
  makes the keys `UNIQUE(org_id, name, version)` and
  `UNIQUE(org_id, skill_name, target_type, target)`, keeping ids, the
  AUTOINCREMENT sequence, indexes, the version immutability triggers and
  views, and adds indexes led by `org_id`; `organization.v1.tools.skills`
  adds `org_id` to the staging table and installs the organization triggers
  on all three. Existing rows migrate to `default`. Every `skill_registry`
  action and the skills a node's harness bundle carries use the caller's
  organization: another organization's skill, version or staged publish
  answers as a missing one, and a write for an organization `orgs` does not
  hold is refused (`invalid_argument`) before anything is read or written.
  The importer writes legacy skill versions and assignments to `default`.
  Results and events in the default organization are unchanged.
- Project repository bindings (`project_repo_bindings`) have
  organization-scoped keys and triggers
  (`governance.v2.project_bindings_tenant_keys`, a standalone rebuild, then
  `organization.v1.tools.project_bindings`). Existing bindings migrate to
  `default`. `project_repo_bind`, `project_repo_unbind`, `project_repo_get`
  and `project_repo_list` read and write only the caller's organization's
  bindings, so two organizations may bind the same project slug to different
  repositories; a bind or unbind for an organization `orgs` does not hold is
  refused (`unknown_organization`) before anything changes, and both that
  refusal and `operator_required` come before the writer lock is taken.
  Task-driven lookups (CI check verification, merges, policy authorizations,
  merged-PR reconciliation, deliverables, GitHub polling and webhooks) use
  the default organization's bindings, since tasks are not yet
  organization-scoped; each names the shared `TASK_ORG` constant, and a test
  proves another organization's binding of the same project is never read. The
  importer writes imported bindings to `default`. Tool results and event
  payloads keep their shapes.
- The notification tables carry an organization key: `notify_outbox` and
  `pending_notifications` (`organization.v1.tools.notify`, with indexes led
  by `org_id` in `notify.v2.org_indexes`) and `zulip_sends`
  (`organization.v1.tools.zulip`). No key rebuild: none has a key beyond its
  AUTOINCREMENT id. Existing rows move to `default`. `notify`,
  `batch_notify`, `flush_digest` and `notify_delivery_status` read and write
  only the caller's organization's rows (the digest threshold counts that
  organization's queue, and a digest never mixes organizations);
  `review_ready` notices are recorded in their task's organization
  (`TASK_ORG`). The hub's webhook and Zulip configuration are the default
  organization's destinations: another organization's notifications stay in
  its outbox as `not_configured`, and its `zulip_send_message` is refused
  (`zulip_not_configured`) before anything is recorded. The Zulip duplicate
  check and `zulip_resolve_send` see only the caller's organization's sends;
  another organization's send answers as a missing one. An organization
  `orgs` does not hold is refused before any write. The `observability`
  webhook health check reads the default organization's last delivery.
  `review_ready_notices` stays in the tasks family. Results and events in
  the default organization are unchanged.
- Harness config bundles, drift proposals, drift reports and report windows
  (`harness_config_bundles`, `harness_config_proposals`,
  `harness_config_drift`, `harness_config_report_window`) are
  organization-scoped. The standalone rebuild `harness_config.v3.tenant_keys`
  makes the bundle key `UNIQUE(org_id, version)`, makes the proposals'
  nullable `org_id` `NOT NULL`, and keys report windows by `(org_id, node)`,
  keeping the bundles' ids and AUTOINCREMENT sequence, indexes, triggers and
  views, and adding indexes led by `org_id`; `organization.v1.tools.harness_config`
  adds `org_id` to the drift table and installs the organization triggers on
  all four. Existing rows, including legacy `NULL` `org_id`s, migrate to
  `default`. Each organization has its own bundle versions and active bundle:
  `harness_config_publish`, `harness_config_status` and `node_config`
  (`get`, `report`, `applied`) use the caller's organization, another
  organization's bundle or proposal answers as a missing one, and a publish,
  report or applied call for an organization `orgs` does not hold is refused
  (`unknown_organization`) before anything changes. The importer writes
  legacy bundles to `default`. Event payloads and tool results keep their
  shapes.
- Routines and workflow runs carry an organization key: `routines` and
  `routine_runs` (`organization.v1.tools.routines`, with indexes led by
  `org_id` and a same-organization rule between a receipt and its routine in
  `routines.v2.org_indexes`), and `workflow_runs` and `workflow_checkpoints`
  (`organization.v1.tools.workflows`, with indexes and a same-organization
  rule between a checkpoint and its run in `workflows.v2.org_indexes`). No key
  rebuild: their keys are AUTOINCREMENT ids, hub-generated run ids, and
  unique pairs led by one of those. Existing rows move to `default`.
  `routine_add`, `routine_list`, `routine_pause`, `routine_fire`,
  `workflow_run`, the `langgraph_*` tools and the workflow rows of `run_list`
  and `run_get` read and write only the caller's organization's rows; another
  organization's routine or run answers as a missing one, and an organization
  `orgs` does not hold is refused before any write. The scheduler and the
  startup reconciliation fire each routine in its own organization, and a
  routine's workflow run takes the routine's organization. Tasks carry no
  organization yet (`TASK_ORG`), so a fire of a routine in another
  organization creates no task and runs no workflow: it is recorded as
  `skipped` with reason `org_tasks_unavailable`, and `routine_fire` now
  returns a skipped fire's `reason`. LangGraph runs see only the task
  organization's tasks. A gated workflow step's approval payload binds
  `org_id`, so an approval parked before this change is not reused: resuming
  such a run parks a new one. Results and events in the default organization
  are otherwise unchanged.
- Plans, plan steps and plan checkpoints (`plans`, `plan_steps`,
  `plan_checkpoints`) are organization-scoped: `organization.v1.tools.plans`
  adds `org_id` and the organization triggers, and `plans.v2.org_scope`
  adds an index led by `org_id` and triggers that keep a step or checkpoint
  in its plan's organization. No key rebuild: plan ids are hub-generated,
  and the step and checkpoint keys hang off them. Existing rows move to
  `default`. Every `plan_manage` action, the legacy `plan_*` tools and the
  `plan` kind of `platform_object_get` read and write only the caller's
  organization's rows; another organization's plan answers as a missing
  one, and a write for an organization `orgs` does not hold is refused
  (`unknown_organization`) before anything changes. Plan events stay in the
  default organization's ledger, with another organization's text and
  labels left out (`null`): `goal` and `scope` on `agent.plan.created`,
  `owner` on `agent.plan.step_updated`, `agent` on
  `agent.plan.step_claimed`, `agent` and `next_owner` on
  `agent.plan.handoff`, and `reason` on `agent.plan.closed`. The importer writes legacy plans to
  `default`. Results and events in the default organization are unchanged,
  except that plan rows now carry `org_id`.
- Autonomous cycles, their transitions and usage (`autonomous_cycles`,
  `autonomous_cycle_transitions`, `autonomous_cycle_usage`) are
  organization-scoped: `organization.v1.tools.cycles` adds `org_id` and the
  organization triggers, and `cycles.v2.org_scope` adds an index led by
  `org_id` and triggers that keep a transition or usage row in its cycle's
  organization. No key rebuild: cycle ids are hub-generated, and the
  transition and usage keys are led by them. Existing rows move to
  `default`. Every `autonomous_cycle_manage` action, the legacy
  `autonomous_cycle_*` tools and `autonomous_cycle_green_path_eligibility`
  read and write only the caller's organization's rows; another
  organization's cycle answers as a missing one, and an organization `orgs`
  does not hold is refused (`unknown_organization`) before anything changes.
  Tasks carry no organization yet (`TASK_ORG`): only the task organization
  can bind a cycle to a task or a delegation, and to any other organization
  a task or delegation id answers as a missing one. A gated transition's
  approval payload binds `org_id`, so an approval parked before this change
  is not reused: retrying the transition parks a new one. In
  `agent.cycle.updated`, a cycle outside the default organization has a
  `null` `stop_reason` and is attributed to the caller's own label. Results
  and events in the default organization are unchanged, except that cycle
  rows now carry `org_id`. `delegations` is not converted: it belongs to the
  tasks family and converts with `tasks`.
- The approval queue (`approvals`) is organization-scoped:
  `organization.v1.tools.approvals` adds `org_id` and the organization
  triggers, and `approvals.v3.org_indexes` adds indexes led by `org_id`. No
  key rebuild: the only key is an AUTOINCREMENT id. Existing rows move to
  `default`. An approval belongs to its requester's organization: the gate
  (`gate`, `gate_via`, `request`, `peek`, the stale-pass checks) matches a
  denial, pass or pending request only within the caller's organization, so
  a pass granted in one organization never satisfies an identical call in
  another, and an expired pass is expired by its own organization's call.
  `approval_pending`, `GET /api/approvals` and `/api/approvals/{id}`, the
  inbox, `platform_object_get`, the session packet, the evidence report and
  the `approval_queue_age` anomaly show only the reader's organization;
  `approval_resolve` (and so the UI, HTTP and Slack routes over it) answers
  another organization's approval exactly as a missing id. Approving, and a
  human's deny or revoke, also needs `ua_org::authz::require_same_org`, which
  admits only the default organization until memberships exist; the
  requester may still deny or revoke its own request. A gate for an
  organization `orgs` does not hold is refused (`unknown_organization`)
  before anything changes. Approval events stay in the default
  organization's ledger with another organization's `requested_by` and
  `resolved_by` left out (`null`). The importer writes legacy approvals to
  `default`. Results and events in the default organization are unchanged.
- The core task tables are organization-scoped:
  `organization.v1.tools.tasks` adds `org_id` and the organization triggers
  to `tasks`, `task_dependencies`, `task_comments` and
  `task_comment_threads` (existing rows move to `default`), and
  `tasks.v2.org_scope` adds indexes led by `org_id` and same-organization
  triggers for a task's `parent_id` and `folded_into`, both ends of a
  dependency, and a comment's task and parent comment. No key rebuild: task
  ids stay hub-global AUTOINCREMENT ids. `routines.v3.task_org`,
  `workflows.v3.task_org`, `cycles.v3.task_org` and `deliverables.v2.task_org`
  keep a routine run's, workflow run's, cycle's and deliverable's `task_id`
  inside its own organization. Every task, dependency, lineage and comment
  tool, `project_build`, the queue and workflow-record actions, holds,
  claims, dispatch, node work, the session packet, agents, capability,
  policy claims, the evidence report, observability, export,
  `platform_object_get` and the UI's task page read and write only the
  caller's organization's tasks; another organization's task answers exactly
  as a missing one, and a write for an organization `orgs` does not hold is
  refused (`unknown_organization`) before anything changes. Ranked search
  (`task_list query=`) filters the organization before the candidate cap.
  Replies keep their shape: `org_id` is not added to a task or comment.
  A task-driven lookup (its project's binding, deliverables, review-at-head,
  `review_ready`) takes the task row's organization. Task events stay in the
  default organization's ledger; another organization's titles, notes,
  comment bodies, reasons and caller-supplied labels are `null` in them and
  the originator is `system`. `task_add`, `task_update` and `delegate`
  idempotency keys of another organization are stored with its organization
  prefixed, so a key reused in another organization never replays. The
  migration manifest (`export_migration_manifest`,
  `compare_migration_manifests`, and both through `export_data`) is
  hub-wide and refused to another organization's caller (`org_unsupported`).
  Deleting another organization's task also deletes the holds rooted in its
  subtree and the policy authorizations naming it, so none falls into the
  default organization. `state_sync_verify` counts only the caller's
  organization's tasks in `task_fts`'s check, a proposal or contract marker
  on another organization's task fails the contract check without reading
  the default organization's proposals, and a node follow-up checks the
  task holder in the task's organization. The importer writes legacy tasks,
  dependencies, comments and threads to `default`. Results and events in the
  default organization are unchanged, except for two fixes that apply to
  every organization: a `task_update` idempotency key is now the caller's
  (`task_update:<escaped label>:<key>`), is checked only after the task is
  found, and replays only for the same task (another task is refused
  `idempotency_key_reused`); and `conversation_handoff` now creates its task
  itself under `task_add`'s gate, with a key scoped to the organization and
  actor stored under its own tool name, while `task_add` refuses client keys
  starting with `conversation-handoff:`.
- The task workflow and hold tables are organization-scoped:
  `organization.v1.tools.continuity` adds `org_id` and the organization
  triggers to `task_workflow`, `task_checks` and `review_ready_notices`,
  and `organization.v1.tools.holds` to `task_holds` and
  `task_hold_members`. `continuity.v2.org_scope` and
  `governance.v3.holds_org_scope` move existing rows to their task's (a
  hold's root task's, a member's hold's) organization, a row whose task is
  gone staying in `default`, and add indexes led by `org_id` and
  same-organization triggers for every row's task, a hold's root and a
  member's hold. No key rebuild: every key is led by a hub-global task or
  hold id. The workflow record, checks and their verification, the
  review-at-head merge gate, `review_ready` and its notices, the session
  packet's workflow block, deliverables' workflow head, `task_list`'s stage
  filter and every hold read, write and claim check filter on the
  organization; a hold's organization is its own column instead of its root
  task's. The read-time release of `after_active_runs_finish` holds settles
  only the reader's organization's holds. Head re-verification from the
  GitHub webhook and poller stays default-only (`ORG-GITHUB-DEFAULT`).
  Replies keep their shape. The importer writes legacy workflow records,
  checks, holds and members to `default`. Results and events in the default
  organization are unchanged.
- Delegations are organization-scoped: `organization.v1.tools.delegation`
  adds `org_id` and the organization triggers to `delegations`, and
  `delegation.v2.org_scope` moves each existing delegation to its task's
  organization, adds indexes led by `org_id` and the
  `delegations_org_parent` triggers that keep a delegation's task in its own
  organization. No key rebuild: a delegation id is a hub-global
  AUTOINCREMENT id. A delegation and its task are created together in the
  delegator's organization. Every delegation action and legacy tool, the
  plans UI, the evidence report, `delegation_stats`, the session packet,
  `platform_object_get` (which read any organization's delegation before),
  a cycle's `delegation_id` and the task queue's live-work check read and
  write only the caller's organization's delegations; another
  organization's delegation answers exactly as a missing one, including a
  claim or a fenced transition, and a write for an organization `orgs` does
  not hold is refused (`unknown_organization`) before anything changes.
  Replies carry no `org_id`. Delegation events stay in the default
  organization's ledger; another organization's title, project, lane,
  agents, deadline, callback, reasons and results are `null` in them and
  the originator is `system`. The importer writes legacy delegations to
  `default`.
- Goals and work proposals are organization-scoped:
  `organization.v1.tools.goals` adds `org_id` and the organization triggers
  to `goals` and `task_goal_links`, and `organization.v1.tools.proposals` to
  `work_proposals` and `work_proposal_items`. Existing goals and proposals
  move to `default`; `goals.v2.org_scope` moves each link to its task's
  organization (and deletes a link whose goal is then in another
  organization) and `governance.v4.proposals_org_scope` each item to its
  proposal's. Both add indexes led by `org_id` and same-organization
  triggers for a goal's parent, a link's task and goal, and an item's
  proposal and spawned task. No key rebuild: a goal id is a hub-global
  AUTOINCREMENT id and a proposal id is hub-generated. Every `goal_manage`
  action, the goal-project check of a `task_update` project move,
  `platform_object_get` (which read any organization's goal before) and
  every work-proposal action read and write only the caller's
  organization's rows; another organization's goal or proposal answers
  exactly as a missing one, and a write for an organization `orgs` does not
  hold is refused (`unknown_organization`) before anything changes.
  `goal_manage` still refuses `params.org_id`. Replies carry no `org_id`.
  Goal and work-proposal events stay in the default organization's ledger;
  another organization's reasons and proposer are `null` in them and the
  originator is `system`. The importer writes legacy goals, links,
  proposals and items to `default` and never copies a source `org_id`.
- Memory notes are organization-scoped: `organization.v1.memory` adds
  `org_id` and the organization triggers to `memory`, `memory_versions` and
  `memory_embeddings`; every existing row lands in `default` and none is
  dropped. `memory.v2.org_scope` recreates `memory_versions_capture` so a
  version names its note's organization, adds same-organization triggers
  for versions, vectors and supersede pointers, and indexes led by
  `org_id`. No key rebuild: a note id is hub-generated. Every memory tool,
  both search legs (FTS and vectors, scoped inside the ranked query),
  `export_memory`, `platform_object_get`, the session packet,
  `vault_ingest`, `state_sync_verify` and `system_doctor` read and write
  only the caller's organization's notes; another organization's note
  answers as a missing one, and a write for an unknown organization is
  refused (`unknown_organization`), as is one for a suspended organization
  (`organization_suspended`). `memory_promote`, and a file export
  (`write_to_vault`) of tasks, notes or the journal, are refused outside the
  default organization (`org_unsupported`); an inline export still works.
  Another organization's save keys are stored as
  `org:<org>/memory_save/<label>/<key>` with the organization and label
  escaped, and a receipt naming a note the caller cannot see is refused
  (`idempotency_key_conflict`), never replayed. Memory events and
  `state_sync_verify`'s resync event stay in the default ledger with
  another organization's titles, tags, revisions and labels `null` and the
  originator `system`. The importer
  writes legacy notes and versions to `default`. Accepted leak candidate:
  bm25 corpus statistics over the one `memory_fts` index span every
  organization.
- Nodes, node work and dispatch runs are organization-scoped
  (`docs/organization.md`, the nodes family). A node belongs to the
  organization that registered it; work, commands, claims and follow-ups
  belong to their creator's organization and may target only that
  organization's nodes, and another organization's node, item or run
  answers exactly like a missing one. A node token claims, heartbeats and
  reports only its own organization's work. `organization.v1.tools.dispatch`
  and `dispatch.v4.org_scope` give `dispatch_runs` and `dispatch_receipts`
  `org_id`, triggers and same-organization rules; the standalone
  `node_queue.v2.tenant_keys` rebuilds `node_dispatch` with a `NOT NULL`
  `org_id` and launch keys unique per organization (ids and rowids kept);
  `organization.v1.tools.nodes` and `node_queue.v2.org_scope` give the
  seven node tables `org_id`, triggers, org-led indexes and
  same-organization reference triggers. Every existing row lands in
  `default`; none is dropped. Hub-wide views (`system_doctor`'s fleet row,
  a provider account's recent runs) list the default organization's nodes
  and runs and count the rest. Session credentials, device acceptance,
  idle-session wakes and command notices stay default-organization only
  (`org_unsupported`, or the notice kept unsent) until their own tables
  carry an organization. Node and dispatch events from another organization
  keep only ids, states and counts, under the `system` originator, with
  dedupe keys built from hub-generated ids only (no node name or digest of
  one). A reassigned or forgotten node closes only its own organization's
  harness-config proposals, and `node_reassign` refuses a `to_agent` known
  to work in another organization (`agent_org_mismatch`). A default
  lifecycle operator recovers a name another organization holds with
  `node_retire` and `node_forget` `any_org=true`, acting in that node's
  organization. The doctor's fleet row splits other organizations' nodes
  into active and retired, and counts those that take no work under
  `node_require_acceptance` and their unsent command notices. The importer
  writes legacy nodes to `default`.
- Idempotency receipts are organization-scoped (`docs/organization.md`,
  the idempotency keys family). The standalone
  `idempotency.v2.tenant_keys` rebuilds `idempotency_keys` around
  `(org_id, key)` and `organization.v1.tools.idempotency` adds its
  triggers. Every row keeps its rowid, key text, tool, stored result and
  timestamp; a row whose key carries the interim prefix of exactly one
  organization (`org:<org>/<tool>:…`, or the escaped
  `org:<org>/<tool>/…`) moves to it, and every other row lands in
  `default`. Nothing is dropped or rewritten. A prefix naming an
  organization `orgs` does not hold, or two at once, stays in `default`,
  where no writer builds such a key, so it never replays to anyone;
  `system_doctor` reports the count (`database.idempotency_keys_unplaced`,
  default organization only) and the rebuild's audit record names the row
  ids. Every reader (`task_add`, `task_update`, the conversation handoff,
  `delegate` and its `lookup`, `memory_save`, `message_send`,
  `lifecycle_record`) filters on the caller's organization and every writer
  names it. The writers keep the organization prefix in the key text, byte
  for byte as before, as defence in depth and so a retry in flight across
  the upgrade still replays. `lifecycle_record`'s keys, which carried no
  organization, are now the caller's organization's. The one exception to
  the replay: a pre-upgrade `lifecycle_record` key of another organization
  carried no prefix, so it lands in `default`; that organization's retry
  across the upgrade records a second capture, and a default caller who
  sends the same session, kind and key gets the old receipt (its event id
  and the caller-supplied values), as anyone on the hub could before.
  Stored keys are kept indefinitely; there is no retention sweep yet.
- Agents and sessions are organization-scoped (`docs/organization.md`, the
  agents and sessions family). **Design assumption (the owner may revisit
  it):** an agent belongs to exactly one organization, the one of the token
  or grant it authenticates with; its sessions, profile bindings, session
  credentials, handoff notes and wake rows belong to it too. Agent labels
  stay one hub-wide, case-insensitive namespace: a label another
  organization holds is refused (`agent_label_taken`), and a default
  lifecycle operator recovers one with `agent_retire` and the new
  `agent_forget` `any_org=true`, acting in that agent's organization.
  `organization.v1.tools.agents` gives `agents`, `agent_sessions`,
  `agent_tokens`, `agent_lifecycle`, `session_profiles`,
  `session_credentials`, `session_handoff_notes`, `session_wake` and
  `session_wake_offers` `org_id` and their triggers; `agents.v2.org_scope`
  adds org-led indexes and same-organization reference triggers. No key is
  rebuilt; every existing row lands in `default` and none is dropped. The
  HTTP resolver binds a caller to its credential's organization: a managed
  token resolves to its own organization and is refused when that is not
  its agent's; a session credential to its item's; a static token or an
  OAuth grant to the default organization, refused while another
  organization's agent holds its label (`org_guard` admits `caller_for` as
  the one resolver site). Every read and write filters `org_id`, and
  another organization's agent or session answers like a missing one. The
  interim carve-outs are lifted: a session can be addressed inside its own
  organization (`cross_org_recipient` and `require_default_sessions` are
  gone), `crew_view` and `crew_intervene` work in the caller's organization,
  session credentials and idle-session wakes run per organization, and
  `node_reassign` reads `agents.org_id`. A delegation must target a
  registered agent of the delegator's organization (see Behaviour
  changes); the target matches without regard to case and the registered
  spelling is stored. Labels hub configuration names (human identities,
  lifecycle operators, static tokens, `[profiles]`, `agent_scopes`,
  `agent_workspaces`, `revoked_agents`, OAuth and Slack identities, policy
  role identities) are reserved for the default organization: no other
  organization can register, bind or hold a token for one, so none
  inherits a label-keyed setting, and the default credential for it always
  authenticates. While the policy file is unreadable, another organization
  cannot register or get a token for a label it does not already hold
  (`policy_unavailable`). A stale row of another organization for a
  reserved label (one older than the reservation) still blocks the default
  credential's writes: `session_start` is refused `agent_label_blocked`
  and `agent_heartbeat` answers `recorded: false`, until hub recovery
  (`agent_retire` and `agent_forget` with `any_org=true`), which reaches
  that row, removes it. `agent_forget` revokes every credential issued
  since the retire and is refused for a configured label in the default
  organization (`agent_label_configured`), whose retired row is what keeps
  its static token refused, and while the agent owns a node in service
  (`agent_owns_nodes`); it never deletes a second spelling of the label
  (`agent_label_ambiguous`). Lifecycle stops act in the agent's
  organization only. Workspace tools (`fs_*`, `run_cmd*`, `git_*` and the
  rest), `skill_registry` publish and drift, and the `security_audit` and
  `skill_review` targets are refused
  (`org_unsupported`) outside the default organization before any
  filesystem access, and another organization's autonomous cycle is held
  before its worktree is read. Device acceptance,
  command notices and learning-proposal and drop-file writes into the hub's
  shared vault and workspace stay default-organization only. Events about
  another organization's agents and sessions keep only ids, states and
  counts, under the `system` originator; its `lifecycle_record` keys are
  its own through the `(org_id, key)` idempotency table. The importer writes legacy agents, tokens
  and handoff notes to `default`.
- Managed secrets are organization-scoped and each organization can hold
  its own GitHub credentials: `managed_secrets.v2.tenant_keys` rebuilds the
  table around `(org_id, name)` and adds `aad_v` (new writes bind the
  organization into the associated data; a row stored before decrypts only
  in the default organization), and `organization.v1.tools.managed_secrets`
  adds the organization triggers. `github_credential_for(org, kind)`
  resolves the default organization to the hub's configured token and
  webhook secret and every other organization to its own reserved managed
  secrets (`github:token`, `github:webhook-secret`), never another's.
  `github_credential_set`, `github_credential_clear` and
  `github_credential_status` act in the caller's organization; a
  `system_doctor` line names each organization's credential state for a hub
  operator and gives counts only to anyone else. An upgrade finding a
  legacy row with a NULL name stops with its row ids and the fix instead of
  dropping it.
- GitHub and CI automation run per organization, each under its own
  credentials (`docs/github.md#automation-per-organization`). A webhook
  delivery belongs to every organization whose own webhook secret verifies
  its signature (constant-time, never logged) and is recorded, ledgered and
  handled against that organization's bindings and tasks only; when two
  organizations share a secret it is processed once for each, the default
  organization first, then by id. A missing or malformed
  `X-Hub-Signature-256` is refused (401) before the database is touched;
  secrets are decrypted in one read and the MACs computed after it; a
  suspended organization's secret is never consulted. A delivery any
  organization other than the default matched is answered
  organization-neutrally (`{"ok", "matched", "statuses"}`); with several,
  any internal failure answers 500, any success 200, else any bad request
  400, else 409. The poller polls each organization that
  has a token with that token and skips one without; one organization's
  failure is recorded per repository (`github_poll_repos.last_error`, a
  fixed code such as `unauthorized` or `rate_limited`, never library text
  or a value), counted on the `system_doctor` `github_credentials` line
  (only repositories still bound in an organization with a usable token)
  and never stops the others; setting or clearing an organization's token
  lifts its rate-limit block. CI run lookups and `queue_close_merged` use the
  task's or caller's organization's token and bindings; an organization
  without a token is credential-off and the hub's token is never used for
  it. The GitHub client is built per organization and keeps rate-limit
  blocks per host and organization. `github.v2.poll_repos` adds
  `github_poll_repos` keyed `(org_id, repo)` and copies every
  `github_poll_state` row to the default organization (nothing dropped; the
  old table stays unread), and `organization.v1.tools.github_poll` adds its
  triggers. The `ORG-GITHUB-DEFAULT` marker and the `TASK_ORG` constant are
  gone; `org_guard` admits one `Caller::system_for` site
  (`github_caller_for`, now crate-private) and refuses a call to
  `github_caller_for` outside the GitHub family.
- Policy authorizations and tool-call telemetry are organization-scoped:
  `organization.v1.tools.policy_authorizations` and
  `organization.v1.tools.tool_calls` add `org_id` and the organization
  triggers. `github.v3.policy_authorizations_org_scope` moves each existing
  authorization to its task's organization (one whose task is gone stays in
  `default`), adds org-led indexes and the same-organization task triggers;
  `core.v5.tool_calls_org_scope` adds two org-led indexes. Every existing
  call row is the default organization's. No row is dropped; no key rebuild.
  The policy-authorization tools, the merge path's check, spend and restore,
  and the task delete act only on the caller's organization's rows, and its
  refusals are ledgered under it (another organization's requester is
  `null`, originator `system`). The registry records the caller's
  organization on every call row with no extra query; every telemetry
  reader (`perf_summary`, `metrics_snapshot`, `check_anomalies`,
  `mcp_health_telemetry`, `evidence_report`) and the policy rate limits and
  cooldowns count only the reader's organization's calls, keeping the
  own-calls rule inside it. Another organization's authorization events
  carry no repository or policy reference.
- Messages and relay drafts are organization-scoped:
  `organization.v1.tools.messaging` and `organization.v1.tools.relay` add
  `org_id` and the organization triggers to `message_index`,
  `message_reads` and `relay_messages`; every existing row is the default
  organization's and nothing is dropped. `messaging.v2.org_scope` and
  `relay.v2.org_scope` add org-led indexes and same-organization triggers
  for a read receipt, a reply and a draft's approval. Every mailbox read and
  write (send, list, inbox, ack, replies, conversations, `crew_view`,
  `session_packet`, wakes, the ledger visibility rule) is scoped, and
  another organization's message, conversation and client id answer as
  missing ones. Mail to a label is stored in the sender's organization and
  read only there; registering the label anywhere (a heartbeat,
  `session_start`) never stops it or changes the send's reply. Sessions
  stay the default organization's: outside it a send to a session is
  refused (`cross_org_recipient`), and `crew_view` and `crew_intervene`
  refuse the caller (`org_unsupported`), `crew_intervene` in a new registry
  pre-gate that runs before the approval gate, so no approval is parked.
  Another organization's message events carry no body, label, client text,
  `task_id` or `delegation_id` (the message is kept on its own row) and use
  the `system` originator; its conversation handoff events record a
  per-organization digest instead of the conversation id and actor, in the
  payload and the dedupe key, and `conversation_handoffs` matches only the
  reader's organization's digest (the default organization's events and keys
  are unchanged). Its client ids are stored as
  `org:<org>/message_send/<sender>/<id>` with `%` and `/` escaped (the
  default key is unchanged for labels and ids without either). Unknown or
  suspended organizations are refused before any read or write. The relay stays
  default-only for check, draft and send; its status and cancel answer
  another organization's draft as a missing one.
- An insert guard beside the classification test: it fails when an
  `INSERT` (any conflict form, upserts and `REPLACE` included) into a tenant
  table that carries its organization key does not name `org_id`, in any
  crate's non-test source or any trigger body. It cannot see a table name
  built at run time, nor check what an `INSERT … SELECT` supplies.
- Crate `ua-deliverables` and the tools `deliverable_create`,
  `deliverable_revise`, `deliverable_get` and `deliverable_list`
  (`docs/deliverables.md`): a task's deliverable and its immutable, ordered
  revisions. For the `commit` kind a revision is the full 40-hex commit SHA
  in the task's project's bound repository; recording one also sets the
  task's workflow head through the workflow record's own write, so checks
  are graded there. The writers are the workflow record's writers (the
  `reviewer` profile does not see the write tools). Tables `deliverables`
  and `deliverable_revisions` carry `org_id` and the organization triggers
  from their first parts (`deliverables.v1`, `organization.v1.deliverables`);
  triggers keep revisions immutable and in order. Events
  `agent.deliverable.created` and `agent.deliverable.revised` carry ids and
  the revision identity, no content. The scenario check
  `delegate.deliverable-revision-object` passes. `/api/work-products*` still
  answers 501. `ua_org::authz::require_same_org` exposes the organization
  check every authority check applies.
- Refusals in the audit record (`docs/policy.md#approvals-in-the-audit-record`):
  a gated call refused because of its approval state appends one
  `agent.approval.refused` ledger event with a reason (`expired`,
  `binding_changed`, `no_matching_approval`, `denied`, `not_covered`,
  `not_eligible`). It names the tool, the approval or policy authorization,
  the task, the SHA-256 of the canonical payload that was approved and of the
  one presented, and the top-level fields that differ by name, never their
  values. It covers the approval gate, `git_merge_task` under a policy
  authorization, `dispatch_task`, `dispatch_resume` and the relay's send.
  The event survives the refused call: `ua_store::ledger::append_surviving`
  appends it in the call's transaction and, when that transaction rolls
  back, `Db::write` appends it again in a separate small transaction before
  returning the call's error. The `agent.approval.requested`, `resolved` and
  `consumed` events and the policy authorization `recorded` and `consumed`
  events gain `payload_sha256`; `resolved` gains `expires_at` on an approval.
  Additive: no response or schema changes.

### Fixed

- The task queue no longer offers a task that dispatch refuses because an
  earlier run may still be working (task #3212). `queue_health` leaves it out
  of `ready_unowned` and lists it, with the refusal, in the new
  `ready_unowned_blocked`; `queue_stale` shows the refusal under `protected`;
  `queue_sweep` skips it; and `queue_park`, `queue_fold` and close-on-merge
  leave it alone until the run is resolved.
- `dispatch_retry_cancellation` no longer falsely confirms cessation on
  node-routed runs (task #3210). Instead of invoking local process termination
  on a run with `pid = NULL`, it routes through `node_queue::cancel_for_run`
  inside the write transaction: still-claimed items keep cessation `unknown`,
  lapsed-lease items refuse with `outcome_unknown` pointing to
  `node_item_reconcile`, and still-queued items cancel the queue row before
  confirming cessation. `executor::terminate` also refuses node-routed runs as
  `not_ours`, and `node_queue::cancel_for_run` fails closed (`unknown`) when
  the referenced item is missing.
- `node_dispatch` (and `insert_item` defense-in-depth) now refuses to queue
  agent-backend work bound to a `task_id` before parking an approval when that
  task already has a live run, an unconfirmed cancelled run, an unresolved
  `lease_expired_outcome_unknown` run, or an ended run whose recorded process
  is still alive (task #3211). Supervised commands (`backend == "command"`,
  via `node_command_start` and command restarts) are exempt because they are
  helper work for the task rather than a second worker on it; standalone
  `node_dispatch` items without a colliding dispatch run also continue to
  queue as before.
- One task can no longer get two live processes through these paths (task
  #3207). A new dispatch is refused while an earlier run on the task has an
  unknown outcome (`lease_expired_outcome_unknown`), runs routed to a node
  included. `dispatch_retry_cancellation`, `dispatch_confirm_cancellation` and
  `node_item_reconcile` now resolve such a run, and the refusal names the one
  to use. This includes runs recorded before this change.
- A dispatch supervisor stops its child when the run is over or has moved to a
  newer fence, instead of letting it run to its timeout (task #3207). A task
  whose run reported its own end takes no resume or new dispatch until the
  process is gone.
- The lease reaper checks a lease again before it kills or fails a run, so a
  renewal during the sweep wins (task #3207).
- A routine fire whose start cannot be recorded no longer runs its workflow;
  the next hub start runs it once (task #3207).
- A release now also requires the `check-shards` job (the workspace tests) on
  its exact commit; the publish gate had not listed it since the tests moved
  out of `check` (task #3204).
- `docs/operations.md` and `docs/memory-sync.md` say what
  `ua restore --revoke-sessions` revokes today, agent tokens and passkeys
  included (task #3204).
- CI test shards build one feature mode at a time (task #3202): `check-shard`
  deletes the default mode's test binaries before it builds the
  `--no-default-features` ones. Both sets together filled the runner's disk
  and failed every shard of some pull requests.
- Vault graph sync (`crates/ua-tools/src/families/vault/graph_index.rs`) no
  longer leaves missing links behind a seemingly current index (task #3201):
  - `plan_note` resolves already-indexed backlink sources under the vault root
    with `resolve_in_vault` rather than the caller's profile scope, so a
    `remote-vault-curator` write under `Wiki/` wires links from indexed notes
    outside `Wiki/` without exposing those notes to the caller.
  - `archive_vault_node` drops `meta_json.content_sha256` on archive (and
    `ensure_vault_node` clears any pre-existing stale digest if an archived row
    is unarchived as a link-target stub), so a deleted and recreated note never
    resurfaces live with a matching digest and missing outgoing links.
- Knowledge graph: enforce active-at-`as_of` source-episode visibility in SQL before `LIMIT` in `kg_facts` (`list_fact_edges` and `list_literals`), and exclude closed visible sources from keeping a live fact readable when only hidden live sources remain (#3173).
- Knowledge graph: enforce live source-episode visibility in SQL on `fact` edges and referenced subject/fact visibility on KG-generated `contradicts` edges across generic graph reads (`graph_neighbors`, `graph_traverse`, `graph_shortest_path`, `graph_expand`) and `graph_edge_retract`, and isolate per-conflict `contradicts` edges by `assertion_scope` (#3172).
- `vault_write`, `vault_journal`, `vault_move` and the full vault graph sync no
  longer walk, read and hash the vault while they hold the database's write
  lock. The scan runs first; if a scanned note or the index changed by the time
  of the write, the sync scans again instead of indexing stale content
  (task #3167).
- A note first indexed as the target of another note's link now gets the links
  of every indexed note that points to it once it is written (task #3167).
- `vault_query` over the graph index walks only the links mirrored from the
  notes, not `links_to` edges a caller asserted, and reports real `links_out`
  and `links_in` for every hit. Its results now equal the disk walk's
  (task #3167).
- A `remote-vault-curator` write no longer replaces the label of a linked note
  outside `Wiki/` with that note's path (task #3167).
- Mention projection cleanup after a memory change (task #3166):
  - A failed prune or projection is logged at `warn` instead of `debug`. The
    two run as separate transactions, so reaching a graph quota while
    projecting new keys no longer rolls back the prune of old ones.
  - Saving a note prunes only the keys that note (or the note it supersedes)
    held, instead of sweeping up to 4,096 nodes of the organization. A key
    another live, org-visible note carries stays.
  - `recall_maintenance` runs the organization sweep, which catches keys of
    expired notes and of a prune that failed.
  - The graph leg of `memory_search` skips the `refers_to` walk once every
    such edge is retracted; an `as_of` search still follows edges valid then.
- Fleet diagnostics grade nodes and display heartbeat ages at the same
  instant. The shutdown test runs alone under nextest to avoid competing
  with other tests during process cleanup (tasks #3133 and #3134).
- Python imports and `ua memory backfill-entities --org <id>` fill in
  missing entity matches for older notes. Context packs use an
  organization-scoped entity index (task #3124).
- Graph expansion now counts only links with two readable endpoints
  toward the exact ranking limit. Private links could previously force a
  switch to approximate results (task #3120).
- Rejected task forms keep the draft for correction without reloading
  the board. Recognized secrets are redacted before redisplay (task #3104).
- Gateway refusals (`agent.gateway.decision`) are recorded in the denied
  caller's own organization instead of the default organization, so a
  non-default organization can read its own denials and other organizations
  cannot (#3100).
- Best-effort `ua_cost::record` calls inside `record_executor_usage` (shared by
  `node_receipt` and executor runs) now run inside a SQLite `WriteTx::savepoint`
  so a partial failure rolls back SQLite writes, pending ledger events, and
  cached actor state cleanly without aborting the outer commit (#3094).
- `ua usage hook` now settles permanent payload refusals (HTTP
  400/404/409/410/413/422, JSON-RPC `-32600`/`-32601`/`-32602`, and tool
  errors `conflict`, `invalid_argument`, `not_found`, `not_implemented`) out of
  its pending queue while keeping transient transport/5xx/408/429,
  auth/policy/approval/config failures (HTTP 401/403, `unauthenticated`,
  `denied`, `approval_required`, invalid `--hub-url`), and local transcript
  measure errors pending for retry (#3094).
- `check_agent_capability` / `capability_catalog`: match active managed tokens by stable `agent_id` (`agent_id = ?` with legacy `agent_id IS NULL AND agent_label = ? COLLATE NOCASE` fallback) so renamed agents keep their active-token check and reused labels cannot inherit a renamed agent's token (#3085).
- Resolved non-default organization and non-hub-owner person session profiles in `ua-server/src/auth.rs::caller_for` from `org_memberships.profile` (or role-appropriate defaults when unset), bounded by `orgs.allowed_profiles`, instead of hardcoding `Profile::Reviewer` (`#3084`).
- Added `coordination_manage` to `OPERATOR_ALLOWED_TOOLS` in `crates/ua-core/src/profiles.json` so hub-owner sessions running under `Profile::Operator` with `enforce_profile: true` can execute agent/node lifecycle actions (`#3084`).
- `ua import python-hub`: rebuild mirrored `memory_links` rows (`supersedes`, `contradicts`, and `memory:<id>` `evidence`) idempotently via `ua_store::memory_conflicts::rebuild_mirrored_links` after `memory` rows are copied, so forward references in source `rowid` order are never dropped by `AFTER INSERT` triggers (#3081).
- CI's `check` job downloads every platform's crates (`cargo fetch`) before
  its tests, so `ingress_guard`'s offline `cargo metadata --all-features` no
  longer fails on `android_system_properties` after a lockfile change rotates
  the cache (task #3044).
- Apply the single-organization check to anonymous stdio prompt listings and
  use a uniform authentication error for local CLI and stdio startup
  (task #3042).
- `task_list` page lineage, ranked `updated_at` scoring and ranked row loads
  look tasks up by id again. Without planner statistics they had walked every
  task in the organization through an `org_id` index (task #3040).
- `scripts/cloud-ci.sh` no longer classes a code head with a very large
  changed-file list as documentation-only: the check feeds `grep -q` from a
  here-string, so an early match cannot fail the pipeline under `pipefail`
  (task #3039).
- `scripts/changelog-compile.sh` no longer stops part way through a fold when a
  fragment is large: the first-line lookup no longer pipes into `head`, whose
  early exit could end the writer with SIGPIPE (task #3038).
- Bound `/readyz` to one SQLite probe at a time, even after a request times
  out. Document readiness, log formatting, and the air-gap Compose minimum
  (task #3027).
- `deploy/docker/compose.airgap.yaml` no longer declares host ports that an
  `internal: true` network cannot publish; reach the hub with
  `docker compose exec` or at the container address (tasks #3026, #3027).
- Removed unused `FASTEMBED_CACHE_DIR` and `HF_HOME` environment variables from
  `deploy/docker/Dockerfile` and documented the verified offline model path
  `$UA_HOME/models/<slug>/<revision>/` (task #3022).
- `github_credential_set` / `github_credential_clear`: allow an organization's `org_admin` or `org_owner` membership session to manage that non-default organization's GitHub token and webhook secret (§10 row 16).
- `docs/organization.md`: align the suspended-organization reason code text (`org_suspended` -> `organization_suspended`) with the shipped code (§4, §10 row 10, Authority checks, Acceptance #13).
- Forgetting an agent removes its ID-bound seat in that organization, so
  registering the label again starts without a seat (task #3017).
- Allow organization members and agents to share a name while isolating task
  claims, policy, approvals, credentials, mailboxes, and node work (task #3016).
- Allow non-default organization owners and admins to manage their own
  organization's memberships (`org_member_list`, `org_member_add`,
  `org_member_remove`, `org_member_rename`, `org_member_set_role`), registry
  (`org_registry_read`, `org_office_register`, `org_role_register`,
  `org_seat_register`, `org_service_register`), and settings
  (`org_settings_update`, `org_owner` only), scoped strictly to `caller.org_id`
  (task #3015).
- Return one indistinguishable `two_person_required` refusal when a
  non-hub-owner passes a non-member `user_id` to `org_member_add`, preventing
  cross-organization probing of missing, suspended, foreign-org, hub-owner, or
  unattached user IDs, and scope bootstrap-name reservation to the default
  organization.
- Write `agent.org.registry` and `agent.org.settings` audit events to the
  affected organization's own ledger (`OrgWrite::record`) instead of the
  default organization's ledger.
- Unauthenticated stdio MCP (`ua mcp`), `ua call`, and anonymous registry
  callers now fail closed with `auth_required_multi_org` whenever the store
  holds any organization other than `default` (active or suspended) or `orgs`
  cannot be read, regardless of `enforce_auth`, closing §10 row 19 while
  preserving single-organization parity and authenticated multi-organization
  callers (task #3013).
- Restrict adding new `task:<id>` evidence refs on `memory_save` updates to the
  note's verified owner or a verified human operator passing `overwrite=true`
  (`ua-memory`, task #3012). Peers and unverified callers attempting to attach
  a new `task:` ref are refused with `not_owner` so they cannot steer another
  author's note into a task's `context_pack`; non-task evidence refs and
  idempotent re-submissions of already-present `task:` refs keep working.
- **The ledger refuses a writer-supplied `actor` on hub-written channels (#3008).** `ledger::append` stamped the caller's verified principal as `actor: {org_id, kind, id}` but skipped the stamp when the payload already carried an `actor` key of any type, and only refused an `actor` *object*. The static guard added in `#2887` sees literal keys, not one assembled at runtime, so a writer could shadow attribution where the scanner could not look. Now any pre-existing `actor` on a channel the hub writes is refused (`actor_reserved`) before anything is recorded, with or without a scoped caller; a human-readable label belongs in `actor_label`, which the ledger leaves alone. Client channels (`sdk.*`, `agent.log`) keep their payload as written and are never stamped. Historical rows are unaffected: fixtures that model the pre-`#2887` string-`actor` shape now write the chain directly (`append_legacy_actor_row`), and the two attribution tests that asserted the old "the writer's string is kept" behaviour assert the refusal instead.
- Memory lifecycle (`agent.memory.superseded`, `agent.memory.deleted`,
  `agent.memory.restored`), node lifecycle (`agent.node.retire`,
  `agent.node.unretire`, `agent.node.reassign`, `agent.node.forget`,
  `agent.node.hub_recovery`), and node-queue (`agent.node` `cancelled`,
  `cancel_requested`, `reconciled`, `command_adopted`) ledger events no longer
  shadow the reserved `actor` payload key with a string (`agent.node.hub_recovery`
  records the operator label under `actor_label`), allowing `ledger::stamp_actor`
  to stamp the verified principal object `{org_id, kind, id}` so attribution
  survives agent renames (task #2995, split from #2887).
- `dispatch_kill_switch` (`action="halt"`) now collects per-run `Ok`/`Err` results in `halted_runs` instead of aborting on the first `halt_run` error after the kill switch has already committed, and surfaces top-level `ok` (`runs_failed == 0`), `partial` (`runs_failed > 0`), `runs_halted`, and `runs_failed` alongside the committed switch state (`halted`, `changed`, `event_ulid`) so partial halt failures never masquerade as `ok: true`.
- Vault file writes, appends, reads, lock checks, revision checks, moves, and
  listings now open files and parent directories beneath the canonical vault
  root via `workspace::beneath` (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`
  with `O_NOFOLLOW` directory-handle walk fallback and `renameat`), closing
  the TOCTOU symlink write/read/move race and refusing hard-linked write
  targets (security follow-up #2737 L2 / task #2989).
- An idle `ua serve` no longer holds a CPU core in the memory embedding
  backfill (task #2988). The per-note chunk checks now look notes up by the
  `memory_chunks` primary key. Without table statistics, SQLite used the
  organization-wide `(org_id, model)` index for them, so every 60-second
  tick read every chunk row once per note and never finished before the
  next. No schema change.
- Off-box ledger anchor verification and doctor health (`#2983`):
  `fetch_from_sink` now paginates with `?after_seq=<seq>` when a sink returns
  `next_after_seq` / `has_more` (failing closed on non-advancing cursors),
  `verify_anchors` sorts records by `(from_seq, to_seq)` so newest-first sinks
  do not trigger false `anchor_order_mismatch` failures, `system_doctor`
  reports `DEGRADED` rather than `LIVE` on a database read error for
  `ledger_anchor_state`, `UpToDate` clears stale config errors once fixed, and
  claim leases include exponential retry backoff.
- MCP server writes omit the actor principal pair when a node acts under an
  agent label or a user label no longer names its membership (task #2981).
- `routines::org_of` now fails closed on a missing or blank `org_id` instead of
  falling back to an empty string, and `create_fire` calls `require_org` before
  writing tasks, receipts, or ledger events so malformed or unknown
  organizations are refused (task #2976).
- Extend `event_log_reader_guard` to scan `SELECT` subqueries inside `UPDATE`
  and `DELETE`, `UPDATE ... FROM` clauses, and `CREATE [TEMP|TEMPORARY] VIEW
  ... AS SELECT` bodies while keeping non-view DDL and bare `UPDATE`/`DELETE`
  targets skipped (task #2972).
- Source guards no longer lose production code after a `#[cfg(test)]` enum
  variant, struct field or match arm (task #2969). The shared test-item
  remover (`crates/ua-core/tests/support`) ended such a span at the next `{`
  or `;`, so `#[cfg(test)] Bypass,` blanked the whole next item, hiding it
  from `org_guard`, `authz_guard`, `principal_guard`, `ingress_guard`,
  `update_guard` and `org_classification`. A span now ends at its own `,`,
  `;` or closing `}`, or before an unmatched closer, and the new
  `support_spans` self-tests plant a production reader after each such form.
  In today's tree this un-hides `managed_secrets::Stored` and the closing
  brace of `put`'s gate `match`; no guard count changes.
- Skill registry workspace staging and drift (`skill_registry.rs`, task #2961):
  - Enforce the `fs_read` profile check on `publish {name, path}` staging
    (matching `drift`), refusing enforced profiles without workspace read
    access (`profile_denied`) before touching disk or creating a staging row.
  - Eliminate per-segment symlink TOCTOU in workspace reads (`publish` staging
    and `drift`) on Unix by walking every segment from the sandbox root via
    `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, capturing package
    files strictly through `capture_package_from_dirfd`, and running skill
    review in memory (`skills::review_in_memory`) on the captured bytes rather
    than re-opening paths by string.
- Managed secrets and GitHub credentials (`managed_secrets.rs`,
  `github/credentials.rs`, `registry.rs`, task #2960): move
  `managed_secret_set` and `github_credential_set` to `gates_in_handler()` with
  `PutGate` (`ReplaceOnly` / `Always`) driven by the registry's gate plan so
  unauthorized callers are refused before any keyed fingerprint is computed or
  approval is parked, replacing an existing secret under a policy
  `require_approval` rule completes in one approval pass instead of looping,
  and any handler returning `ApprovalRequired` releases its policy reservation
  without recording a `tool_calls` row (matching pre-handler
  `GateOutcome::Pending`) so cooldowns and rate limits do not block the
  approved retry.
- MCP gateway and registry (`mcp/scope.rs`, `mcp/gateway.rs`, `mcp/redact.rs`,
  `mcp/mod.rs`, `ua-ingress/addr.rs`, task #2959): refuse cloud metadata
  addresses (including CGNAT and AWS/GCP/Oracle ULA IPv6 metadata endpoints)
  in `scope::classify` and `ua-ingress`, scrub live tool descriptions before
  truncating to `MAX_DESCRIPTION_CHARS`, check object-key and interleaved
  key-value streams both before and after scrubbing in `Redactor::scrub_value`,
  bound live tool listings to `MAX_RESPONSE_BYTES` by trimming descriptions
  after stripping schemas, match legacy `read_profiles` aliases in
  `reads_allowed` without altering `spec_sha256`, and allow registering a
  server name after its reviewed config entry is removed.
- Workflow and LangGraph start and resume authority (`workflows/mod.rs`,
  `workflows/engine.rs`, `workflows/langgraph.rs`, task #2958): refuse
  unverified callers with `identity_required` on both start and resume, load
  `workflow_runs.owner_id` and bind both task claimant (`claimed_by_id`) and
  run owner (`owner_id`) checks via `agents::names_agent` (preventing a new
  holder of a renamed or recycled label from starting or resuming runs on the
  old holder's live claim, while keeping renamed holders authorized on their
  own claims and runs), compare `claimed_by_id` in `origin_lapse`, and compare
  claim leases with `tasks::ts_le` instead of lexicographic string comparison.
- Routines (`routines.rs`, task #2957): check `governance::stopped` by stored
  `owner_id`, refuse when the label's current holder no longer matches
  `owner_id`, and check case-insensitive `cfg.revoked_agents` before running a
  routine's workflow in `run_fire_workflow` (recording
  `workflow_status = 'denied'` when refused), mark member-owned routine
  workflows `not_run` instead of running them as `ActorKind::Agent`, skip
  suspended organizations in `routines::tick`, `release_queued`, and
  `reconcile_fires` reruns, and bind `require_operator` (`routine_pause`,
  `routine_fire`) to `ua_org::authz::verified_label` + stored `owner_id` via
  `agents::names_agent` so verified `Member` owners can operate their own
  routines while a new holder of a retired/forgotten label cannot operate the
  previous principal's routines.
- Nodes, node queue, session credentials, and wake (`nodes.rs`,
  `node_queue/{acceptance,credentials,mod}.rs`, `wake.rs`, task #2956): preserve
  stored `code_sha` when a restart `node_register` omits it, void device
  acceptance when `code_sha` is explicitly cleared or differs from the active
  acceptance record, resolve `agent_id` before retirement/revocation/org checks
  in `credentials::decide` so renamed agents keep live session credentials if
  their old label is reused and retired, refuse `node_acceptance_start` on
  retired nodes with `node_retired`, invoke `command::record_completion` in
  `sweep_tx` so owners receive `node_command_notice` on wait/lease timeouts,
  enforce `governance::stopped` in `node_wake_check`, and preserve
  `paused_reason` in `node_wake_receipt(delivered)` while
  `unacked_attempts >= BREAKER_AFTER`.
- Harness config and provider accounts (`harness_config/{policy,mod}.rs`,
  `provider_accounts.rs`, task #2955): validate front matter on markdown files
  and scan rules, skill descriptions, skill bodies/content, all bundle skill
  files (including `SKILL.md`), and merged registry skills for secrets/private
  keys and companion markdown front matter, include `files` in the
  `harness_config_publish` approval payload, enforce `require_hub_org`
  (`org_unsupported`) on all `provider_account_*` and `provider_quota_status`
  tools so default-org runs and notes never leak to other organizations, and
  make `provider_account_update(clear_error=true)` clear `last_error_at` and
  `last_error_run` even when `last_error_class` is `NULL`. Note: because
  `harness_config::active()` re-validates stored bundles on read, any
  previously published bundle containing disallowed markdown front matter or
  credential-like patterns in `rules`, `description`, `body`, or `SKILL.md`
  now fails closed with `unsafe_bundle` across `node_config` (`get`, `report`,
  `applied`) — recover by publishing a clean bundle under a new version string;
  registry skills that trip the new checks are omitted from the served bundle
  with an `unsafe_skill` note.
- `workflows` and `relay` multi-org isolation, principal-pair binding, and
  claim-lease fixes (#2952):
  - `workflows/engine.rs` now redacts non-default organization originators
    (`approvals::ledger_originator`) and tenant input/output digests
    (`plans::ledger_text`) on `agent.workflow.started`, `agent.workflow.step`,
    and `agent.workflow.finished` events written to `DEFAULT_ORG`'s ledger;
  - `relay::begin_send` now verifies the approval requester by `(kind, id)`
    principal pair when `approval.requested_by_id` is recorded (matching
    `Row::requested_by_caller`), so a renamed agent can send its approved draft
    and a reused label cannot bind to another principal's approval;
  - `langgraph::start_authority` now checks `task.lock_expires_at` and refuses
    `stale_authority` when the claim lease has expired instead of starting a
    run that can never resume.
- `skill_registry` workspace sandbox, authorization, list, and yank-drift fixes (#2951):
  - `workspace_target` (used by `drift` and `publish {name, path}` staging) now
    resolves paths through `workspace::sandbox` so `agent_workspaces` (`deny` and
    per-agent roots) are enforced instead of reading the hub root workspace, and
    `drift` now enforces verified identity, `fs_read` profile access, and
    `not_own_agent` when `agent_label` names another agent (operators retain
    cross-agent checks);
  - `list` no longer copies `yanked_at` into `"content"` on yanked versions and
    now reports `yanked: true` for hash-yanked twins;
  - `drift` now excludes both exact `(name, version)` yanks and hash-yanked twins
    before selecting each skill's latest active version, classifying hash-yanked
    twins as `yanked` (not `synced`) and non-yanked versions as `synced` or
    `unassigned` rather than falsely flagging them `yanked`.
- Memory supersede, overwrite, and restore authorization (`ua-memory`, task
  #2950):
  - Restrict `memory_save(overwrite=true)` (both in-place replacement and
    cross-author `supersedes`) to the verified note owner or a verified human
    operator, refusing other agents and unverified callers claiming the owner's
    `author` label with `not_owner`.
  - Enforce the `human_only` rule when un-superseding a note via
    `memory_restore` if a verified human superseded it (stamped via
    `meta:superseded-by-human` and checked against `cfg.human_identities` for
    legacy rows, matching soft delete), refuse non-human edits to notes marked
    `meta:superseded-by-human`, refuse non-human creation or addition of
    reserved `meta:*` markers (including via peer `append=true`), and preserve
    existing `meta:*` markers on non-human updates.
  - Re-check note salience (`Some(n.salience)`) in `assert_privileged` on both
    deleted and superseded `memory_restore` paths, and check existing
    `broadcast`/high-salience status before in-place updates (including appends
    and evidence additions) or supersedes so non-humans cannot strip `broadcast`
    or modify/supersede/restore high-salience (`> 0.8`) notes.
- Partial unique index `BEFORE INSERT` guard (`ua-store/src/org.rs`, task
  #2949): include `new_predicate` (`NEW.*`) in `tenant_no_move_sql` (mirroring
  `tenant_no_move_update_sql`) and register the
  `organization.v1.tenant_no_move_partial_predicate` refresh part
  (`no_move_refresh_part`) so existing databases upgrade their `*_org_no_move`
  triggers and stop falsely rejecting cross-organization inserts whose rows do
  not match a partial unique index's predicate (e.g. non-active `task_holds` or
  cancelled `deliverable_releases`).
- `ua-graph`, `ua-org`, and `ua-store` schema/query correctness (task #2948):
  - `ua_graph::query::k_hop` now rebuilds `visited_nodes` after truncating
    excess seeds to `max_nodes`, preventing dangling edges to dropped seeds;
  - `ua_graph::write::retract_edge` now calls `validate_actor` so mismatched
    `system` actor/kind pairs are rejected consistently with `graph_node_update`
    and `graph_edge_update`;
  - `ua_graph::query::seed_expand` rejects non-finite or non-positive summed
    seed weights before dividing;
  - `ua_org::registry::register_seat_by` matches office `slug` before `name`,
    matching `find_office`;
  - `ua_store::schema::apply_checked` re-checks `pending(&tx, alone)` inside
    the `Immediate` record transaction so concurrent non-serve opens do not
    fail on a duplicate `schema_parts.name` insert.
- `ua-cli` and `ua-store` security, restore, and evidence-verifier bugs (task #2947):
  - `ua token issue` now trims labels (rejecting empty) and matches configured
    human identities case-insensitively (`ua_tools::families::tokens::is_human_label`)
    before minting tokens without an interactive operator TTY;
  - `ua token revoke` now trims labels, matches unbound tokens case-insensitively,
    resolves bound `agent_id` for the default organization so renamed agents'
    tokens are revoked by their current label, prints a hint naming the current
    label when active bound rows still carry a renamed agent's old label, and
    records `agent_id` and `count` on `agent.token.revoked`;
  - `ua restore` now inspects the rehearsal marker on the staged, SHA-256-verified
    immutable copy inside `restore_database` rather than pre-opening `--from`
    before validation, and `rehearsal_marker_at` follows symlinks to regular
    files while refusing non-regular targets;
  - `ua restore --revoke-sessions` now also expires `webauthn_states` passkey
    ceremony challenges;
  - `ua_store::evidence_bundle::verify_bundle_dir` uses checked addition when
    summing `withheld.json` class counts (refusing `withheld_count_mismatch` on
    `u64` overflow) and returns a clean `Refused` (`invalid_org_id`) verdict
    instead of panicking when `compute_entry_hash_for_version` rejects an event's
    `org_id`;
  - `ua evidence verify --prev-checkpoint` now refuses conflicting hub checkpoint
    hashes at equal `seq` and mismatched `org_id` values across org checkpoints
    (exit 2), merges agreeing org checkpoints on `global_head_hash`, and
    resolves zero-row org continuation pins regardless of CLI order;
  - `ua init` keeps its shared `HubLock` inside `minted_context` until after any
    rollback write completes;
  - `ua_store::db::open_reader` drops `SQLITE_OPEN_URI` so reader opens match the
    writer's literal-path handling.
- `ua-core` and `ua-ingress` security & config fixes (#2946):
  `canonicalize_lenient` now resolves symlinks (including dangling symlinks,
  capped at 40 total symlink expansions) before applying `..` instead of
  collapsing `..` lexically first, closing a `link/../target` bypass of
  workspace `path-escape`, `secret-path`, and `hook_dir` checks;
  `GIT_VALUE_FLAGS` now includes `--attr-source`, `--config-env`,
  `--shallow-file`, and `--super-prefix`; `ua-ingress` refuses RFC 8215
  local-use NAT64 `64:ff9b:1::/48` in `Class::Public` (keeping only well-known
  `64:ff9b::/96`), and `relay::gates` flags local-use NAT64 as non-publishable;
  and `Config::normalized()` expands `~` on `deliverable_release_root`.
- `memory_restore` on superseded notes now requires a verified owner or human
  (refusing anonymous callers) and enforces `assert_privileged` so non-human
  callers cannot un-supersede `broadcast`-tagged notes, matching deleted-note
  restore and `memory_save(supersedes)`; `days_ago` also clamps huge positive
  and negative finite day counts to the 4-digit UTC range so they cannot
  overflow or silently fall back to `now` (#2943).
- `dispatch` cancellation and lease-reaper paths are now fenced against
  resumed fences (`executor::terminate` checks `c.fence == run.fence` before
  signalling a live process group and returns `stale_fence` rather than
  killing a newer fence or falling through to `orphan_proof`;
  `finalize_cancellation` takes `expected_fence` and refuses with `stale_fence`
  on mismatch, propagated from `cancel_run`, `retry_cancellation`,
  `confirm_cancellation`, `reaper`, `executor`, and `node_queue`), and the
  GitHub poller preserves failed-lookup PRs in `open_json`, withholds `etag`
  (`NULL`), and records `last_error` when `pulls/{number}` fails transiently so
  merged PRs are retried on the next poll rather than permanently dropped behind
  `304 Not Modified` (#2942).
- `ua import python-hub` (`ua-import`) now finalizes principal identities
  after copying legacy rows: `ua_import::import_schema_parts()` checks
  `schema_parts` read-only (not file existence) and opens any target where
  `identity.v1.backfill` is not yet recorded (fresh, refused, or interrupted
  imports) with `pre_backfill_schema_parts()`, then runs `identity.v1.backfill`
  natively once all tables and ledger rows are imported. Imports into an
  already-backfilled database refuse loudly if any agent needing an interval is
  a forget-and-reuse candidate (and otherwise mint `NULL` `agents.agent_id` /
  `nodes.node_id` rows, open their `principal_names` intervals and note that a
  fresh re-import into a new database is recommended for full backfill
  accounting); databases previously imported before this fix should be freshly
  re-imported. `fix_self_ref` also skips optional self-reference columns absent
  from older Python hub schemas (#2941).
- Migrated the remaining five governance event families (`agent.config.revision`, `hub.session_credential.revoked`, governance claims/holds/lifecycle/hub-recovery, continuity queue park/fold/unpark, and dispatch transitions/kill-switch) off string-typed `"actor"` payload fields so `ua_store::ledger::stamp_actor` records principal-ID attribution `{org_id, kind, id}` under `"actor"` (preserving human-readable `"actor_label"` on `agent.dispatch.transition` and `agent.governance.hub_recovery`, keeping tool replies unchanged, and reading both `actor_label` and legacy string `actor` in `dispatch_delivery_receipt`).
- Updated evidence bundle export schema (`FieldType::ActorOrLegacyLabel` on `agent.config.revision` and `hub.session_credential.revoked`, plus `"kind"` on `hub.session_credential.revoked`) so mixed-history bundles spanning pre-change string `"actor"` rows and post-change stamped principal `"actor"` rows export in clear and verify offline, and added a static AST guard (`ua-store::actor_key_guard`) preventing non-client ledger writers from shadowing `ACTOR_KEY`.
- `memory_promote` and `vault_to_memory_ingest` no longer fail on a note whose
  stored `tags` are not JSON (task #2882). Such a note counts as deleted only
  when its text carries the delete tag, the rule graph reads already apply.
  Ingest never matches such a note to a vault page or overwrites it.
- TypeScript SDK (`@unified-agent/client`, #2945): `memorySearch()` now
  treats `explanation.entity` and `explanation.entity_matches` as optional
  (matching `ua-rust`'s `memory_search` payload), `capabilityCatalog()` accepts
  `clis: null` (redacted for non-operator callers), `taskClaim()` accepts
  contested-lease responses (`{ id, claimed: false, safe_wait }`; **breaking**
  return-type widening from `Task` to `Task | TaskClaimContested`, updated
  `examples/node-worker.mjs` to check `claimed === false`), and `HubTransport`
  fixes concurrent handshake / 404 session-recovery races plus wraps mid-body
  `response.text()` errors and timeout aborts as retryable `HubTransportError`s.
- `GET /api/approvals/{id}` and `GET /ui/tasks/{id}` now run through
  `Registry::run_read` under `approval_pending` and `task_list` instead of
  checking only the static profile before querying SQLite, so suspended
  organizations, policy rules, profile overlays and `tool_calls` recording
  apply to them like the list routes; live event streams (`events.rs`) now
  check non-default organization status on re-check (revoking suspended
  organizations with `organization_suspended`) and trigger immediate re-checks
  on `agent.oauth.sessions_revoked`, `agent.oauth.refresh_reuse`,
  `agent.oauth.code_reuse`, `agent.ui.credentials_revoked`,
  `agent.ui.org_switched`, `agent.lifecycle` and `agent.org.settings` (#2939).

- `guard::protect` now enforces the `allowed_hosts` / `public_url` DNS-rebinding
  Host check on `/login/*`, `/logout`, and `/oauth/*` in addition to `/api` and
  `/ui`, aligns `/api` `same_origin` with `ui::csrf::check_origin` (honoring
  `public_url`, trusted proxies' `X-Forwarded-Host`, and case/default-port
  normalization), and `compat_api` / `ui` mask `UaError::Internal` text as
  `"internal error"` across all remaining error paths (#2940).
- `handoff_ground` (task #2925): a cited message counts only between the
  handoff's own sender and recipient, so an operator who reads every mailbox
  no longer grounds someone else's handoff as a party to it; and a CI run whose
  head GitHub does not report is a `mismatch` against `reviewed_head_sha`, as
  a PR's is. Both edges came over from the Python hub.

- `event_log_query` keeps the Python hub's wire contract (#2930), so the
  TypeScript SDK (whose schema requires `cursor`, `source_event_count` and
  `last_event_at`) and Python-era consumers work against this hub. `since`
  is an exclusive ULID cursor, paged in ULID order so imported history
  whose ULIDs do not follow `seq` is not skipped (or an inclusive RFC 3339 time; anything else
  is refused, and a ULID with `after_seq` too); `channels` entries ending in
  `*` are prefixes and a bare `*` matches all; `channels` and
  `channel_prefix` are unioned rather than both required; `item_id` keeps
  one item's events. The result adds `cursor`, `seq_cursor` and the
  `source_event_count`/`last_event_at` liveness pair, counted over the
  caller's visible events and omitted for an `item_id` read past its first
  page. The SDK accepts `after_seq` and `item_id`, and treats the liveness
  fields as optional.
- Approval requests that record their requester's principal pair are matched
  only by that pair (hub `#2888`): a person, CLI or stdio caller sharing an
  agent's label can no longer spend, be denied by, or join that agent's
  approved pass, denial or pending request, and a person never approves a
  request its own label recorded. Rows with no pair are matched by label,
  as before.

- A second identity backfill part, for a table family converted after I6,
  now applies beside `identity.v1.backfill` instead of aborting on a trigger
  or counter the first part already created. The shared objects (the marker
  table's tenant scoping and guards, `principal_names_start_known`, the
  `forget_reuse_dangling` snapshot) are created once, by the first part; a
  later part guards its own watermarks with per-table triggers
  (`identity_backfill_watermarks_*_<table>`). A part naming a table another
  part already recorded is refused by name rather than read as committed.
  The released part's checksum and generated DDL are unchanged (#2876).

- Organization-tenancy review follow-ups (latent while `authz` admits only
  the default organization):
  - Another organization's node command notices are now mailed within that
    organization, to the command's owner, in its own mailbox (the mailbox
    carries `org_id`); before, they were recorded and never sent. A notice
    left unsent by an earlier build goes out with the next sweep.
  - `zulip_fetch_messages` refuses an unknown organization and any
    organization but the default (`zulip_not_configured`) before any
    request, cursor or event, as a send does.
  - Events no longer carry another organization's names or unsalted
    digests into the default ledger: skill registry events (name, target,
    source, content hash), notification events (category; originator
    `system`), routine fires (the fire key, formerly a `sha256:` digest, is
    now `run:<receipt id>`; originator `system`) and work-proposal events
    (contract digests). Events written earlier keep what they recorded.
  - `system_doctor` reports the harness config approvals the organization
    upgrade expired (`database.harness_config_approvals_expired_at_upgrade`),
    since that schema part could leave no ledger event.
  - The `task_add`, `task_update`, `delegate` and conversation-handoff
    idempotency keys of an organization whose id holds `%` or `/` escape it,
    as the other writers do; a receipt stored in the earlier unescaped form
    still replays in its own organization. Default-organization keys are
    unchanged.
  - A guard test fails on any read, update or delete of `idempotency_keys`
    in non-test source that does not filter `org_id`.

- Organization hardening of the approval queue (latent: every caller is in
  the default organization today). Approval events for another
  organization's approval record the neutral originator `system` instead of
  the requester's or resolver's label (the payload already left it out),
  including the relay's `consumed` event. The workflow engine refuses to run
  a run whose organization differs from its caller's, before taking the
  lease, so a gated step can no longer check one organization and park in
  another. `relay_manage status` answers a draft whose approval is in
  another organization with `approval_status: null` instead of failing the
  call; `cancel` still fails closed. Isolation tests now cover the session
  packet's and the evidence report's approval reads. Excluded: a
  policy-authorization refusal (`github/authz.rs:181`) is still ledgered as
  a default-organization event and writes the caller's label to the default
  ledger until `policy_authorizations` carries `org_id`.

- `scripts/vocab-check.sh`: an allowlist entry now silences only the pattern
  class it was written for. A `vocab` entry (the legacy profile names) no
  longer hides a private address, home path or tailnet name on the same line,
  and a `private` entry no longer hides role vocabulary. Entries without the
  class field keep their previous line-wide meaning.
  `scripts/vocab-check-selftest.sh` pins both directions and runs in CI.

### Changed

- Proposed (design note first, no code) how a pull request merged on GitHub
  links to its sealed handoff (`docs/artifact-handoff.md`, task #3221):
  the one task the pull-request link resolves, then matching on its
  unreleased binding for the organization, bound repository and full head
  commit whose cited passing review still stands; a `ua.handoff.v2` statement
  carrying `merge_evidence` (`forge` or `git`); an exportable
  `agent.github.pr_merged` merge row written for every such merge whatever the
  link; an additive `handoff.bindings.v2` column; and the idempotent, warning
  and privacy rules. The owner's go is needed before any code.
- Amended `docs/workflow-graph.md` and cross-referenced `docs/dispatch-leases.md`
  gap G4 with the combined C3c and G4 design before code (task #3208, #2717):
  - Unified logical checkpoint key `(run_id, step_name, iteration)` and additive
    schema slot `workflows.v4.graph_and_attempts` + `organization.v1.workflows_v4`
    in `crates/ua-store/src/workflows.rs` (`workflow_checkpoints.iteration`,
    `workflow_node_skips`, and `workflow_step_attempts`), avoiding table rebuilds
    and preserving invariant L30 and existing `routines_tenant` triggers.
  - Bounded single-step repeat (`repeat.over` fan-out and `repeat.until`
    convergence loops, `max_iterations <= 16`, static total execution cap `<= 256`,
    cumulative output cap `<= 8 MiB`, per-iteration approval-payload binding, and
    digest stability).
  - G4 state-changing step crash and lease-expiry safety: exhaustive `STEP_TOOLS`
    classification, declarative `ToolDef::idempotency_arg` for deterministic
    same-tx replay (`task_add`, `task_update`, `delegate`, `memory_save`),
    fail-closed `outcome_unknown` + `workflow_step_reconcile` for non-idempotent
    mutating tools, org-scoped workflow ledger events, and planned invariants
    L40–L43.
- Refresh `docs/knowledge-graph.md` (K0–K10 shipped status, current main
  baseline, `kg_entity_get` fields, ledger event list, and all 18 shipped MCP
  tools), `docs/org-evidence-export.md` (shipped status for `#3155`), and
  `docs/evals/kg-bench.md` (fix cross-reference to Leak check 3 above)
  (task #3178).
- Check only the `latency` section's shape and non-latency floors in the
  gating `kg_bench` CI test (`fixture_bench_is_deterministic_and_meets_its_floor`)
  so a loaded runner does not flake on wall-clock `p95_ms`, while keeping the
  150 ms p95 floor enforced by `ua kg bench` and `floor.json` (task #3178).
- Migrated `agent.github.policy_authorization.*`, `agent.task.workflow`
  (including non-default `review_ready.checks`), and `evidence_append`
  (`sdk.*`, with per-organization dedupe and hourly usage budgets) from
  `DEFAULT_ORG` to per-organization ledger partitions, bringing the two-org
  software factory scorecard to 64/64 parity across Steps 1-5 (task #3155).
  Retrying a pre-upgrade non-default `evidence_append` `dedupe_key` after
  upgrade appends a second event under the new org-scoped key format.
- An organization's owner now holds operator authority inside its own
  non-default organization: it can engage and lift that organization's
  dispatch kill switch, release claims, clear task quarantine, cancel
  deliverable releases, file work proposals for another identity, and manage
  the organization's own cost records and budget overrides. Hub-wide
  authority (the global kill switch, other organizations, nodes, credentials
  and hub configuration) stays with the default organization. The
  classification of every operator check is in
  `docs/org-operator-authority.md` (#3110).
- `require_same_org` now checks organization equality only: equal non-default organizations pass, cross-organization rows still refuse `org_mismatch`, and the four hub `Authority` variants keep their own `default`-only guard. Deliverables in a non-default organization stay default-only until `row_org` and the deliverable ledger events move (`#3107`).
- Approvals in a non-default organization are decided by that organization's own members: a verified person session with an active membership whose role is in the organization's `approval_roles` setting (default `["org_owner"]`; writer roles only, only an `org_owner` changes it via `org_settings_update`). `default` keeps the verified-human rule. Schema part `organization.v2.org_approval_roles` adds `orgs.approval_roles`.
- Retired Python tools (task #3098) return `tool_not_ported` with migration
  guidance for one release. They are absent from the registry. Organization
  proposals now point to work proposals. The old proposal and model broker
  routes return HTTP 404 with `route_not_ported`. Remove these hints in the
  release immediately following this one, restoring ordinary unknown names
  and routes.
- `ua import python-hub` & `docs/parity.md`: record Python `memory_entities` as an explicit accepted loss (deferred until entity extraction lands) in `docs/parity.md` and import report notes (#3081).
- Parity decisions (task #3069): `docs/parity.md` records the maintainer's
  2026-12-16 dispositions. The 12 Drop-proposed tools and the LLM broker
  route are Drop, as are `org_proposal` and its routes (merged into work
  proposals, task #3068), `red_team_qa`, `synthetic_workflow`, the
  `goal_manage` `operating_*` and `plan_manage` `joint_*` actions, and six
  retired integrations. `autonomy_*` becomes dispatch grants, Slack live chat
  and the mobile watch are Redesign, and queue grooming becomes a weekly
  reviewed `queue_sweep`. A dropped tool answers with a refusal naming its
  replacement for one release (task #3098).
- `session_packet`: removed the duplicated `related_memory` FTS path; `session_packet` now calls `context_pack` through the governed registry with the caller's own credential (#3056).
- `session_start`: wired `include_packet` and `recall_prior_packet` to build real `session_packet` payloads instead of returning `packet_unavailable` (#3056).
- CI builds and tests `--features otel` on every pull request: clippy for
  `ua-tools`, `ua-server` and `ua-cli`, plus the telemetry, doctor and trace
  propagation tests (task #3041).
- Schema part `tasks.v4.queue_order` adds the partial index
  `idx_tasks_org_queue` for live tasks (task #3033). `task_list`'s default
  status queue reads and pages in index order instead of sorting each
  status band, and project, priority and parent filters are checked from
  the index entry. Ordering and cursors are unchanged.
- `task_list` resolves lineage for a whole page in one recursive query
  instead of one statement per hop per row (task #3032). Compact pages drop
  note bodies as rows decode, ranked search loads full rows only for the
  final hits, and selection and decoration share one read snapshot. Output,
  order and cursors are unchanged.
- The memory embedding backfill reads a bounded number of notes per pass
  (task #3031). Each pass per organization has separate budgets: at
  most 1,024 live notes scanned and 8 batches embedded. The scan reads in
  short leases, checks chunk freshness with one lookup per page of notes
  instead of one per note, and returns a continuation cursor when its budget
  runs out, even when it found nothing stale. On an all-fresh corpus a
  60-second tick no longer reads the whole organization. `recall_maintenance`
  reports `rows_scanned`, `scan_statements`, `scan_limited`, `reached_end`
  and `cursor`. No schema change.
- Raised workspace `rust-version` from `1.88` to `1.99` (the minimum toolchain
  that supports Edition 2024 `default-features = false` overrides on inherited
  workspace dependencies) and added an `msrv` CI job that compiles the
  workspace on that exact toolchain across default, lean, `embeddings`, and
  `otel` feature sets (task #3010).
- The `deploy/docker` image builds with Rust 1.100 on Debian 13 (trixie)
  and runs on `debian:trixie-slim` (task #2999). It did not build before:
  Cargo 1.88 rejects the workspace manifest, and the prebuilt ONNX Runtime
  of the default `embeddings` feature needs glibc 2.38, newer than Debian
  12's. The Linux binaries from `binaries.yml` are built on Ubuntu 24.04
  and need glibc 2.39 or newer.
- Added schema part `mcp_servers.v2.principal_ids` adding `(kind, id)` principal
  columns (`registered_by_kind`/`registered_by_id`,
  `reviewed_by_kind`/`reviewed_by_id`, `revoked_by_kind`/`revoked_by_id`),
  pair-agreement triggers against `default`-org principals (`agents`, `nodes`,
  `org_memberships`), and an explicit backfill that resolves unambiguous live
  `default`-org principals while leaving unregistered, retired, non-default, or
  cross-kind ambiguous labels `NULL`; updated `mcp_server_register`,
  `mcp_server_review`, and `mcp_server_revoke` to dual-write verified principal
  ids alongside display labels and removed `mcp/mod.rs` from `label_key_guard`'s
  `caller_label_bind` baseline (task #2974).
- Tenant ledger org attribution (`org_guard.rs`, `managed_secrets.rs`,
  `github/credentials.rs`, task #2954): add exact two-way
  `GLOBAL_DEFAULT_EVENT_FILES` and `LEGACY_DEFAULT_EVENT_FILES` ratchets in
  `org_guard` covering `EventInput::new`, `EventInput { .. }` literals, all
  non-method `emit(` / `org_emit(` calls (bare, `use`-imported, `use super::*`,
  or path-qualified), and forbidding `EventInput`/`emit`/`org_emit` aliasing
  outside tests; move `managed_secret.*` and `github.credential.*` ledger
  events onto the affected secret's own `org_id` while keeping non-default org
  secret/consumer name redaction (`ledger_text`) until ledger readers filter by
  organization.
- Tenant ledger org attribution (`routines.rs`, `org_guard.rs`, task #2954):
  move all five `agent.routine.*` ledger writes onto the affected routine's
  own `org` with `approvals::ledger_originator` while keeping non-default
  `fire_key` redaction (`run:<id>`) until ledger readers filter by
  organization.
- Tenant ledger org attribution (`node_queue/mod.rs`, `nodes.rs`,
  `org_guard.rs`, task #2954): move `node_queue::emit` ledger writes onto the
  affected row's `org` while keeping `ledger_payload` redaction until ledger
  readers filter by organization, and sanitize cross-org hub-recovery operator
  labels to `"system"` in `nodes::operator_action`.
- Tenant ledger org attribution (`harness_config/mod.rs`, `org_guard.rs`, task
  #2954): move `agent.harness_config` ledger events onto the affected row's
  `org` with `approvals::ledger_originator` while keeping non-default node name
  redaction in `close_for_node` until ledger readers filter by organization.
- Plan ledger events (`agent.plan.*`) now record under the affected plan's
  `org_id` via `plans::emit_for_org` with unredacted payloads instead of
  `DEFAULT_ORG` with `null` redaction, shrinking `org_guard`'s legacy
  `plans.rs` allowance from 11 to 1 (task #2954).
- Autonomous cycle (`agent.cycle.updated`) and delegation
  (`agent.delegation.*`, delegate-created `agent.task.created`) ledger events
  now record under the affected row's `org_id` via `plans::emit_for_org` with
  unredacted payloads and acting originators, retiring `plans::emit` and
  `delegation::org_emit` and removing `plans.rs`, `cycles.rs`, and
  `delegation.rs` from `org_guard`'s legacy default-org allow-list (task #2954).
- Task, comment, dependency, project, goal, and routine-created task ledger
  events (`agent.task.*`, `agent.project.built`, `agent.goal.*`) now record
  under the affected row's `org_id` via `tasks::emit_for_org` with unredacted
  payloads and originators, removing `tasks/{comments,goals,graph,write}.rs`
  and `routines.rs` from `org_guard`'s legacy `DEFAULT_ORG` list (-21 sites;
  `tasks::emit` stays only for unconverted external callers until they convert;
  task #2954).
- Evidence bundles move to format `ua.evidence.bundle.v2` (task #2889): an
  approval receipt carries the requester's and the resolver's verified
  `(kind, id)` pairs (`requester_pair`, `resolver_pair`), read from the
  `agent.approval.requested` and `agent.approval.resolved` events and never
  from the `approvals` row, and export and verify decide
  `resolver_is_requester` (and so the resolver's `agent` / `human` kind) by
  those pairs when both are present, by the labels otherwise. The verifier
  binds each pair to its event and still verifies `v1` bundles exactly as
  before; a `v1` receipt carrying a pair is refused
  (`receipt_format_mismatch`). `ua evidence sign-bundle` signs either format.
- A `v2` receipt says where its requester pair came from
  (`requester_pair_source`: `bundle`, or `ledger` with `requester_pair_ref`
  naming the `agent.approval.requested` row) and which rule decided
  `resolver_is_requester` (`resolver_is_requester_source`: `pair`, `label` or
  `snapshot`); the verifier binds both and counts label-decided receipts.
  Export fails closed with `requester_pair_unavailable` when an approval's
  requested event is in neither the bundle nor the ledger before the
  checkpoint (task #2889).
- CI pilot for sharding the test passes (task #2879): a new `check-shard`
  matrix runs the `check` job's two nextest passes (default features and
  `--no-default-features`) split four ways with `--partition count:K/4`,
  with doc tests in shard 4. `check-shard-coverage` confirms that each
  mode's shard lists are disjoint and together equal the full test list,
  and `check-shards` is green only when every shard and the coverage check
  succeeded. None of these is a required check: `check` stays the merge
  gate and is unchanged until a separate change promotes the pilot.
- `docs/memory.md` §Scoped recall splits the memory scope migration in two
  (task #2847). `memory.scope.v1` ships tenant scope only — `private` and `org`
  visibility, `owner`, `owner_verified` and `credential_id` — because
  `organization.v2.people` is applied and `teams` are not; its column `CHECK`
  refuses `'team'`, so a writer that asks for team visibility fails closed
  instead of writing a row no membership table can authorise. Team scope becomes
  `memory.scope.v2`: a `memory` rebuild that widens the `CHECK`, adds `team_id`
  and installs the two scope triggers when `organization.v3` lands. A
  `memory_default_visibility` of `team` degrades to `private` through the
  existing single-team fallback while v2 is absent. Documentation only.
- `docs/memory.md` §Scoped recall now matches the shipped schema and write
  path (task #2847): the owner column is `owner_id` (a key, never a label;
  an agent's is `memory.author_id`), the backfill is its own part
  (`memory.scope.v1.backfill`), the owner triggers and index are listed,
  `reown_for_user` takes `(org_id, user_id)` and runs from the people
  bootstrap while the importer uses `backfill_owners`, `credential_id` is
  unset until part C, and the `private`-write refusals, the replacement's
  inherited tier and the transitional narrowing rule are written down.
  Documentation only.
- Slack Socket Mode dials through `ua-ingress` (task #2739): the new
  `ua_ingress::socket::connect` checks the socket URL against the
  `slack.socket` policy (`wss` to `slack.com` or a name under it, default
  port, no credentials), refuses the dial when any resolved address is not
  public, and runs TLS with rustls and the platform verifier. Plain `ws` to
  loopback passes only under the test hook, and is now address-checked
  there too. The ingress ratchet's `ua-server` `direct_dial` drops from 3
  to 1 (the WebSocket handshake).
- The Python hub's `observability_manage` actions `anomalies_notify`,
  `heartbeat`, `runs_in_flight`, `run_history`, `run_coverage`,
  `cost_rollup`, `budget_status`, `tool_allowance`, `scorecard`,
  `eval_suites` and `eval_record`, and its `coordination_manage` actions
  `team_*`, `panel_*`, `friction_*` and `approval_ledger_*`, answer
  `invalid_argument` with reason code `action_not_ported` and the replacement
  to use (for example `agent_heartbeat`, `run_list`, `autonomous_cycle_manage`
  action `get`, `approval_pending`) instead of a generic "unknown action"
  (task #2925). The dispositions are in `docs/parity.md`; the "unknown action"
  list still names only the actions that run.

- Routine reads (task #2936): `routine_list` is now visible to the `developer`
  (and so `lead`) and `operator` profiles, so the signed-in operator can read
  routine fires on `/ui/routines`. A human session with no explicit profile
  resolves to `developer`. `routine_add`, `routine_fire` and `routine_pause`
  stay denied to them, and `reviewer` still denies all four. The Python hub
  denied `routine_list` to its developer profile.

- `message_send` availability and delivery signals distinguish
  `registry_state` from `liveness` (dropping the misleading `not registered` /
  `not live` phrasing when an unregistered recipient is still reachable via its
  mailbox) and return explicit `delivery` metadata (`mode: "mailbox_pull"`,
  `state`, `admitted_at`, `visible_to_recipient`, `summary`) across send,
  inbox, list, ack, and reply (PR #247).

- `vault_ingest_status` with `mark` writes its ledger row and event in the
  caller's organization instead of the default-organization constant. Every
  vault tool still refuses a caller outside the default organization, so the
  value written is unchanged. The ledger's `path` key is still hub-wide, so a
  mark of a path whose row is another organization's is refused
  (`org_unsupported`) and appends no event, instead of rewriting that row
  (hub #2856 N1).

- `docs/organization.md` publishes the organization contract: the organization
  as the security boundary, immutable identifiers, names local to one
  organization and resource type, one verified active organization per request,
  membership plus explicit grants as the only authority, default-organization
  compatibility and recovery, fail-closed rules (including `enforce_auth` off
  being a single-organization mode), client and API constraints, a staged
  migration with a rollback fence, and a two-organization acceptance matrix.
  The existing hub-wide agent and node names are recorded as compatibility
  until the identity migration lands.
- The default organization's task→goal links are `serves_goal` edges in the
  shared graph store (`docs/graph.md`, C2 slice b). `goal_manage` `link`,
  `unlink` and `ancestry`, and `task_update`'s project check, keep their
  replies and errors; a second goal for a linked task is still refused
  (`single-valued`). Linking ensures the task and goal nodes and asserts the
  edge (`agent.graph.node_created` / `agent.graph.edge_asserted` beside
  `agent.goal.linked`); unlinking, and deleting the task, close it with
  `valid_to` (`agent.graph.edge_retracted`) and never delete it. An
  unverified caller's claimed label is recorded as an agent; a claimed
  `system` is refused. Explicit contract change: linking is subject to the
  graph limits (`graph_max_nodes_per_org`, `graph_max_edges_per_org`, which
  counts closed edges too, and `graph_max_live_edges_per_node`, which caps a
  goal at 5,000 live tasks by default; the upgrade copy ignores the caps, so a
  goal already over them refuses new links). The schema part
  `goals.v3.serves_goal_graph` copies existing default-organization
  `task_goal_links` rows onto import edges through `MigrationGraph`
  (`source_kind = 'import'`, `valid_from` the row's `linked_at`), deletes no
  row, records its summary in its audit SQL, reports it in `system_doctor`
  (`database.serves_goal_migration`), and freezes the table for the default
  organization (`task_goal_links_default_frozen` triggers). `ua import
  python-hub` writes legacy links as graph edges and refuses a target where
  a linked task already serves a goal. Other organizations keep
  `task_goal_links`, unchanged, until immutable principal IDs land (#2790).
- `ua import python-hub` never copies a source `org_id` by column name, even
  where the target has the column (`event_log`, the harness config tables).
  Such rows are refused unless `--drop-org-scope` is given. Before this,
  `harness_config_bundles.org_id` was copied verbatim.
- Upgrade note: notification webhooks (`notify_webhook_url`) no longer use
  `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` or the system proxy settings; they
  connect directly. An operator whose hub reaches its webhook receiver only
  through a proxy must make the receiver reachable directly (the Obsidian
  client, which also honoured them, talks to loopback only).
- Upgrade note: the hub believes `X-Forwarded-For`, `X-Forwarded-Host` and
  `X-Forwarded-Proto` only when the TCP peer is in `trusted_proxies` (IP
  addresses or CIDR networks, also `UA_TRUSTED_PROXIES`; an entry that is
  neither stops the hub from loading). The default is empty, so from any
  other peer, loopback included, they are ignored: `X-Forwarded-Host` no
  longer passes the UI's CSRF `Origin` check, `X-Forwarded-Proto` no longer
  sets `Secure` on the UI's CSRF cookie, and `oauth_dcr_rate_per_hour` is
  charged to the peer address instead of the last `X-Forwarded-For` entry.
  An operator whose reverse proxy runs on the hub host (it connects from
  loopback) sets `public_url` to the proxy's `https://` origin and has the
  proxy pass the inbound `Host` through, port included (nginx:
  `proxy_set_header Host $http_host;`, since `$host` drops a non-443 port
  and the `Secure` cookie then never matches `public_url`); the `Origin` check and the `Secure` cookie then work from `Host`
  and `public_url` with `trusted_proxies` left empty, and all clients share
  the loopback address's registration allowance (raise
  `oauth_dcr_rate_per_hour` if that is too few). Listing `127.0.0.1` or
  `::1` in `trusted_proxies` instead makes the proxy's headers count, but
  `ua doctor` (check `trusted_proxies`) warns about any entry that admits a
  loopback address, such as `0.0.0.0/0`: every local process connects from
  loopback, so any of them, not only the proxy, could then set those headers
  and choose the client address, host and scheme it is judged by (see
  `docs/auth.md`, "Forwarded headers").
- Upgrade note: a backup taken after `organization.v1.store` applied cannot be
  restored by an earlier build, even with `--allow-newer`, because that build
  sees `event_log` as an altered table and refuses. Older backups restore into
  this build as before (see `docs/operations.md`).
- Session profile names are neutral capability tiers. Older names are accepted
  only as aliases.
- Acting as a human from the CLI requires an interactive confirmation. Each
  `run_cmd` call gets a fresh `HOME`.
- `run_cmd` uses a per-caller cargo home, refuses cargo when an ancestor cargo
  config is not listed and hashed, and does not put the operator's cargo
  binaries on `PATH`.
- Sign-out is a POST form that carries the session CSRF token.
- A `run_cmd` refusal does not say whether the program is on the allowlist.
- Migration manifests are version 2: the event log is a summary (count, ulid
  range, a rolling hash over recomputed entry hashes, `chain_ok`) with an
  optional `events_since_ulid` row listing kept out of the fingerprint, the
  manifest is streamed against its cap, and memory is capped at 50000 notes.
  `compare_migration_manifests` reads the caller's own recorded exports under
  `exports/` and compares event logs, row content included. Both tools are
  denied to developer and lead sessions, and `export_data` runs them as
  governed calls under their own names.
- The manifest summary's `chain_ok` covers `seq`-order `prev_hash` linkage
  from genesis and zero `entry_hash` mismatches, plus a legacy unhashed prefix
  whose length must match the length the import recorded in `ledger_meta`;
  stores imported before that record existed (0a2466b) report false, as
  `event_log_verify` already does. Ulid order feeds the rolling hash but is
  not checked for linkage, so imported rows whose ULIDs were minted out of
  write order no longer fail it. The summary has no anchor: it records the
  count, the ulid range and the rolling hash, not the head `entry_hash`, so a
  truncated or rewritten tail still reports true — compare against an earlier
  manifest to catch it.
- `python_lint_and_format` keeps the project's ruff style: it forwards
  line-length, indent-width, target-version, quote style, excludes
  (relative globs, anchored at the project) and the lint select, ignore,
  extend and per-file-ignores settings, validated, as `--config` pairs, and
  still runs with `--isolated`, from an empty directory, on an absolute path. Its ledger event lists the files a run changed and ruff's
  fixed and reformatted counts.
- The organization registry (offices, role grants, agent seats and service
  identities) lives in a new `ua-org` crate. It stores them in SQLite and
  reaches the database through `ua-store`'s `OrgRead` and `OrgWrite`. The
  tools are `org_registry_read`, `org_office_register`, `org_role_register`,
  `org_seat_register` and `org_service_register`.
- The memory domain (schema, note model, save, search, ranking, embeddings,
  lifecycle) moved from `ua-tools` into a new `ua-memory` crate, which does
  not depend on the tool registry. Tool names, arguments, schema parts and
  ledger events are unchanged; `ua-tools/embeddings` still turns on semantic
  search.
- tree-sitter, dom_smoothie and rmcp are optional, behind cargo features that
  are on by default: `code-intel` (the four symbol tools), `readability`
  (article extraction in `web_fetch` and `dash_view`), `mcp-gateway` (the
  `mcp_gateway` client) and `mcp-server` (`/mcp` and `ua mcp`). Every crate
  forwards them, and `embeddings`, under the same names. A
  `--no-default-features` build reports what it lacks: `system_doctor` and
  `capability_catalog` list `build_features` and the tools left out,
  `web_fetch` and `dash_view` results carry `extraction`, `mcp_server_register`
  refuses without a gateway, and without an MCP server `ua serve` warns, OAuth
  issues hub-wide tokens and does not advertise `/mcp`, and `ua mcp` exits with
  an error naming the feature.
- Bearer and session lookups and every sign-in handler no longer block
  runtime threads, and the cookie key is cached for up to a minute. A database
  read that finds every pooled reader busy opens a short-lived extra reader
  (at most four) instead of queueing behind the writer, and a panic in a read
  no longer leaks a reader.
- A successful read-only call made for a UI page, or for `GET /api/board` from
  a signed-in browser session, leaves no `tool_calls` row; other callers of
  `GET /api/board` get one summary row. `memory_search` and `memory_get` are
  marked read-only but still record a row, because they update access
  counters, and a failed counter update no longer fails the read.
- `ua serve` stops on SIGTERM as well as Ctrl-C: one cancellation token stops
  the server and the background loops, and the WAL is checkpointed on exit.
- Canonical JSON for approval payloads, digests and fingerprints sorts keys
  itself (`ua_core::canonical`) instead of relying on serde_json's map order.
  The output is byte-identical to before.
- The `/login` pages and the OAuth consent page carry no inline script or
  style, and are covered by a content security policy.
- The stale-worktree scan works on macOS, where it reads processes with
  `proc_pidinfo`.

### Behaviour changes

- A delegated task follows the parent rules of `task_add` (task #3225): it
  inherits the parent's domain (before: always `general`), and a parent at the
  nesting cap of 8 is refused.
- A delegation or routine title that starts with `#` loses the leading `#` on
  the task it creates, since a task title is not a markdown heading (task
  #3225). The routine keeps its own title.
- `agent.task.created` events from routine fires also carry `title`,
  `priority` and `parent_id`, and those from delegations `priority` and
  `parent_id`, like every other task's (task #3225).
- Request log lines carry the matched route (`http.route`) and the method
  (`http.request.method`) instead of the full URI and HTTP version, in every
  build, not only with `--features otel` (task #3041). A path's query string
  is no longer logged with the request; log searches that matched on `uri=`
  should match on `http.route=` instead.
- The HTTP request span now starts after authentication, so a request that
  host checking or authentication refuses has no request span and no
  request log line (task #3041).
- TypeScript SDK progress frames whose `progressToken` differs from the
  request's token are ignored (task #3030). Frames with no token are still
  delivered.
- TypeScript SDK `callTool` rejects once its signal aborts or its timeout
  fires, even if the response body is already buffered (task #3030). An
  abort from inside `onProgress` stops further events, and an error thrown
  by `onProgress` reaches the caller unchanged instead of being reported as
  malformed JSON-RPC.
- Policy gate fail-closed on missing or empty `policy_file` (`ua-tools`,
  `ua-cli`, task #3014): enforce the three-state policy contract for every
  organization. Leaving `policy_file` unset keeps the built-in default policy;
  a configured `policy_file` that is missing or unreadable now evicts its cache
  entry and refuses every governed call with `policy_unavailable`; a configured
  file that parses cleanly with zero rules while enabled (empty, whitespace- or
  comment-only, `{}`, `version: 1`, `rules: []`) denies all governed calls
  (`policy_empty`) and reports `MISCONFIGURED` (`Fail` in `ua doctor`,
  `MISCONFIGURED` in `system_doctor`, also fixing `system_doctor` swallowing
  load errors as `LIVE`). Explicit `enabled: false` continues to disable policy
  evaluation. `config_revision_manage` never deletes the policy file and
  refuses commits or rollbacks that would leave an empty or zero-rule enabled
  policy.
- Lexical BM25 scores and tie ordering in `memory_search` and
  `session_packet` `related_memory` move whenever notes hidden from the caller
  exist in the store, because corpus statistics (`N`, `df`, `avgdl`) now count
  only the caller's eligible notes rather than the whole index; ties on
  lexical score break deterministically by insertion order (`memory.seq`).
- Lexical scans are bounded to `MAX_QUERY_TERMS = 32` distinct FTS5-indexed
  terms (kept in FTS5 order) and `MAX_LEXICAL_MATCHES = 10_000` eligible
  matches (in deterministic FTS5 rowid / `memory.seq` order). When either cap
  is hit, `memory_search` reports `retrieval.lexical_truncated: true`.
- `memory-bench --lexical-latency` measures p95 latency on a 100,000-note
  stopword-heavy corpus against the 100 ms target.
- `approval_resolve` records the `agent.approval.resolved` event's
  `resolver_is_requester` by pair when the request and the resolver both
  carry one, and no longer requires the label the request recorded for a
  requester's own deny or revoke: a renamed agent can withdraw its own
  request again, and the receipt exports it as the agent's (task #2889).
- An `agent.approval.requested` event imported from the previous hub
  (`kind: "approval"`, `ref_id`) is recognized as its approval's request, so
  imported approvals decide by labels instead of failing export as
  `requester_pair_unavailable`. The receipt records which key matched
  (`requested_id_source`: `approval_id`, preferred, or `ref_id`), and the
  verifier recomputes it from a requested event the bundle carries
  (task #2889).
- A `ledger` `requester_pair_ref` into the bundle's window must name the
  hash-only stub the bundle holds there by that stub's chain-bound hash: a
  different hash is refused as `receipt_event_mismatch`, a position the
  bundle holds no event at as `requester_pair_unavailable` (task #2889).
- Gate 1 M2b, the `is_human` sweep (task #2791): who acts as a human is
  read from the user rows when a credential is resolved. A static or managed
  bearer token, a mapped Slack user and a local CLI `--label` act as a human
  only while the label's bootstrap user is a hub owner (active, created by
  the bootstrap, still configured), so suspending that user also drops their
  token, Slack and CLI authority. A merge authorization stops covering
  merges, and a routine fired in person stops running as a human, once its
  person is no hub owner. `Config::is_human` and `Caller::is_human` are
  removed; checks go through `ua_org::authz` and `ua_org::people`.
- Gate 1 M2c, role reads (task #2791): every membership role signs in to the
  Control Center (`team_lead`, `member` and `auditor` as well as owners and
  admins). What a session may do inside its organization is its role,
  re-read from the membership on every call; no role is hub authority,
  which stays a hub owner's by id. A team lead holds nothing a member does
  not until teams exist.
- **Breaking for API consumers:** a person who is not a hub owner is
  reported with kind `person` (was `member`) by `/api/whoami` and
  `/api/session` (task #2791). A client that compares the `kind` string to
  `member` must accept `person`. A serialized `member` still reads back as
  `person`; nothing in this repository compared the string.
- An owner or auditor of a suspended organization signs in and makes read
  calls only; every other role of it is refused, as before (task #2791).
- Gate 1 M3, membership administration (task #2791): new tools
  `org_member_list`, `org_member_add`, `org_member_remove`,
  `org_member_rename` and `org_member_set_role` administer the caller's
  organization's memberships, by user id. A hub owner makes every change; an
  `org_admin` adds new users as `member` or `auditor` and removes, renames or
  demotes memberships below owner; an owner's membership needs an
  `org_owner`, a hub owner's a hub owner. Granting `team_lead`, `org_admin`
  or `org_owner`, or adding a user who belongs to another organization or is
  a hub owner, is two-person and only a hub owner makes it until approvals
  record the authority they need. Every change is one ledger event on
  `agent.org.membership`.
- `user_suspend` and `user_reactivate` (hub owner only) suspend a user
  hub-wide and end every Control Center credential it holds (task #2791).
- `org_member_set_role` takes an optional `org_id` for the owner repair
  (task #2791): a hub owner in the default organization grants `org_owner`
  in another organization to an active user who already holds a membership
  there, so an organization a suspension left with no active owner gets one
  back. Nothing else crosses organizations; the event is on that
  organization's ledger with `repair: true`.
- `org_member_list` is readable by any person of the organization, whatever
  its role, and by a hub owner (task #2791).
- `org_create` (hub owner only) creates an organization with an existing
  user as its first `org_owner`; it is refused `enrollment_closed` except on
  a rehearsal store (task #2791).
- Gate 1 M7, organization suspension (task #2791): `org_suspend` and
  `org_reactivate` (hub owner only) suspend and reactivate an organization
  by id; the default organization cannot be suspended. While suspended, its
  callers are refused `organization_suspended`, except that its owners and
  auditors make read calls, and its open event streams close. Its sessions
  and agent tokens are kept, not revoked, and work again after
  reactivation. Each change is one `agent.org.status` event on that
  organization's ledger.
- `org_suspend` cancels the organization's live dispatch runs after the
  suspension commits (task #2791): each ends `cancelled` with failure reason
  `organization_suspended`, terminal and never retried, and the answer lists
  them as `runs_stopped`.
- The Zulip bridge is removed (task #2776): the tools `zulip_send_message`,
  `zulip_fetch_messages` and `zulip_resolve_send`, the `zulip_*` configuration
  keys, `[zulip_channels]` and `UA_ZULIP_API_KEY`, the `zulip` line of
  `system_doctor` and the `zulip.api` outbound policy. A new database no
  longer gets the `zulip.v1` schema part. An existing one keeps `zulip_sends`
  and `zulip_fetch_cursors` with every row and still opens, upgrades, passes
  the doctor and exports evidence; the hub no longer uses the tables. Old
  configuration keys are ignored, and for one release a call to a removed tool
  answers `tool_not_ported`. Revoke the bot's API key in Zulip
  ([docs/zulip.md](docs/zulip.md)).
- Control Center sessions, login links, passkeys and passkey ceremonies
  without a `user_id` (made before slice M2a) are refused, not adopted by
  name: sign in again with `ua login-link` and register the passkey again.
  Only `org_owner` and `org_admin` memberships sign in until M2b reads
  roles; a person session outside the default organization runs under the
  `reviewer` profile until M3; OAuth consent needs a default-organization
  session of a hub owner. Removing a label from `human_identities` no longer
  ends that person's sessions: it removes their hub authority on the next
  start, and the membership signs in as a `member` until `ua login-revoke`
  ends its sessions. A session cookie from an earlier build of this slice
  (no generation in its id) is refused: sign in again.
- Workspace file tools refuse a symlink found at open time
  (`symlink_refused`). A path written through an in-root symlink still
  works: the policy check resolves it and the canonical path, which has no
  link in it, is what is opened. What is now refused: a dangling leaf link
  (`fs_write` used to follow it, possibly out of the root, and create its
  target), and any link swapped in after the check. `fs_write` also refuses
  a destination that is not a regular file (FIFO, device) or has more than
  one hard link (a hard link can name a file outside the root); replacement
  stays in place (truncate, then write), so a file keeps its inode and
  mode. `fs_read`, `fs_search` and `read_image` skip or refuse non-regular
  files instead of reading them, so a FIFO no longer hangs a read.
- The default workspace moved out of `UA_HOME` (Phase 0 hardening). It is
  now the sibling `<home>-workspace` (`~/.ua-rust` gives
  `~/.ua-rust-workspace`, `/var/lib/ua-rust` gives
  `/var/lib/ua-rust-workspace`), never inside the data directory, and
  `ua init` writes that default. There is no fallback to `<home>/workspace`.
  A hub that relied on the implicit default switches to the sibling: move
  the files. A hub whose `config.toml` sets `workspace = "<home>/workspace"`
  (as older `ua init` wrote) keeps it, and doctor fails it until it moves.
- `ua doctor` has three new checks.
  - `workspace_location` fails when the workspace or an `agent_workspaces`
    root is inside `UA_HOME` or contains it. It warns when a non-empty old
    `<home>/workspace` remains, and `ua serve` logs the same at startup.
  - `tailscale_exposure` fails when Tailscale Funnel publishes a serve entry
    that targets the hub's bind port. It warns when the hub's OS user is the
    Tailscale operator, or when the Tailscale state cannot be read.
  - `exec_posture` always warns that children run as the hub's uid with no
    OS sandbox.
- `ua doctor --strict` does not count the standing `exec_posture` warning;
  every other warning still fails it. A host where the hub user is the
  Tailscale operator now fails `--strict`.
- systemd template: `/etc/ua-rust` is created `0700 root:root` (was `0750
  root:ua-hub`). systemd reads `EnvironmentFile=/etc/ua-rust/env` as root
  before dropping to `ua-hub`, so the hub user and its children cannot read
  the secrets file. A CLI run as `ua-hub` no longer sees those variables
  from the file. The unit's `ReadWritePaths` adds
  `-/var/lib/ua-rust-workspace`; create it `0700` for the hub user.
  `RestrictNamespaces` stays off, so harness CLIs can build their own
  namespace sandboxes.
- `ua serve` with a loopback `bind` refuses to start when the same port on
  the other loopback family is in use (`refusing to start: [::1]:8765 is
  already in use by another process ...`), since that process would receive
  the browser traffic for `localhost`. Stop it, or set
  `bind_all_loopback = false` to serve the configured address alone (not
  recommended; `ua doctor` warns). It also now listens on that address, so
  `ss` and firewall rules see a second listener. The installed
  `deploy/systemd/ua-hub.service` template now `Requires=ua-hub.socket`;
  install the socket unit beside it or delete those lines. Started with
  `LISTEN_FDS` (or by launchd with a `Listeners` socket), `ua serve` serves
  the passed sockets and does not bind `bind`, and refuses to start when a
  loopback socket is passed without the other family the host has.
- With `ua-hub.socket` active, `systemctl stop ua-hub.service` no longer
  keeps the hub stopped: the next local connection to the port, from any
  process including an agent's child, starts it again. Stop both units,
  socket first: `systemctl stop ua-hub.socket ua-hub.service`. Stopping the
  socket frees the port for anyone to bind until it is started again.
- A harness that sets `pass_agent_token` gets a run-scoped session
  credential in `UA_AGENT_BEARER_TOKEN`, never the agent's static bearer
  (#230). It carries the `acp-session` ceiling: `task_comment` on the run's
  task and `dispatch_report_self` on its own run and fence only, while the
  agent's effective profile (a policy `profile_defaults` entry for it, else
  its configured profile) allows the report. The
  dispatch approval key `passes_token_of` is renamed
  `passes_session_credential_of`, so an approval still pending under the old
  key no longer matches and has to be requested again (fails closed).
- `orgs` refuses an insert that collides with an existing organization's
  `id`, `slug` or rowid (slice I5b, `orgs_replace_refused`), so an
  `INSERT OR IGNORE INTO orgs` of an organization that already exists, and an
  `INSERT ... ON CONFLICT DO NOTHING` on `orgs`, now fail with "an
  organization already holds this id or slug" instead of being skipped. A
  `BEFORE INSERT` trigger fires before conflict resolution, which is what
  lets it refuse the `INSERT OR REPLACE` that would delete an organization.
  No writer in the tree inserts an existing organization after
  `organization.registry.v1`'s seed.
- Another organization's `not_configured` notification row no longer
  keeps its message text: it has no destination, and nothing resends from
  the outbox automatically (a resend is manual). The default
  organization's row still does.
- Known gap, documented: `goals.v2.org_scope` deleted every
  `task_goal_links` row whose goal was in another organization than its
  task, with no ledger event, count or archive. The part is merged and
  cannot change, and on an upgraded database those links are gone; only a
  backup taken before the upgrade holds them. A hub upgraded with a single
  organization lost none (see `docs/organization.md`, the goal and
  work-proposal tables).

- `delegate` (and `delegation_manage` create and `handoff`) accepts only a
  `to_agent` that is a registered agent of the delegator's own
  organization: an `agents` row there with exactly that label. A label no
  agent has registered is now refused in every organization, the default
  included, with the same `not_found` answer as a label another
  organization's agent holds, so neither reveals whether the label exists.
  **Upgrade note:** a workflow that delegated to an agent before it first
  connected must have the agent connect (heartbeat or `session_start`)
  first. Delegations already created are unchanged.
- GitHub webhook multi-match is removed. A delivery belongs to the one
  organization its route names, not to every organization whose secret
  verifies it, and the aggregate answer (`{"ok", "matched", "statuses"}`)
  is gone: another organization's route answers `{"ok": true}` on success.
  The bare route no longer tries other organizations' secrets, and
  `503 not_configured` is gone: a route with no secret answers the same
  401 `bad_signature` as a wrong signature (the hub logs, at most every
  five minutes, when the default organization's secret is unset).
  **Migration note:** a deployment where another organization's GitHub
  webhook pointed at the bare `/api/github/webhook` must repoint it to
  `/api/github/webhook/<org id>`; until then its deliveries are refused
  (401), and GitHub does not redeliver them on its own. After repointing,
  redeliver each refused delivery by hand from the hook's "Recent
  Deliveries" page within `github_webhook_max_age_hours` (older ones are
  refused as `stale`), or let the poller catch up merged pull requests. A
  deployment where two organizations shared one webhook secret
  (multi-match) must give each its own secret and its own URL: the shared
  delivery now reaches only the routed organization, storing the shared
  value again for a second organization is refused, and the hub refuses
  every route of a shared secret it finds at startup until each has its
  own.
- An internal failure on the default organization's webhook route answers
  500 with a fixed message, as every other route does, never the error's
  text (the hub's log has it). An organization id that is not UTF-8 gets
  the uniform 401 `bad_signature`, not a 400.
- `managed_secret_set` refuses the names `github:token` and
  `github:webhook-secret` and consumers of kind `github`
  (`reserved_secret`). **Upgrade note:** a secret already stored under one
  of those names (for example the relay's token named by
  `relay_github_secret`) can no longer be rotated with `managed_secret_set`;
  it still loads in the default organization, so delete it with
  `managed_secret_delete`, store the value under a new name and point the
  setting at it. `managed_secret_list` shows such a row without its
  fingerprint, size or key id.
- `coordination_manage(action="queue_close_merged")` runs in the caller's
  organization instead of refusing another organization's caller
  (`org_unsupported`); an organization without a GitHub token gets
  `github_credential_off`. `github_credential_status` reports
  `automation_scope: "per_organization"`. GitHub webhook responses and
  `agent.github.*` events carry `org_id`; for another organization the
  events' repository, branch and check names are `null`. `poll_once`
  reports per organization under `orgs` (the flat `repos` list stays).
- The relay's `request_send` and `send`, and `mcp_gateway` `call` and live
  `list` on a server that injects secrets, refuse another organization's
  caller (`org_unsupported`): they use the default organization's secrets.
- `skill_registry` approval payloads (publish, assign, unassign) now carry
  `org_id`, so a pass is never consumed across organizations. An approval
  parked in the old payload shape no longer matches its call: it can never
  be consumed, so no migration expires it. **Upgrade note:** deny or revoke
  pending or approved `skill_registry` approvals at upgrade and retry the
  call, which parks a new approval in the new shape.
- A routine outside the default organization now creates its task in its
  own organization when it fires, instead of being recorded as `skipped`
  (`org_tasks_unavailable`); its workflow is still recorded as `not_run`
  until a routine owner can act outside the default organization. Old
  receipts keep their recorded reason.
- Merged-PR reconciliation (`queue_close_merged`) and the GitHub webhook,
  poller and CI lookups stay with the default organization: another
  organization's caller is refused (`org_unsupported`) by
  `queue_close_merged`, and the hub's GitHub paths only read and close
  default-organization tasks (`ORG-GITHUB-DEFAULT`).
- Work proposals are no longer refused to another organization's caller
  (`org_unsupported`): it files, reads, lists, withdraws and recovers its own
  organization's proposals. Deciding also needs the organization half of
  authority (`ua_org::authz`), which admits only the default organization
  until memberships exist, so another organization's human is refused
  (`org_mismatch`) and nothing is written. An approved item's task is
  created in the proposal's organization, and the contract check on a task
  (claim, `doing`, dispatch, node work) reads only the task organization's
  proposals and items: a marker naming another organization's proposal is
  refused as an unknown item, instead of every marker on another
  organization's task being refused outright.
- Policy authorizations carry no organization yet; each is reached only
  through its task's organization, so another organization's authorization
  answers as a missing one. Delegation to another organization's agent is
  still allowed; that agent can never claim it.
- `observability_manage`'s `delegation_stats` counts only the caller's
  organization's delegations (it counted every organization's).
- A `delegate` idempotency key stores its delegating agent's label with
  `%`, `:` and `/` percent-escaped, as `task_update` keys do, so two agents
  never share a stored key. Only a label holding `:` changes its stored
  form; a retry or `lookup` from such a label still finds a receipt stored
  under the old unescaped form, but only when it is the caller's (its
  request digest, or its delegation's `from_agent`, names the caller), so a
  retry across the upgrade creates no second delegation and never replays
  another agent's receipt.
- `cleanup_stale_worktrees` judges a worktree only against the caller's
  organization's tasks and skips (`other_organization`) a worktree of
  another organization's task.
- `conversation_handoff` no longer writes the
  `[conversation: <id>] handed off from the agent conversation` line into the
  task's notes and no longer returns `reference`: the link is recorded only
  by the audited `agent.conversation.handoff` ledger event, visible per the
  event-visibility rule, and the task's notes and `updated_at` stay
  untouched. `conversation_handoffs` still reports legacy notes-only links
  under `unaudited` and whether the line survives (`note_reference`).
- `harness_config_publish` and `harness_config_apply` approval payloads now
  carry `org_id`, the organization the bundle or surface write belongs to, so
  an approval is never consumed across organizations. Upgrading expires every
  open (pending, or approved and unused) approval of either tool in the old
  payload shape: retry a publish, and a node's next drift report parks a new
  apply approval.
- `git_merge_task` now enforces the review-at-head gate whenever `"review"` is
  in the task's `expected_checks` (for both policy-authorization and one-time
  approval merges, including `dry_run=true`, and not bypassed by `force=true`).
  The merge requires a passing (`outcome: "pass"`), uncontradicted `review`
  check (`attested` or `verified`) recorded at the exact 40-hex commit being
  merged (`review_required`), and when a commit deliverable revision matches
  that commit, refuses a self-review by its `producer` (`self_review_refused`).
  Under a policy authorization, authorization coverage is validated first so
  expired or mismatched authorizations still emit `agent.approval.refused`, and
  the review gate runs before the authorization is consumed so an unreviewed
  head does not burn it. The software-factory scenario check
  `release.requires-review-at-head` now passes (Step 3 is 10/10).

- A one-time approval of `git_merge_task` no longer covers a later commit.
  The approval now binds the head (full SHA), branch, target branch and the
  task project's bound repository resolved when the merge is called, plus a
  summary naming the commit and the target for the approver. A merge whose
  branch moved after the approval, or whose project was rebound to another
  repository, is refused with `approval_binding_changed` (ledgered as an
  `agent.approval.refused` event, reason `binding_changed`) and a new
  request for the current values is parked; before, it ran under the old
  approval. Passes approved before this change bound only the arguments and
  no longer match: they need a new approval. Because the handler now
  resolves the payload, `git_merge_task` can no longer be requested ahead
  through `POST /api/approvals/request` (`409`), and a merge bound to fail
  (an unknown task, an unfinished task, a dirty worktree) is refused with
  that error before an approval is parked, instead of parking first. The
  policy authorization path is unchanged.

- An unknown schema part refuses to open the database. Opening the store
  compares the parts recorded in `schema_parts` with every part name the
  build knows (optional and feature-gated parts included, so a lean build
  of the same version is not refused) and, inside the first migration
  transaction before anything is applied, refuses a database a newer build
  wrote, naming the unknown parts and saying to run the newer build or
  restore a backup taken before the upgrade. `ua serve`, `ua mcp`,
  `ua call`, `ua init` (when it mints a token), `ua import` and the other
  commands that open the hub refuse; `ua doctor`, `ua backup` and
  `ua restore` run. `--allow-newer-schema` or `UA_ALLOW_NEWER_SCHEMA=1` (the
  real environment only; a `.env` file cannot set it) opens it anyway for
  recovery, logged at every open, but `ua serve` refuses such a database
  even then. `system_doctor` reports a hub under the override as degraded.
  A checked-in list of every shipped part name is pinned by a test: part
  names are never retired or renamed. The fence protects only from this
  change on, against parts added later: every earlier build (every build
  from before the inbound-delivery table included) still opens an upgraded
  database and is refused by nothing, so never run a build older than this
  change against a database a newer build has opened; restore a
  pre-upgrade backup instead (`docs/operations.md`, "Older builds and a
  newer database").
- A command that would migrate the database (apply a schema part it does
  not record yet) refuses while another process holds the serve lock: a
  newer build no longer migrates underneath an older running `ua serve`.
  `ua serve` migrates at startup under its own lock; an open with nothing
  to apply is unaffected; the recovery override does not lift it
  (`docs/operations.md`, "Processes already running"). The guard is part
  of the store's open (`Db::open`, `Hub::open`, `Hub::open_with`), so a
  program that embeds the hub gets it by default; the only way to skip it
  is the held serve lock of that database (`Fence::serving`,
  `Hub::open_serving`). The lock code moved from `ua-import` to
  `ua_store::lock`; `ua_import` re-exports the same names.
- `ua doctor`: the `schema` check fails, where it warned, when the database
  records parts this build does not know, and leads with that explanation
  before any object findings. A plain `ua doctor` (without `--strict`) now
  exits non-zero on such a database.
- A second `ua serve` on the same database is refused. `ua serve` holds a
  serve-only lock (`<db>.serve.lock`, owner-only, next to the database)
  exclusively for the life of the process, beside the shared hub lock; a
  second one exits before it opens the database or binds a port, with an
  error naming the database and saying another `ua serve` holds it. The OS
  releases the lock when the process exits or crashes. "The same database"
  is the file SQLite opens, with every symbolic link followed (dangling
  ones included) and `.`/`..` resolved; hard links are not covered. On a
  platform without `flock` nothing is locked and a warning says so.
  `ua mcp`, `ua call`, backups and the other commands are unaffected;
  `ua restore` and `ua import` still refuse while a serve runs
  (`docs/operations.md`, section 5).
- The shared hub lock (`<db>.hub.lock`) now uses the same path resolution
  and is created owner-only, so an import or restore that reaches the
  database by another spelling refuses beside a running hub. For a
  database reached through a link or an unusual spelling, a process from
  before this change and one from after it use different hub-lock files
  during the transition: stop every old process before an import or
  restore.

- GitHub webhook: a delivery that the hub recorded but never finished
  handling (it stopped in between, or the delivery has been in flight for
  15 minutes) is processed when GitHub redelivers it, instead of being
  refused as a replay and lost. Its `agent.github.webhook.received` event
  carries `"redelivered": true`. Every other response is unchanged.
  Settling a delivery record is by claim (one per taking-on): a slow
  handler cannot finish or release a record a redelivery took over, and one
  whose record the sweep abandoned still finishes it, so a later copy stays
  a replay. When the sweep abandons deliveries it appends one
  `agent.github.webhook.abandoned` event (counts and up to 50 delivery ids,
  no body) under the organization it swept; a sweep covers one
  organization. Downgrading past this change reopens a replay window for
  deliveries handled since, because an older binary reads only the old
  GitHub tables, and nothing refuses it: every such build predates the
  unknown-part fence (`docs/ingress.md`, Limits).

- Operator authority is a verified caller of kind human, nothing else.
  Dispatch and governance agree on it: acting for another agent in dispatch,
  and confirming or retrying a cancellation, need an operator, not the
  `operator` profile. Agents listed in `lifecycle_operators` keep their
  fleet-maintenance operations under a separate grant (closing, parking and
  folding tasks, releasing claims and holds, worktree cleanup, handoff
  recovery, workflow records, wake handling, skill registry changes, harness
  config status, node-queue administration including node acceptance, agent
  and node lifecycle), but are not operators: secret administration (and
  the default MCP read rule), provider-account administration, project repo
  bindings, harness config publish, session credential revocation, node
  command adoption, the hub view, reading every mailbox or conversation, and
  `vault_move` need a verified human.
- An unattended routine no longer holds operator authority anywhere: it runs
  as an agent under its owner's label, and an agent is never an operator.
  To give a routine fleet-maintenance rights, list its label in
  `lifecycle_operators`. When `lifecycle_operators` is unset it defaults to
  `human_identities` for humans only; that fallback grants nothing to an
  agent.
- The same rule now holds at the last places that still read the caller's
  label instead: a follow-up into a running node session from a routine
  waits for the one-time approval like any agent's, and clearing a task's
  untrusted quarantine or filing a work proposal in another identity's name
  needs the human as themselves.
- The `coordinator` and `operator` profiles grant no authority. The hub
  view, reading every mailbox or conversation, and `vault_move` need an
  operator. A coordinator agent that read every mailbox to route work cannot
  any more; organization roles will replace that.
- With auth enforcement off there is no verified identity to scope a read
  by, so mailboxes and conversations are a message board
  ([auth.md](docs/auth.md#with-auth-enforcement-off)). An unverified caller
  reads every mailbox, as before, and now `conversation_handoffs` too
  (handing a conversation off still needs a verified caller). Reading
  another label's mailbox no longer changes its read state: for a caller
  configured with its own label, `message_inbox` on another mailbox lists
  without marking and says so (`read_state`), and `message_ack` and
  `session_id` on it are refused. A caller with only the shared `local`
  label has no mailbox of its own and still acts as the mailbox it names.
  This read grant never counts as operator, lifecycle or human authority.
- Messages carry `sender_verified`: `false` when the sender was not
  authenticated, so `from_agent` is only what the caller said (`null` on
  messages sent before this).

- The web tools' and the OAuth client-metadata fetch's address checks are
  now one classifier (`ua_ingress::addr`) with two named classes. Nothing is
  allowed that was refused before. Newly refused:
  - by the web-class callers (`web_fetch`, `web_search`, Zulip, the relay's
    GitHub client, GitHub REST, Slack replies and the Socket Mode `wss`
    host): the IPv4-compatible form `::a.b.c.d` of a public IPv4 address.
    It is deprecated (RFC 4291), lies in `::/8`, which is not routed, and no
    current transition mechanism produces it, so no reachable destination
    uses it. NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) and 6to4 addresses are
    still judged by the IPv4 address they carry, as before, so IPv6-only
    networks behind DNS64 keep working;
  - by the client-metadata fetch: translated IPv6 (`::ffff:0:a.b.c.d`) of a
    non-public IPv4 address, `3fff::/20` (documentation), `2001::/23` beyond
    Teredo (IETF protocol assignments), and every IPv6 address outside
    `2000::/3` not refused before. It still refuses every NAT64, 6to4 and
    IPv4-compatible address, as before.
- `web_fetch`, `web_search`, the Zulip tools, the relay's GitHub comments
  and Slack Socket Mode's `apps.connections.open` call now go through
  `ua_ingress::Outbound` under named policies (`web.page`, `web.search`,
  `zulip.api`, `relay.github`, `slack.web_api`; `docs/ingress.md`), and the
  web family's shared client is gone. Schemes, hosts, redirect limits, body
  caps, timeouts, proxy handling, outcomes and error messages are as
  before, except where each is now stricter:
  - every one: the address of the connection that carried a response is
    checked again after it arrives (a peer outside the class fails the
    call), and failure messages no longer quote the request URL;
  - `web_fetch`: a URL with credentials (`user:password@host`) is refused
    (they were sent as basic auth); a fetch that runs out of its 45-second
    budget reads `fetch of <host> timed out` instead of `fetch timed out`;
  - `web_search`: a redirect from https to http is refused (it was
    followed); a 307 or 308 that would resend the DuckDuckGo form or the
    Tavily request body to another origin is refused (it was resent);
    the Brave and Tavily keys, and every header other than `Accept` and
    `Accept-Language`, are not sent once a redirect chain changes origin,
    where before they were dropped only when the host changed (a change of
    scheme or port kept them); a credentialled endpoint URL is refused;
  - Slack Socket Mode's `apps.connections.open` call is now pinned to its
    one host: the `slack.web_api` policy accepts only `https://slack.com` on
    the default port (before, only the hard-coded base URL kept it there);
  - Zulip and the relay: nothing beyond the first item. None of these
    follows redirects, before or now.
- The GitHub REST client (CI check verification, polling, merged pull
  requests) now goes through `ua_ingress::Outbound`: `github.rest` for
  `api.github.com`, `github.enterprise` for a GHES root in `github_api_url`
  (`docs/ingress.md`). Its client is still built once per API base. The
  host, https, the loopback test hook, no proxy, no redirects (a 3xx is an
  error), the 8 MiB cap, 20 seconds and its errors are as before. The new
  address class `OperatorConfigured` (public, loopback and private networks:
  RFC 1918, the RFC 6598 shared address space, `fc00::/7`) serves the GHES case and follows no
  redirect. Stricter:
  - a GHES host was not address-checked at all; now a name or address in
    link-local (cloud metadata), unspecified, multicast, broadcast and
    reserved, documentation, benchmarking or IETF protocol ranges is
    refused, at connect time and on the connection's peer. Private and
    loopback addresses are still reached;
  - the public API's connection peer is checked again after the response
    arrives;
  - a network failure's detail is `ua_ingress`'s message rather than the
    HTTP library's error chain (it never quotes the URL).
- The Obsidian tools (`obsidian_status`, `obsidian_open`,
  `obsidian_active_note`, `obsidian_search`, `obsidian_append`) now go
  through `ua_ingress::Outbound` under `obsidian.local_rest`. The URL check
  (`obsidian_url`), http or https, the bearer key, 20 seconds, the 412
  conflict and the error prefix `Obsidian request failed:` are as before,
  and TLS certificates are still not verified (the plugin's certificate is
  self-signed): `Policy::accept_invalid_certs` exists for this one policy
  and is refused on any policy that is not loopback-only (new class
  `LoopbackOnly`) or that follows redirects. Stricter:
  - every address a connection reaches must be loopback, checked when it is
    made and again on its peer (before, only the configured URL's host was
    checked, so `localhost` resolving elsewhere was followed);
  - redirects are not followed (up to ten were, with the key dropped only
    on a host change); a 3xx now reads `HTTP 3xx` as any other non-success;
  - proxy environment variables are ignored (they were honoured, so the key
    could travel through a proxy);
  - a reply larger than 16 MiB is refused (there was no cap); from
    `obsidian_append`, whose patch has already been applied, such a reply
    reads as `response: null` instead;
  - replies are decoded as UTF-8 (lossy) whatever charset they declare;
  - requests carry the hub's `User-Agent` (there was none).
- Notification webhooks (`notify`, `batch_notify`, `flush_digest`, hub
  events such as `review_ready`) now go through `ua_ingress::Outbound`
  under `notify.webhook`: http or https to `notify_webhook_url`, any host
  and port, `OperatorConfigured` addresses (private networks and this host
  are still reached), no redirects, each attempt bounded by its timeout as
  before. Retries on network errors, 429 and 5xx, the outbox and its error
  texts are unchanged. Credentials in the URL are still sent as basic auth,
  now as a header bound to the URL's origin. Stricter:
  - notify over plain `http` to a non-loopback host carrying
    `notify_webhook_secret` or URL credentials (Basic auth) is refused with
    `invalid_argument` before the outbox write; operators should switch to
    `https` (loopback `http` remains allowed);
  - a URL whose host is or resolves to a link-local (cloud metadata),
    unspecified, multicast, broadcast and reserved, documentation,
    benchmarking or IETF protocol address is refused (nothing was checked),
    with `webhook address refused (<reason>)` and no retry; the peer
    address is checked again after the response;
  - proxy environment variables are ignored (they were honoured, so the
    secret header could travel through a proxy);
  - requests carry the hub's `User-Agent` (`ua-rust/<version>`; there was
    none).
- Every outbound address rule now refuses the well-known cloud
  instance-metadata addresses that are not link-local, with the reason
  `cloud metadata`: `100.100.100.200` and `fd00:ec2::254`, `fd20:ce::254`,
  and any IPv6 form that carries the IPv4 one (mapped, translated, NAT64,
  6to4). `OperatorConfigured` (GHES, notify webhooks) admitted them inside
  the shared address space and unique local space; the rest of both ranges
  is still reachable. The public classes refused them already, under their
  range's reason.
- `Addresses::class()` is gone: it returned the public range table for
  `LoopbackOnly` too, so a caller deciding by it would have admitted public
  addresses. Every decision goes through `Addresses::check`.
- GitHub REST: `github_api_url` spelled with a trailing dot or in another
  case (`https://API.GitHub.com.`) is the public API, gets `github.rest`, and
  is normalised to `api.github.com`; before, a trailing dot selected
  `github.enterprise`. Any other host keeps the spelling the operator wrote,
  trailing dot included.
- Five tool-call telemetry reads now count only the reader's own calls
  unless the reader may read every mailbox (scope `all`; anything else is
  `own_calls`, and an unverified or other-organization reader counts
  nothing): `perf_summary` (`observability_manage` `performance` and the
  `perf_summary` tool), the `metrics_snapshot` tool-call totals,
  `check_anomalies`' `tool_error_rate` rule, `mcp_health_telemetry`, and
  `evidence_report`'s `tool_call_window` (which gains `scope` and
  `counted_callers` fields alongside the participant `callers`). Note that a
  fleet-wide tool-error spike is now detected only for a mail-unrestricted
  (operator) reader: a restricted reader's `tool_error_rate` sees only its
  own calls.

### Security

- A credential in a delegation's spec or a routine's notes is redacted in the
  task it creates (task #3225): `delegate`, `handoff` and routine fires now
  create their task with the same helper as `task_add`. The spec kept on the
  delegation row and the derived title are redacted as well. The idempotency
  receipt still covers the request as sent, so a retry replays.
- Update `Cargo.lock` for RustSec advisories and yanked crates (MSRV 1.99
  preserved; all updated crates declare `rust-version <= 1.87`):
  - `url` `2.5.8 -> 2.5.9` (`form_urlencoded` `1.2.2 -> 1.2.3`) for
    `RUSTSEC-2026-0592` (stack overflow in `Url::origin()`, reachable from
    untrusted `Origin` headers when `public_url` is set)
  - `serde_json` `1.0.154 -> 1.0.157` for `RUSTSEC-2026-0650` (stack overflow
    parsing `Value` with `raw_value` enabled via `axum`), `RUSTSEC-2026-0649`,
    and `RUSTSEC-2026-0659`
  - `cookie` `0.18.2 -> 0.18.4` for `RUSTSEC-2026-0594`
  - `p521` `0.14.0 -> 0.14.1` and `ecdsa` `0.17.0 -> 0.17.1` for
    `RUSTSEC-2026-0662`
  - Replace yanked `pin-project-lite` (`0.2.17 -> 0.2.19`) and `serde` /
    `serde_core` / `serde_derive` (`1.0.229 -> 1.0.230`) (task #3214).
- Add `deny.toml` and a `supply-chain` CI job running pinned `cargo-deny` 0.22.3
  (verified by SHA-256) over all features (`advisories`, `licenses`, `bans`,
  `sources`) (tasks #2736, #3213).
- Pin every third-party GitHub Action across `.github/workflows/` to a full
  40-character commit SHA and enforce SHA pinning with
  `scripts/check-workflow-pins.sh`; install `cargo-nextest` 0.9.152 in `ci.yml`
  from its SHA-256-verified release archive (tasks #2736, #3213).
- `POST /logout` from another site no longer signs the browser out. Without a
  live session it is refused with 403 and no `Set-Cookie` unless it comes from
  the hub's own page; a live session with its CSRF token signs out as before.
  The passkeys page sends `Referrer-Policy: strict-origin` so its sign-out form
  carries a real `Origin` (task #3209).
- `GET /login/link` names the account the link signs in, so a person sent
  someone else's link can notice. It still never consumes the link. A link that
  is unknown, used or expired, or whose person may no longer sign in, gets one
  400 page that names nobody, instead of a Continue button (task #3209).
- `POST /login/link` refuses a request another site sent, by `Sec-Fetch-Site`
  and `Origin`, before the login link is consumed; the link stays usable. The
  link page sends `Referrer-Policy: strict-origin` so its own form carries a
  real `Origin`. A hub behind a proxy that rewrites `Host` needs `public_url`
  (or a trusted `X-Forwarded-Host`) for login links, as `/ui` already does
  (task #3205).
- Person profile resolution (`resolve_person_profile`) no longer includes
  `operator` in the `org_owner`/`org_admin` default ladder and ignores
  explicit `org_memberships.profile = 'operator'`, keeping `operator`
  hub-owner-only; `org_create` and office/seat registration now refuse
  `operator` and `acp-session` via `Profile::parse_org_assignable`
  (task #3096).
- With `--features otel`, only an authenticated caller continues its own
  trace (task #3041). The `traceparent` and `tracestate` headers of an
  anonymous or refused request are ignored, on HTTP and MCP requests alike,
  so an unauthenticated caller can no longer force its spans past
  `[telemetry].sample_ratio` with a sampled parent or a chosen trace id.
- `deploy/docker/compose.proxy.yaml` trusts only the proxy's fixed address
  (`172.28.0.10/32`) instead of the whole edge subnet, which included the
  bridge gateway that host connections arrive from (tasks #3026, #3027).
- `ua restore --revoke-sessions` now also revokes `passkeys`, active `agent_tokens`, unconsumed approved `approvals` passes, and active `policy_authorizations` inside the restore transaction, closing the gap where an untrusted or rolled-back backup could re-introduce passkeys, agent tokens, or one-time approval passes.
- `RestoreReport` and the `ops.restored` ledger event now include `credential_counts` per credential/session/approval table present in the backup snapshot (on both `--dry-run` and real restores), and CLI help for `--expected-sha256` states explicitly that the digest must come from outside the backup store.
- Add persistent per-organization and hub-wide dispatch kill switch
  (`dispatch_kill_switch`, schema part `dispatch.v5.kill_switch`, table
  `dispatch_halts`), atomically ledgered on `agent.dispatch.kill_switch` with
  actor and reason. Operator-only and exempt from approval gating
  (`.never_gated()`), consulted at every step (`dispatch_task`,
  `dispatch_resume`, `dispatch_report_self`, `executor::launch` / `supervise`,
  lease reaper, and node queue enqueue / claim / heartbeat), and terminating
  active runs with terminal `state = "cancelled"`,
  `failure_reason = "dispatch_halted"`, `failure_class = "halt"` without ever
  reclaiming halted runs as `retryable` (task #2977).
- Scoped lexical BM25 for memory search and `session_packet` related memory
  (task #2975, closing the v1 exception from #2847). `memory_fts` is now used
  only as a match index and tokenizer; BM25 (`N`, document frequency `df`,
  per-field term frequency `tf` via connection-local `temp.memory_fts_vocab`,
  and field lengths decoded from `memory_fts_docsize`) is computed in Rust
  over eligible notes only (`ua_store::memory_lexical`), with top-`FTS_LIMIT`
  truncation applied after scoring. Hidden notes in other organizations or
  other owners' `private` notes no longer shift visible notes' raw lexical
  scores, order, or candidate selection.
- Redact dispatched child stdout and stderr before writing `$UA_HOME/runs/*.log`
  or buffering quota tails, scrubbing the run's minted `uas_` credential,
  credential-named `env_allowlist` values, known secret shapes, `Bearer`
  tokens, and PEM private key blocks (task #2973).
- Add `dispatch_log_retention_days` (default 30; `0` disables pruning) and
  prune expired finished run logs during lease-reaper sweeps while sparing
  active runs, symlinks, and non-`.log` files (task #2973).
- `ingress_guard` now enforces two-way manifest (`ALLOWED_EGRESS_DEPS`) and
  `--all-features` transitive (`ALLOWED_TRANSITIVE_EGRESS`) egress-dependency
  ratchets with an evasion self-test so non-`ua-ingress` crates cannot silently
  add `reqwest`, `opentelemetry-otlp` with built-in client features, `ureq`,
  `hyper` client, or vendor SDKs with their own HTTP transports; `docs/ingress.md`
  and `docs/policy.md` document third-party transports as red-tier egress
  decisions (task #2971).
- Scope remaining direct `event_log` reads by organization (`ua-tools`, task
  #2966, follow-up from #2964):
  - Route `extract_from_lifecycle` (`propose_session_learnings`,
    `ua-tools/src/families/sessions_lifecycle.rs`) through `EventReader::query`
    (`VISIBLE_EVENT`) and require `e.org_id == org` so cross-org
    `agent.lifecycle.*` rows can neither leak into another organization's
    learning proposals nor crowd out its 200-event window.
  - Apply `VISIBLE_EVENT` to `evidence_report`'s `client_asserted` (`sdk.*`)
    query (`ua-tools/src/families/evidence.rs`) so cross-org client events
    carrying another organization's `task_id` never leak into `client_asserted`.
  - Scope `item_events` in `ua-tools/src/families/node_queue/acceptance.rs` by
    `org_id = ?` matching `node_queue`'s per-org ledger writes.
- Attribute Control Center sign-in (`agent.ui.login`), failed sign-in (`agent.ui.login_failed`), passkey registration (`agent.ui.passkey_registered`), and logout (`agent.ui.logout`) events to the affected session or target membership's organization so tenant admins see their own members' sign-in telemetry while remaining isolated from other organizations and hub-global transitions (`agent.ui.org_switched`, `agent.ui.login_link_created`, `agent.ui.credentials_revoked`), and accept an optional `org` parameter on `POST /login/passkey/start` without widening enumeration or schema (task #2965).
- Reader-side organization filter in `VISIBLE_EVENT`'s ordinary branch
  (`ua-tools/src/families/events.rs`, `ua-store/src/ledger.rs`,
  `ua-server/src/events.rs`, task #2964, prerequisite for #2954 stage 2):
  - Scope ordinary-channel ledger rows in `VISIBLE_EVENT` to
    `(org_id = ? OR ?)` bound to `(reader.org, reader.unrestricted)` across
    `event_log_query`, `EventReader::includes`, `evidence_report`,
    `export_data` manifests, observability queries, and session/platform event
    reads.
  - Carry `org_id` in memory on `ledger::Event` (`#[serde(skip)]`) so live
    `/api/events/stream` SSE streams filter ordinary-channel events by
    organization without extra SQLite reads.
  - **Behavioral note for tenant operators and restricted default-org readers:**
    non-default organization operators no longer see hub-global `DEFAULT_ORG`
    authentication events (such as `agent.ui.login`, passkey changes, and
    bootstrap), and restricted `DEFAULT_ORG` readers (such as developer agents)
    no longer see ordinary-channel events from non-default organizations in the
    Control Center activity feed or `event_log_query`; hub administrators remain
    unrestricted.
- Record cross-org hub recovery in the default-organization ledger and align
  agent hub-recovery actor handling (`ua-tools/src/families/nodes.rs`,
  `ua-tools/src/families/governance/lifecycle.rs`,
  `ua-tools/src/families/agents.rs`, task #2962):
  - Emit `agent.node.hub_recovery` in `DEFAULT_ORG` on mutating cross-org
    `node_retire` and `node_forget` (`any_org=true`) carrying the acting
    operator, `target_org_id`, `verb`, and the target organization's
    `target_event_ulid` without copying target-organization content.
  - Align cross-org `agent_retire` and `agent_forget` (`any_org=true`) with the
    node recovery path: write `"system"` rather than the default-organization
    operator's label into the target organization's `agent_lifecycle.actor` and
    `imposed_by` (and side-effect cancellations/revocations), and emit a
    matching `agent.governance.hub_recovery` audit event in `DEFAULT_ORG`.
- Pin the SHA-256 digest (`binary_sha256`) of stdio downstream MCP server
  executables at registration and review, bind it into approval payloads and
  `agent.mcp_server` ledger events, refuse unpinned stdio servers that inject
  managed secrets (`binary_not_pinned`), and refuse changed binaries
  (`binary_digest_mismatch`) before decrypting secrets or spawning the child.
  Existing config-declared stdio servers with `secrets` and no `binary_sha256`
  will refuse with `binary_not_pinned` after upgrading until an operator runs
  `mcp_server_review` or adds `binary_sha256` to config (task #2899).
- A person's name is read from the membership rows, not only from
  `human_identities` (task #2791): no OAuth grant or client, node or dispatch
  session credential, or managed agent token is issued under the name of any
  membership of its organization.
- An auditor's session makes read calls only: every tool that changes state
  answers `role_read_only` before anything runs, and so does an approval
  request, even for a tool that only reads (task #2791).
- A person's session whose membership no longer holds it (another name, a
  removed membership, a suspended user) is refused every call with
  `membership_required`, and a failed membership read refuses (task #2791).
- The last owner of an organization (an active user's `org_owner`
  membership) cannot be removed or demoted: the owners are counted after the
  write, inside the same transaction, so concurrent demotions cannot leave
  none (task #2791).
- Removing a membership revokes that user's sessions in that organization in
  the same transaction; a membership change or user suspension makes an open
  event stream re-check its caller at once (task #2791).
- A person's name is never another user's bootstrap name, and the last
  active hub owner cannot be suspended (task #2791).
- Which tools count as read-only is pinned by a test (task #2791): an
  auditor may run any tool declared `read_only`, so adding one, or a
  read-only tool named for a write or routing actions, fails
  `crates/ua-tools/tests/read_only_audit.rs` until it is reviewed.
- Signed-in browsers can change state in the Control Center again (task
  #2938). Two CSRF checks disagreed on `/ui`: the auth middleware wanted the
  session's token in `X-CSRF-Token`, while the UI's middleware wanted the
  `ua_csrf` cookie's token, which pages rendered, so every cookie-session
  `POST /ui/*` answered 403 (a no-JS form, which sends no header, too). Now
  `/ui` has one check, `ui::csrf::protect`: for a browser session it expects
  the session's own token in the header or the `_csrf` form field, still
  checks the origin, and pages render that token; without a session (bearer
  or local anonymous) the `ua_csrf` double-submit cookie is unchanged. The
  auth middleware keeps its header check for `/api`. An empty session token
  matches nothing.
- `/login?next=` no longer redirects off the site or answers 500 (task
  #2938). `next=/%09/evil.example.com` decoded to `/<tab>/evil.example.com`,
  which passed the check, and browsers strip the tab, giving
  `//evil.example.com`; `next=/%00` or a non-ASCII path could not go in the
  `Location` header and failed the request. `next` must now be printable
  ASCII without space or backslash, start with one `/` (not `//`), and stay
  on the same origin when joined onto a fixed base URL; anything else signs
  in to `/ui`.
- `fs_read`, `fs_write`, `fs_list`, `fs_search`, `read_image` and the
  symbol tools' file reads (`fs_index_symbols`, `fs_repo_map`,
  `fs_list_symbols`) open beneath the workspace (or read) root instead of by
  path. The policy check
  (`resolve_in_root`) still runs first; the open is then relative to a
  descriptor of the canonical root and refuses a symlink in any component:
  `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` on Linux, and a
  component walk (`O_DIRECTORY | O_NOFOLLOW` per directory, `mkdirat` for
  missing ones, `O_NOFOLLOW` on the leaf) on macOS and when `openat2` is
  unavailable (`ENOSYS`, or `EPERM` from a seccomp filter). A directory a
  concurrent process (an approved `run_cmd`, a dispatched harness) swaps for
  a link between the check and the open can no longer carry a read or write
  outside the root, and a FIFO swapped in no longer hangs a symbol read
  that holds a database connection. The green-path check's `git` calls
  (`cycles`) run through the workspace runner's contained mode: own process
  group, killed as a group when git exits (before the leader is reaped, so
  its pid still names the group) and on the 30 s timeout; stdout capped at
  1 MiB (a longer answer counts as a failure, so a cut file list is never
  read as complete). The runner's post-exit pipe drain now has one shared
  2 s deadline instead of 2 s per stream.
- `ua serve` and `ua mcp` mark themselves non-dumpable on Linux
  (`PR_SET_DUMPABLE` 0) before reading any configuration. A same-uid child
  (`run_cmd`, a dispatched harness, a stdio MCP server) can no longer read
  their `/proc/<pid>/environ` or memory, or attach a debugger. A failure is
  logged, not fatal; macOS is not covered.
- The Docker image is documented as control plane only (no git, no
  harnesses). Its `0.0.0.0` bind inside the container must be published on
  loopback (`-p 127.0.0.1:8765:8765`).
- The hub holds every loopback family of its port. `localhost` (in the
  default `allowed_hosts`) often resolves to `::1` first, and the hub bound
  only `127.0.0.1:8765`, so any local user could bind `[::1]:8765` and
  receive `http://localhost:8765`: the browser's `ua_session` cookie
  (cookies are not scoped by port or address), the CSRF token from
  `/api/session`, and the bearer of an MCP client or node configured with
  `localhost`. With a loopback `bind`, `ua serve` now binds the same port on
  both `127.0.0.1` and `[::1]` (`IPV6_V6ONLY`) and serves the same router on
  both; a host without the other family is served on the configured address
  alone, with a warning. `bind_all_loopback` (default `true`) turns it off.
  To keep the port held while the hub restarts, `ua serve` now supports
  socket activation: systemd (`LISTEN_FDS`, checked against `LISTEN_PID`,
  the variables removed so children never inherit them, descriptors made
  close-on-exec; TCP listening sockets only, anything else refuses the
  start) with the new `deploy/systemd/ua-hub.socket` (both families,
  `BindIPv6Only=ipv6-only`, `NoDelay=true`), which `ua-hub.service` now
  requires, and launchd (`launch_activate_socket("Listeners")`, a
  `Sockets` entry in the plist template). A passed set must cover both
  loopback families as a self-bind does (refused otherwise, unless the host
  lacks the family), and then the node registration's `hub_features`
  carry `port_held`. `ua-hub.service` sets `StartLimitIntervalSec=0`, so a
  hub in a restart loop never fails its socket and frees the port. The
  compose file publishes the port on the host's `[::1]` too. `ua doctor`
  gains `hub_port_hold`: it fails when the hub is down and something
  answers on the other loopback family, or when `systemctl` reports
  `ua-hub.socket` installed but not active, and warns when only one family
  answers, when `bind_all_loopback` is off, or when `ua-hub.service` is
  installed without `ua-hub.socket` (docs/operations.md, "Holding the hub
  port"). The kill switch for a socket-activated hub is
  `systemctl stop ua-hub.socket ua-hub.service` (both, socket first);
  stopping the socket frees the port for anyone until it is started again.
- The unauthenticated GitHub webhook costs one secret check per delivery:
  it loads and decrypts only the routed organization's secret and computes
  one MAC (over a fixed dummy key when there is no secret), instead of one
  decrypt and one MAC over up to 5 MiB per organization. An unknown,
  malformed or suspended organization, one with no secret, an unusable
  stored secret and a bad signature all get one byte-identical answer, so
  the route no longer reveals whether any organization has a secret. Both
  webhook routes share an in-flight cap (`github_webhook_max_in_flight`).
- Ledger event visibility: `agent.message.*`, `agent.mailbox.*` (inbox
  read/ack receipts), `agent.lifecycle.handoff` and
  `agent.conversation.handoff` rows are now visible only to the readers the
  record concerns — a message's sender and recipient, a receipt's mailbox
  owner (its writer), a handoff note's
  parties and the session's owner (or a note-reading operator), a
  conversation's participants and the linked task's holders, or a
  mail-unrestricted reader. The rule (`VISIBLE_EVENT`) applies to
  `event_log_query`, the live event stream, `session_packet` event lists,
  `observability_manage` activity and metrics, evidence reports and the
  migration manifest (which keeps a `{ulid, entry_hash, redacted}`
  placeholder per hidden row — chain metadata stays visible as the accepted
  integrity exception, never the rows' contents, channels or parties).
  `message_send` accepts an explicit `conversation_id` from a restricted
  caller only when the sender is already a party; a missing and a foreign id
  answer the same `not_found`, as do a missing and a foreign `reply_to`
  parent, so neither tests whether a conversation or message exists. New
  conversations take a hub-minted id or inherit one through `reply_to`; a
  mail-unrestricted reader may still start one under a chosen id, and only
  the gated `crew_intervene` opens or joins a session's `crew:<session>`
  thread. `crew_view` no longer returns other agents' private mail: a
  restricted caller sees only the crew's messages and worktree intervention
  lines it sent or received (session mail only when it targets the session
  viewed), and only the session agent gets the drop file's path.
  `crew_intervene` no longer copies the body or the parties anywhere outside
  the mailbox: the task-note marker records only the time and session, and
  the worktree `.ua/interventions.jsonl` line holds only `{ts, session_id,
  message_id}`. `crew_view` resolves each line's `message_id` against the
  mailbox under the reader's rule and drops a line that is not a crew
  `request` into that session, so a planted line shows nothing; only the
  newest 1000 lines are resolved. On unix the file is opened relative to an
  `O_NOFOLLOW` descriptor of `.ua` with `O_NOFOLLOW` itself, and must be a
  regular file with one link, so neither a symlink (of the file or of `.ua`,
  even swapped in between check and open) nor a hard link is written or
  read; other platforms only check before opening and do not detect hard
  links. `message_send`
  refuses a client-chosen `message_id` with an external-thread prefix
  (`ts:`).
- `message_send`: a client-chosen `message_id` is the sender's own
  idempotency key, keyed by `(sender, id)`, and no longer an existence
  oracle. Every message now gets a hub-minted `message_id`; the client id is
  echoed as `client_message_id` (in the send result and in listed rows).
  The sender's retry with the same id still returns the first result,
  while another sender's use of the same id answers exactly like a fresh id
  instead of `conflict`. The sender's own client id also resolves as its
  `reply_to` and in `message_list(message_id=...)`; a recipient replies and
  acks with the hub-minted id. A send keyed before this change keeps its
  old id and its sender's retry still finds it. Hub-node command notices
  record the hub-minted id. A restricted caller's `conversation not found`
  now says to omit `conversation_id` or answer with `reply_to`.
  `ua-import` does not carry `idempotency_keys` over, so a client id from
  imported (or otherwise pre-upgrade, unkeyed) data now produces a new
  message on reuse instead of `conflict`.
- `message_list` takes `client_message_id`: only messages whose sender keyed
  them with that id. A restricted caller still sees only its own mail, so
  the filter finds nothing it could not already list.
- `message_send`: an unverified caller (auth enforcement off) may no longer
  send as a label the hub sends as itself (`system`, `pr-watch`, or any
  label starting with `hub-`, such as `hub-node`, ignoring case), so it
  cannot take a hub client id such as `node-command-…` first.
- `memory_save`: an `idempotency_key` is stored as
  `memory_save/<caller>/<key>` and looked up only among `memory_save` rows.
  Another tool's use of the same text (a `message_send` client id, a
  hub-node `node-command-…` id) is no longer reported as `conflict … already
  used by message_send`, and a memory key can no longer occupy another
  tool's key and make its later write fail. A key `memory_save` stored before
  this change still replays for a retry by the caller that wrote or last
  updated the note it names; another caller reusing it gets its own save
  instead of that receipt.
- `crew_intervene` / `crew_view` drop file: on unix the worktree path is
  walked from `/` with `O_NOFOLLOW` at every directory, so a symlink swapped
  in for an ancestor of the worktree after the containment check is refused
  instead of followed out of the workspace.
- `lifecycle_record` with `kind: "handoff"` now writes to
  `agent.lifecycle.handoff_hook` instead of `agent.lifecycle.handoff`, and
  only its writer and note-reading operators can read it. Before, any agent
  could name another agent's session and have a handoff row appear in that
  owner's ledger view and `session_packet` as if it were a handoff-note event
  (#111).
- `ua_ingress`: the relaxed outbound policies (`github.enterprise`,
  `notify.webhook`, `obsidian.local_rest`) can no longer be obtained by
  name or from the public policy list, and build only clients pinned to one
  origin (`Outbound::pinned`): a request to another scheme, host or port is
  refused before anything is sent. `Outbound::new` refuses a relaxed policy,
  and a hand-made one is refused even pinned. The GitHub REST, Obsidian and
  notify clients pin to their configured URL; their behaviour is unchanged.
- Slack: a command's outcome settles its delivery under the claim its own
  admission took, so a very late outcome can no longer mark a newer
  delivery with the same id (recorded after the old row expired) as
  finished; it is still ledgered. Admission also logs, at info level, an
  accept that changed no row.
- An unverified caller (auth off) that names a configured human or lifecycle
  operator as its `actor` no longer gets operator authority over other
  agents' task workflow records and checks; it is refused, as every other
  operator check already refused it.
- An approval decision records the adapter it came through: the approval
  row's new `resolved_transport` (schema part `approvals.v2`; `stdio`,
  `http`, `mcp`, `cli`, `ui`, `internal` or `slack`; NULL, shown as unknown,
  for older rows; the row holds the latest decision), the
  `agent.approval.resolved` and `relay.cancelled` ledger events'
  `transport`, the approval list
  and detail outputs, and a "Via" column in the Control Center inbox. A
  `/approve` from Slack is no longer indistinguishable from a click in the
  Control Center. Who may approve is unchanged.
- `/api` and `/ui` refuse an unknown host and a cross-site write.
- Auth fails closed: with `enforce_auth` and no token, every route except
  `GET /healthz` is rejected.
- Agent tokens are stored as SHA-256 digests.
- The GitHub webhook checks HMAC-SHA256 and refuses a delivery id it has
  already seen.
- The Slack routes verify the signature over the raw body before any parsing
  or database transaction (401 otherwise), refuse a replayed signature and an
  unmapped Slack user, never use `user_name` for identity, and refuse a
  `slack_identities` table with a duplicate pair or a non-human identity at
  load.
  A signed request from an unmapped Slack user adds no ledger row (only its
  replay-table entry), and `/approve` is accepted only as a slash command,
  never from an Events API message an app could post on a user's behalf.
- OAuth `client_credentials` refuses a scope other than `mcp`, a retired
  identity, and an identity with no configured profile (it no longer falls
  back to `developer`). An authorization code exchanged after its identity
  was retired is refused.
- OAuth identities never fall back to the `developer` profile: an access
  token, a refresh and a code exchange are refused once the identity has no
  explicit `profiles` entry, and refreshing a consented grant needs the
  identity to still be in `oauth_identities`. An unknown client id and a
  wrong client secret get the same error.
- A `harness_config_apply` approval binds deterministic values only; the diff
  the approver reads is shown beside it (and only when it was computed from
  the base the approval binds), so an approved pass no longer stops matching
  when the diff timed out. Upgrading expires apply approvals in the old
  payload shape, pending or approved but unused; nodes report again.
- Front matter in harness config rules text and skills may carry only
  allowlisted keys (`name`, `description`, `globs`, `alwaysApply`,
  `argument-hint`, `model`; skills also `license`, `version` and a
  `metadata` map of plain values) with plain values; front matter that does
  not parse is refused.
- A gate on a tool holds when a consolidated tool runs it as an action.
  `plan_manage`, `delegation_manage`, `coordination_manage`,
  `observability_manage`, `autonomous_cycle_manage` and `export_data` ran
  their actions' handlers directly, so `approval_tools = ["plan_delete"]` or
  a policy rule on `plan_delete` did not stop `plan_manage` action `delete`.
  Such a call now passes the profile check, policy rules, approval gate and
  prod-action check of the standalone tool too, and its approval binds what
  a direct call binds, so one approval runs one action once through either
  tool. An action with no standalone tool is
  gated as `tool:action` (`plan_manage:close`) in `approval_tools` and policy
  rules; `system_doctor` flags a key that matches nothing. Rate limits and
  cooldowns on the standalone name count calls through the consolidated
  tool. An unknown action is refused before the tool runs. `tool_calls`
  gains `action_tool` (schema part `core.v4`), gateway decisions name it,
  and approval events carry `via`. `delegation_manage` `create` is gated
  once, as `delegate`, and can be requested ahead. `handoff` is held to
  `delegate`'s profile entry, policy rules and approval gate (a reviewer
  session could hand off what it may not delegate). A call with no `action`
  is gated as the tool's default action. A `tool:action` spelling of an
  action that has a standalone tool (`plan_manage:delete`) restricts that
  tool in `approval_tools` and restrictive policy rules; an `allow` so
  spelled stays literal, so no existing policy is loosened.
  A plan object read through `platform_object_get` is also checked as
  `plan_get`. Upgrading: an approval for `delegation_manage` `create` or for
  `handoff` requested before the upgrade and not yet used bound the old
  payload (the normalized request); it no longer matches and must be
  requested and approved again, as `delegate`.
- `POST /api/approvals/request` runs the same profile, policy and prod-action
  checks as a tool call before it parks a request, and refuses a tool that
  binds its own approval or marks its arguments secret (409). A payload that
  does not match the tool's typed arguments gets 400, and one over 16 KiB gets
  413. `agent_token_issue` and `agent_token_rotate` bind the label and a keyed
  fingerprint of the token, never the token.
- Releasing a task hold as its creator, and binding or unbinding a project
  repository, need a verified identity; an unverified `actor` is no longer
  trusted.
- A node session credential can no longer reach memory tools, and a granted
  tool with no narrowing rule is refused (`session_tool_unscoped`).
- The host check covers the HTTP/2 `:authority` and absolute-form request
  targets, so a request without a `Host` header is no longer let through.
- Deleted elements in a planning canvas are not parsed as live shapes, and
  canvas history is bounded by `graph_canvas_history_max_bytes` per board.

[Unreleased]: https://github.com/anonb3ll/ua-rust/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/anonb3ll/ua-rust/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/anonb3ll/ua-rust/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/anonb3ll/ua-rust/releases/tag/v0.1.0
