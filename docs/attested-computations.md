# Attested Computations (`#3158`)

> **Status:** Landed (Slices 0, 1, 2, 3a, and 3b are all on `main`: `computation.v1`, `SqliteAttester`, `context_pack` and Control Center display gates, `StoreDefinitionResolver` + attested `cost_events`, and `ua.evidence.bundle.v3` offline verification).
> **Related:** `docs/metrics.md` (`#3123`, declarative metric definitions and deterministic SQLite compiler), [evidence-export.md](evidence-export.md) (signed evidence bundles and offline verification), [knowledge-graph.md](knowledge-graph.md) (Apache Ossie `0.1.1` & OKF v0.3 interchange), [memory.md](memory.md) (`#3118` canonical knowledge tier & `#3156` OKF profile), [organization.md](organization.md) (tenant isolation and ledger partitioning), [store.md](store.md) (store SQL boundary), and [policy.md](policy.md) (profiles and `event_log` reader guard).

## 1. Problem, Positioning, and Scope Boundary

An agent that reports an operational figure — error rate, approval backlog, task cycle time, or spend — today asks the hub for numbers and relays them in prose, or aggregates rows in its context window. Even after `#3123` (`docs/metrics.md`) moves operational queries behind a declarative metric registry, a downstream reader (an operator in Control Center, another agent loading `context_pack`, or an external auditor inspecting an exported bundle) still needs proof that:

1. **The number an agent shows is provably the sanctioned number** — produced by executing a published, versioned definition with allow-listed dimensions and mandatory scope fences, not a rewritten query, a swapped definition, or prose arithmetic.
2. **The computation is independently checkable without an LLM** — a deterministic hub-side attester can re-derive the bound parameters and compiled SQL from the immutable definition version, re-execute against the authoritative SQLite store, and record a hash-chained verdict.
3. **The proof survives export** — receipt, verdict, and referenced definition hash travel inside signed evidence bundles and verify offline through `ua evidence verify`.

### Boundary With `#3123` and Evidence Export

| Component | Owns | Does Not Own |
|---|---|---|
| **Declarative Metrics (`#3123`, `docs/metrics.md`)** | Versioned Apache Ossie `0.1.1` definitions, `semantic_model_version` SHA-256 lookup (`metric_version_not_found` fail-closed), deterministic SQLite compiler, mandatory in-SQL org/reader fences (`org_id`, `CALL_SCOPE`, `VISIBLE_EVENT`, `cost_rollup` visibility), `metric_list` / `metric_query`, `compiled_sql`, `params_digest`, `result_digest`. | Ledger receipt emission, deterministic re-execution verdicts, bundle verification of computation claims, or `context_pack` / UI attestation gates. |
| **Attested Computations (`#3158`, this doc)** | Receipt emission (`agent.computation.executed`), deterministic hub-side SQLite attester ABI (zero LLM), verdict events (`agent.computation.verified` / `agent.computation.failed`), offline bundle packaging/verification of computation receipts + verdicts + definition snapshots, `context_pack` and Control Center attestation gates, and OKF §10 / Ossie stage-2 draft import. | Parsing raw SQL from definitions or callers, executing external warehouse queries, or modifying `#3123`'s compiler rules. |
| **Evidence Export ([evidence-export.md](evidence-export.md))** | `hash_v = 2` ledger chain, egress allow-list (`CHANNEL_RULES`), `ua.evidence.bundle.*` layout, Ed25519 checkpoint/manifest signing, S6 git anchor, and offline `ua evidence verify`. | Live database access during offline verification (`verify.rs` has zero SQLite dependency). |

**Runtime scope:** SQLite hub runtime (`runtime: "sqlite"`) over `ua`'s own closed dataset catalog (`tasks`, `tool_calls`, `approvals`, `delegations`, `dispatch_runs`, `event_log`, and `cost_events` via `#3123` Slice 3's run-effective-billing `cost_spend_microusd` projection + `#3158` Slice 3a's attested `cost_events` execution under `point_in_time = "created_at_snapshot"`, `watermark = null`, same-transaction Path B verification at execute time, and strict `ReceiptScopeSpec` operator/own-principal access rules). External data warehouses (Snowflake, BigQuery, Databricks, dbt Semantic Layer) and arbitrary BI connectors are out of scope and belong behind external MCP servers (`mcp_gateway`).

## 2. OKF v0.3 §10 & `usecases/ossie` Alignment

Open Knowledge Format (OKF) v0.3 §10 defines **Attested Computation** as a concept carrying a sanctioned computation (`runtime`, typed `parameters`, inline or file computation reference, an `executor` returning a receipt with declared fields, and a deterministic non-LLM `attester` that re-derives the binding and compares it against what ran). OKF keeps definition review (`verified`: the definition still matches policy) strictly separate from execution attestation (this run was the sanctioned computation). OKF `usecases/ossie` adds stage-1 (`semantic_model` + `semantic_model_version` SHA-256 hash guard) and stage-2 (`metric`, `dimensions` allow-list, `default_time_dimension`) contracts.

OKF v0.3 §12 explicitly leaves the runtime and wire contracts open. `ua` settles them as follows:

| Concern | OKF v0.3 Status | `ua` Definition (`#3158`) |
|---|---|---|
| **Concept & stage-1/stage-2 surface** | Specified (§10, `usecases/ossie`) | Consumed on import as `draft` concepts; built-in and published metrics carry `semantic_model`, `semantic_model_version`, `dimensions` allow-list, `default_time_dimension`, `stale_after`. |
| **Receipt / verdict wire format** | Deferred (§12) | Hash-chained `event_log` rows (`hash_v = 2`) on `agent.computation.executed`, `agent.computation.verified`, `agent.computation.failed`, and `agent.computation.definition_published`, egress allow-listed in `crates/ua-store/src/evidence_bundle/export_schema.rs`. |
| **Attester ABI** | Deferred (§12) | In-process Rust `ComputationAttester` trait registered per `runtime` in `ua-tools` (`SqliteAttester` first), delegating all SQL execution and storage reads to `ua-store` primitives (`crates/ua-store/tests/it/sql_guard.rs`); zero LLM, zero shell-out, zero network calls. |
| **Sandboxing** | Deferred (§12) | Closed-catalog AST compilation from `#3123` (no arbitrary SQL, no user-supplied expressions), SQLite read-only connection pool / `writer_deadline` progress handler, and mandatory in-SQL tenant + reader scope fences. |
| **Caching / replay** | Deferred (§12) | Immutable `ua-store` receipt table (`computation_receipts`) keyed by `computation_id` (ULID) + monotonic watermark replay for append-only datasets; never caches across `semantic_model_version`, `scope_mode`, bound principal, or `org_id` boundaries. |
| **Trust separation** | Specified (§5.3, §10) | Front-matter `verified` stays `trust_source: "frontmatter"` (`crates/ua-memory/src/okf.rs`); definition publication requires verified-human authority (`#3118` / `require_org_operator`), while execution attestation comes solely from the deterministic attester verdict. |

## 3. Receipt Ledger Event (`agent.computation.executed`)

Every attested execution writes a hash-chained ledger event (`hash_v = 2`, `crates/ua-store/src/ledger.rs`) to the affected organization's own ledger partition (`EventInput::new(&org_id, "agent.computation.executed", payload)` — never `ORG-EVENT-DEFAULT`), matching `agent.approval.*`, `agent.deliverable.*`, and `agent.task.workflow`. As required by `crates/ua-store/src/ledger.rs`, the event writer never supplies an `actor` key (`actor_reserved`); `ledger::append` stamps `actor: { org_id, kind, id }` automatically from `scope_actor` when `LedgerActor::of(caller)` is `Some(_)` and `originator == caller.label` (omitting `actor` for `"system"` events or callers without a verified principal).

### Payload Schema & Egress Allow-List Types

Because `crates/ua-store/src/evidence_bundle/export_schema.rs` (`CHANNEL_RULES`) stubs an entire ledger row (`CLASS_FREE_TEXT_PAYLOAD` / `CLASS_UNLISTED_PAYLOAD`) if any payload field contains unlisted keys or free text, the ledger receipt carries **strictly typed, egress-safe fields only**:

| Field | Wire Type | `export_schema.rs` `FieldType` | Meaning |
|---|---|---|---|
| `computation_id` | 26-char ULID | `Ulid` | Unique receipt identifier minted inside the hub transaction. |
| `computation_sha256` | 64-char lowercase hex | `Hex` | SHA-256 of canonical JSON of the single metric / computation AST definition resolved for this run. |
| `semantic_model` | safe label | `Label` | Semantic model identifier (e.g. `"ua_hub_operations"`). |
| `semantic_model_version` | `"sha256:<64 hex>"` | `Id` | Exact content hash of the semantic model bundle (`docs/metrics.md` §4). |
| `runtime` | enum `"sqlite"` | `Enum(&["sqlite"])` | Execution runtime identifier (`"sqlite"` in Slices 1–3). |
| `metric` | safe label | `Label` | Registered metric name from the semantic model. |
| `params_digest` | `"sha256:<64 hex>"` | `Id` | SHA-256 over canonical JSON of `params_canonical` (logical query inputs + resolved `as_of` + injected scope bindings `{ org_id, scope_mode, principal_kind?, principal_id?, caller_label? }`, never secret values — matching `docs/metrics.md` §6). |
| `compiled_sql_sha256` | 64-char lowercase hex | `Hex` | SHA-256 over the exact UTF-8 bytes of `compiled_sql` executed (with positional `?` placeholders, including injected scope and watermark predicates). |
| `result_commitment` | `"sha256:<64 hex>"` | `Id` | Salted commitment `sha256(result_salt \|\| "\n" \|\| canonical_json(rows))` using a per-receipt 128-bit OS-CSPRNG `result_salt` stored only in `computation_receipts` (never exported to `event_log` or evidence bundles), preventing offline brute-force recovery of small counts from an exported bundle while preserving deterministic hub-side re-attestation. Distinct from `metric_query`'s unsalted `result_digest` (`docs/metrics.md` §6), which hashes `canonical_json(rows)` without a salt so callers can compare query outputs directly; giving the salted receipt commitment its own name prevents silent field-name collisions and accidental equality comparisons across the two surfaces. |
| `as_of` | strict RFC 3339 UTC | `Timestamp` | Resolved upper time bound used in SQL compilation. |
| `watermark` | optional `{ table, max_id_or_seq }` | `Watermark` (new strict object type, mirroring `Actor`) | Optional monotonic integer upper bound for live-replayable append-only reads: `{ "table": <Label>, "max_id_or_seq": <Int> }` over `tool_calls.id` or `event_log.seq` (`scope_mode = "all"` only); `null` or omitted for mutable-state datasets, restricted `event_log` reads, and `cost_events` (`cost_events` ships with `point_in_time = "created_at_snapshot"`, `watermark = null`, and same-transaction verification at execute time; implicit `rowid` stays forbidden because `VACUUM` / `VACUUM INTO` backups can renumber it). |
| `source_query_id` | opaque id (`Id`) | `Id` | Correlation identifier linking the governed `computation_execute` / `metric_query` invocation to its stored `params_canonical` and result row cache (`computation_receipts`). |
| `scope_mode` | enum | `Enum(&["all", "note_reader", "own_calls", "own_principal", "org_only"])` | Resolved visibility mode injected by the compiler across datasets: `"all"` (unrestricted reader / org operator), `"note_reader"` (`EventReader` note-reader scope on `event_log`), `"own_calls"` (restricted `EventReader` caller/party scope on `tool_calls` or `event_log`), `"own_principal"` (non-operator `(principal_kind, principal_id)` scope on `cost_events`), or `"org_only"` (org-wide datasets with no finer reader split). |
| `org_id` | safe label | `Label` | Organization partition owning the queried rows and the receipt event. |
| `actor` | stamped by ledger | `Actor` | Automatically stamped by `ledger::append` from `scope_actor` when `LedgerActor::of(caller)` is `Some(_)`; never set by the caller or tool code. |

**Where `params_canonical` and storage live (`sql_guard.rs` compliance):** Caller filter values inside `params_canonical` (for example, a tool name, caller label, or dimension value) can hold arbitrary strings that must not risk triggering `CLASS_FREE_TEXT_PAYLOAD` or secret-scanner stubbing on `event_log`, and must stay scoped to authorized readers. Furthermore, `crates/ua-store/tests/it/sql_guard.rs` ([store.md](store.md)) forbids adding new raw SQL or SQL-taking helpers outside `ua-store`. Therefore:

- All schema definitions (`computation.v1` + `organization.v1.computation` `tenant_part`), receipt CRUD, watermark reads, and scoped compiled-query execution primitives live strictly inside **`ua-store`** (e.g. `crates/ua-store/src/computation.rs`), never as raw SQL in `ua-tools`.
- The full `params_canonical` canonical JSON (typed `dimensions`, `filters`, `time_grain`, `since`, `as_of`, `limit`, and resolved scope binding metadata including exact restricted caller label or `(principal_kind, principal_id)`), the per-receipt 128-bit OS-CSPRNG `result_salt`, and the structured result payload are persisted in an org-scoped `ua-store` table `computation_receipts(org_id, computation_id, source_query_id, receipt_seq, receipt_ulid, receipt_entry_hash, semantic_model, semantic_model_version, computation_sha256, metric, runtime, params_canonical_json, params_digest, compiled_sql, compiled_sql_sha256, result_salt, result_json, result_commitment, as_of, watermark_table, watermark_max_id, scope_mode, created_at)`.
- The ledger event (`agent.computation.executed`) commits to `params_canonical_json` via `params_digest`, to `compiled_sql` via `compiled_sql_sha256`, and to `(result_salt, result_json)` via `result_commitment`. Any edit to `computation_receipts` (including `result_salt` or `result_json`) breaks digest matching against the hash-chained `event_log` row and fails attestation with `tampered_receipt`.
- The `every_hub_channel_is_classified_for_egress` guard in `crates/ua-store/tests/it/evidence_bundle.rs` verifies that all `agent.computation.*` channels are listed in `CHANNEL_RULES`, and `export_schema.rs` unit tests verify every exported channel has a matching `has_ownership_arm()` entry in `crates/ua-store/src/evidence_bundle/mod.rs`.

### SQLite Read-vs-Write Transaction Semantics

`crates/ua-store/src/db.rs` runs SQLite in WAL mode with **one serialized writer connection** (`Db::write_async` using `BEGIN IMMEDIATE`, guarded by `writer_deadline`) and a pool of read-only connections (`Db::read_async`, `READERS = 4` + `OVERFLOW_READERS = 4`). A read query cannot append a ledger row on a read-only connection, so receipt recording handles the two dataset classes honestly instead of pretending SQLite has cross-connection snapshot sharing:

1. **Watermark-replayable reads (`point_in_time: "append_only"`):** Only datasets with an explicit `INTEGER PRIMARY KEY` column **and** no joins to mutable visibility tables support live deferred watermark replay:
   - `tool_calls`: `tool_calls.id` (`INTEGER PRIMARY KEY AUTOINCREMENT`; `CALL_SCOPE` and `page = 0` depend only on `tool_calls` columns). Note that `tool_calls` is **append-mostly**, not strictly immutable: under a reserving policy, `reserve_call` inserts rows with `outcome = 'running'` that `record_call` later updates (`outcome`, `duration_ms`) or deletes if the call never starts, and retention pruning (`prune_retained`) deletes rows older than the configured retention window. Therefore:
     - Inside the read snapshot, if **any** `outcome = 'running'` row exists in the org at or below `MAX(id)`, `computation_execute` does **not** promise replay and falls back to the single-transaction `created_at_snapshot` path below (`watermark = null`).
     - Deferred live `computation_verify` after `prune_retained` removes rows under the recorded watermark will report `result_mismatch`; long-term verification beyond the retention window runs against a frozen backup/export snapshot.
   - `event_log` with **`scope_mode = "all"` only**: `event_log.seq` (`INTEGER PRIMARY KEY AUTOINCREMENT`). Restricted `event_log` reads (`own_calls`, `note_reader`) do **not** use a `seq` watermark for deferred replay because `VISIBLE_EVENT` joins mutable tables (`active_message_index`, `session_handoff_notes`, `agent_sessions`, `tasks`) whose state can change after an event is written; restricted `event_log` reads therefore follow the inline single-transaction path in item 2 below.
   - `cost_events` (**ships without a watermark in Slice 3a**): `cost_events.id` is a `TEXT` ULID (`crates/ua-cost/src/schema.rs`) and the table has no `INTEGER PRIMARY KEY`. SQLite's implicit `rowid` stays **forbidden** as a watermark because `VACUUM` can renumber implicit rowids and `ua` backups are `VACUUM INTO` copies (`crates/ua-store/src/backup.rs`; `crates/ua-memory/src/schema.rs` and `docs/identity-migration.md` already record this hazard). Attested `cost_events` metrics therefore run under Path B below (`point_in_time = "created_at_snapshot"`, `watermark = null`, same-transaction `BEGIN IMMEDIATE` execution and verification at execute time). A later `computation_verify` on a live hub replays the query against current `cost_events` rows (`recorded_at <= as_of`), so any cost row recorded afterwards with an older `recorded_at <= as_of` changes the recomputed total and produces `result_mismatch` (exact historical replay requires a frozen backup/export snapshot).
   - **Read-then-record with injected monotonic watermark:** Inside a single `Db::read_async` read transaction (`BEGIN DEFERRED` snapshot), the `ua-store` primitive queries `SELECT COALESCE(MAX(<watermark_col>), 0) FROM <table>` to capture `watermark = { table, max_id_or_seq }`, compiles the metric query with an unconditional `AND <table>.<watermark_col> <= ?watermark` predicate appended inside the same compiler pass, and executes the query on that same read snapshot.
   - Immediately afterward, a brief `Db::write_async` transaction inserts the `computation_receipts` row and appends `agent.computation.executed` atomically.
   - Because `AND <table>.<watermark_col> <= ?watermark` is baked into `compiled_sql` and committed in `compiled_sql_sha256` and `watermark`, any concurrent insert arriving between the read and receipt commit has `<watermark_col> > watermark` and is excluded on both execution and later attester replay. Read-heavy analytics never stall the single SQLite writer lock.
2. **Mutable-state datasets and restricted `event_log` reads (`point_in_time: "created_at_snapshot"` — `tasks`, `approvals`, `delegations`, `dispatch_runs`, and `event_log` under `scope_mode != "all"`):**
   - Monotonic primary-key watermarks do not freeze in-place `UPDATE`s (e.g. a task moving from `doing` to `done`, or `VISIBLE_EVENT` joins against `active_message_index` / `session_handoff_notes` / `agent_sessions` changing after an event was appended). Receipts for these queries leave `watermark = null` and make no promise of later live replay.
   - For inline attested execution (`verify: true`, the default for this class), the executor compiles the query, runs the read through `ua-store`, inserts `computation_receipts`, appends `agent.computation.executed`, runs the deterministic `SqliteAttester` re-derivation + comparison, and appends the verdict event **inside one `BEGIN IMMEDIATE` transaction** (`Db::write_async`, bounded by `writer_deadline` and `#3123`'s `limit <= 1000` cap). No concurrent writer can interleave between execution, receipt, and verdict.
   - Deferred `computation_verify` on a live hub against a receipt in this class whose underlying rows or visibility-join tables have mutated since execution cannot guarantee snapshot identity and therefore records `result_mismatch` unless executed against a frozen backup/export snapshot. `computation_get` surfaces `point_in_time` and `watermark` so callers know whether a receipt is watermark-replayable on a live hub.

## 4. Deterministic Hub-Side Attester ABI (Zero LLM)

The attester is pure deterministic Rust orchestration in `ua-tools` calling `#3123`'s compiler and `ua-store`'s scoped storage/query primitives (no raw SQL in `ua-tools`, keeping `crates/ua-store/tests/it/sql_guard.rs` green). It **never calls any LLM, external HTTP endpoint, shell command, or non-deterministic clock**.

### Trait & Runtime Registry

```rust
pub trait ComputationAttester: Send + Sync {
    /// Runtime tag matched against `agent.computation.executed.runtime` (e.g. `"sqlite"`).
    fn runtime(&self) -> &'static str;

    /// Deterministically verify a recorded computation receipt against the
    /// authoritative store and immutable definition version. Zero LLM calls.
    fn attest(
        &self,
        store: &dyn ua_store::computation::ComputationStore,
        defs: &dyn DefinitionResolver,
        receipt: &ua_store::computation::StoredComputationReceipt,
        ledger_event: &ua_store::ledger::Event,
        caller_scope: &ResolvedAttestationScope,
        attested_at: &str,
    ) -> ua_core::UaResult<AttestationVerdict>;
}
```

Runtimes register in a static `AttesterRegistry` owned by `ua-tools` (Slice 1 registers `SqliteAttester` only; unknown runtimes fail closed).

### Deterministic Verification Steps (`SqliteAttester`)

Given a receipt event (`agent.computation.executed`) and its stored `computation_receipts` row, `SqliteAttester::attest` executes these checks in strict fail-closed order, with **exactly one canonical `mismatch_code` per failure condition**:

1. **Receipt integrity (`tampered_receipt`):**
   - Confirm `ledger_event.channel == "agent.computation.executed"`, `ledger_event.entry_hash.is_some()`, and every ledger receipt field (`computation_id`, `computation_sha256`, `semantic_model`, `semantic_model_version`, `runtime`, `metric`, `params_digest`, `compiled_sql_sha256`, `result_commitment`, `as_of`, `watermark`, `source_query_id`, `scope_mode`, `org_id`) matches the stored row.
   - Recompute `sha256(canonical_json(params_canonical))` and confirm equality with `receipt.params_digest`; recompute `sha256(compiled_sql)` and confirm equality with `receipt.compiled_sql_sha256`; recompute `sha256(receipt.result_salt || "\n" || canonical_json(result_json))` and confirm equality with `receipt.result_commitment`. Any discrepancy yields `tampered_receipt`.
2. **Scope verification & peer-restricted oracle guard (`scope_violation`):**
   - Verify `receipt.org_id == ledger_event.org_id` and that the scope bindings embedded in `params_canonical` (`org_id`, `scope_mode`, and the exact bound caller label or `(principal_kind, principal_id)` whenever `scope_mode` is `"own_calls"`, `"own_principal"`, or `"note_reader"`) match the receipt's declared `org_id` and `scope_mode`, and never request cross-organization data or lift `VISIBLE_EVENT` / `CALL_SCOPE` / `cost_rollup` fences.
   - **Requester authorization (no peer-restricted oracle):** When `computation_verify` (or `computation_get` / `computation_list`) is invoked on a receipt in `receipt.org_id`:
     - If `receipt.scope_mode` is `"all"` or `"org_only"`, the requester must hold that same scope (`unrestricted` / org operator for `"all"`, or membership in `receipt.org_id` for `"org_only"`).
     - If `receipt.scope_mode` is restricted (`"own_calls"`, `"own_principal"`, or `"note_reader"`), the requester must **either** hold the unrestricted / org-operator scope for that dataset in `receipt.org_id` **or** match the **exact bound caller/principal identity** recorded in `params_canonical` (verified caller label for `tool_calls` / `event_log`, or verified `(principal_kind, principal_id)` for `cost_events`). A peer restricted caller in the same organization (e.g. `builder-2` probing `builder-1`'s `"own_calls"` receipt) is refused (`scope_violation` on verification; hidden on reads) so `computation_verify` can never act as a side-channel oracle over another caller's private rows.
3. **Immutable definition lookup & AST hash check:**
   - Resolve `(semantic_model, semantic_model_version, metric)` from `DefinitionResolver` (built-in definitions in Slice 1; immutable `metric_definitions` version history in Slice 3).
   - Missing model, missing version, missing metric, or non-published lifecycle (`draft` or retired/superseded) fails with **`definition_not_found`**.
   - If the published definition resolves but its canonical AST hash differs from `receipt.computation_sha256` (a swapped computation), fail with **`tampered_receipt`**.
4. **Staleness gate (`stale_definition`):**
   - Resolve the definition's effective `stale_after` RFC 3339 UTC instant: an explicit `stale_after` timestamp on the published definition, or `published_at + stale_after_days` (default `stale_after_days: 90` from `docs/metrics.md` §4) when no explicit timestamp is set.
   - If `receipt.as_of >= stale_after` (or `attested_at >= stale_after` when strict freshness is requested), emit `agent.computation.failed` with `mismatch_code = "stale_definition"` (matching OKF: stale definitions require human re-verification before numbers carry a `verified` badge).
5. **Parameter & dimension validation (`dimension_not_allowed`):**
   - Validate every requested dimension and filter dimension in `params_canonical` against the resolved definition's `dimensions` allow-list and `allowed_grains`. Any unlisted dimension or disallowed filter fails with `dimension_not_allowed`.
6. **SQL re-derivation (`sql_mismatch`):**
   - Invoke `#3123`'s deterministic SQLite compiler with the resolved definition, `params_canonical`, `as_of`, mandatory scope bindings, and `watermark` (when present, injecting `AND <table>.<watermark_col> <= ?watermark` over `tool_calls.id` or `event_log.seq` for `scope_mode = "all"`).
   - Compute `recompiled_sql_sha256 = sha256(recompiled_sql)` and compare against `receipt.compiled_sql_sha256`. Any rewrite of the SQL, dropped `WHERE` fence, altered `CASE` expression, or dropped `watermark` predicate fails with `sql_mismatch`.
7. **Authoritative re-execution (`result_mismatch`):**
   - Execute `recompiled_sql` with the re-derived bound parameters through `ua-store`'s scoped execution primitive (inside the same `BEGIN IMMEDIATE` transaction for inline attestation, or on a read snapshot pinned by `watermark` for watermark-replayable append-only reads).
   - Compute `recomputed_result_commitment = sha256(receipt.result_salt || "\n" || canonical_json(recomputed_rows))` and compare against `receipt.result_commitment`. Any numeric or row divergence fails with `result_mismatch`.

### Verdict Ledger Events (`agent.computation.verified` / `agent.computation.failed`)

Every attester run appends exactly one hash-chained verdict event to the receipt's own `org_id` ledger partition with `causal_parent_id = Some(receipt_ulid)` and strictly typed fields (zero free text, allow-listed in `export_schema.rs`):

| Field | `export_schema.rs` `FieldType` | Present On | Meaning |
|---|---|---|---|
| `verdict_id` | `Ulid` | Both | Unique verdict identifier. |
| `computation_id` | `Ulid` | Both | Matches `agent.computation.executed.computation_id`. |
| `receipt_ulid` | `Ulid` | Both | Exact `ulid` of the bound `agent.computation.executed` row (also stored in the event envelope's `causal_parent_id`). |
| `receipt_entry_hash` | `Hex` | Both | Exact `entry_hash` of the bound receipt row (cryptographic link across the chain). |
| `computation_sha256` | `Hex` | Both | Echoed from verified definition / receipt. |
| `semantic_model` | `Label` | Both | Semantic model name. |
| `semantic_model_version` | `Id` | Both | `"sha256:<hex>"` semantic model version. |
| `runtime` | `Enum(&["sqlite"])` | Both | Attester runtime that ran (`"sqlite"`). |
| `attester_version` | `Label` | Both | Deterministic attester implementation identifier (e.g. `"ua-sqlite-attester/1"`). |
| `params_digest` | `Id` | Both | `"sha256:<hex>"` bound parameter digest. |
| `compiled_sql_sha256` | `Hex` | Both | Expected / verified SQL digest (on `sql_mismatch`, the receipt's digest; `recompiled_sql_sha256` carries what the compiler produced). |
| `recompiled_sql_sha256` | `Hex` | Optional (Both) | Digest produced by deterministic re-compilation (`null` if failed before compile). |
| `result_commitment` | `Id` | Both | Receipt's `"sha256:<hex>"` salted result commitment (`sha256(result_salt \|\| "\n" \|\| canonical_json(rows))`, distinct from `metric_query`'s unsalted `result_digest`). |
| `recomputed_result_commitment` | `Id` | Optional (Both) | Attester's recomputed `"sha256:<hex>"` salted result commitment (`null` if failed before execution). |
| `mismatch_code` | `Enum(MISMATCH_CODES)` | `failed` only | One of the closed enum values below. |
| `as_of` | `Timestamp` | Both | Resolved `as_of` from the receipt. |
| `attested_at` | `Timestamp` | Both | Hub clock timestamp when the verdict was recorded. |
| `org_id` | `Label` | Both | Organization owning the computation and verdict. |
| `actor` | `Actor` | Both (stamped) | Stamped by `ledger::append` only when `LedgerActor::of(caller)` is `Some(_)` and `originator == caller.label`; omitted for `"system"` events and for anonymous, stdio/CLI, or unverified callers where `LedgerActor::of(caller)` is `None`. |

Closed `MISMATCH_CODES` enum (never free text):
- `sql_mismatch` — re-derived `compiled_sql_sha256` differs from receipt's `compiled_sql_sha256`.
- `definition_not_found` — `(semantic_model, semantic_model_version, metric)` missing or not published (`draft` / retired).
- `dimension_not_allowed` — a requested or filtered dimension or time grain is not in the definition's allow-list.
- `result_mismatch` — re-executed `recomputed_result_commitment` differs from receipt's `result_commitment`.
- `stale_definition` — definition's `stale_after` instant has passed (`as_of >= stale_after` or strict `attested_at >= stale_after`).
- `scope_violation` — tenant fence, `scope_mode`, bound principal identity, or requester visibility invariant violated.
- `tampered_receipt` — stored receipt row disagrees with the hash-chained `agent.computation.executed` ledger event, its digests, or the resolved published definition's `computation_sha256`.

**`event_log_reader_guard.rs` and `sql_guard.rs` compliance:** All `event_log` lookups for `agent.computation.*` go through `EventReader::query` (enforcing `VISIBLE_EVENT`) or an explicitly audited `ua-store` helper registered in `ALLOWED_READERS` (`crates/ua-core/tests/it/event_log_reader_guard.rs`) with `ReaderKind::Scoped` (`org_id = ?` + `VISIBLE_EVENT`), and all new SQL lives in `ua-store` so `crates/ua-store/tests/it/sql_guard.rs` stays strictly compliant.

## 5. Offline Evidence Bundle Packaging and Verification

Attested computations integrate into `ua evidence export` and `ua evidence verify --bundle` (`crates/ua-cli/src/ops/evidence.rs`, `crates/ua-store/src/evidence_bundle/`, `crates/ua-verify/`, [evidence-export.md](evidence-export.md)) without breaking existing `ua.evidence.bundle.v1` or `ua.evidence.bundle.v2` verification.

### What `ua evidence export` Packages

1. **`ledger/events.jsonl`:** `agent.computation.executed`, `agent.computation.verified`, `agent.computation.failed` (Slice 1), and `agent.computation.definition_published` (Slice 3) each have explicit `Disposition::Export` rules in `CHANNEL_RULES` (`crates/ua-store/src/evidence_bundle/export_schema.rs`) with zero free-text fields, and `has_ownership_arm()` in `crates/ua-store/src/evidence_bundle/mod.rs` adds `channel.starts_with("agent.computation.")` (resolving ownership by payload `org_id`). They therefore export **in clear** in both `hub` and `org` bundles, hash-verified under `hash_v = 2`.
2. **`evidence/rows.jsonl`:** `is_evidence_channel` (`crates/ua-store/src/evidence_bundle/mod.rs`) adds `channel.starts_with("agent.computation.")` so every computation receipt, verdict, and publication event emits a deterministic `EvidenceRow` linked by `id` (`ev.ulid`), `kind` (event channel), `org_id`, and `policy_revision` (matching `EvidenceRow` in `crates/ua-store/src/evidence_bundle/mod.rs`; `seq`/`org_seq` and `entry_hash` remain in `ledger/events.jsonl`).
3. **`computations/definitions.json` (Slice 3b, bundle format `ua.evidence.bundle.v3`):** Mirroring `policy/revisions.json` and `artifacts/index.json`, the exporter emits a canonical JSON array (always present, `[]` when empty; sorted by `(org_id, semantic_model_version, metric, computation_sha256)`) listing every definition referenced by an exported receipt in the bundle window:
   - `{ org_id?, semantic_model, semantic_model_version, metric, computation_sha256, published_at?, published_by_pair?, stale_after?, definition_canonical_json?, unavailable_reason? }` (omits mutable `lifecycle` so re-exporting an older window after `published -> superseded | retired` remains deterministic; strictly scrubbed through the egress filter; never contains tenant row data or secrets; `definition_canonical_json` and `unavailable_reason` are mutually exclusive).
   - Never silently skips a referenced definition and never lets one definition abort export: when a definition's JSON cannot be included, the exporter emits the metadata entry from the receipt/definition with `definition_canonical_json` omitted and a closed-enum `unavailable_reason` (`"version_not_in_catalog"` for older compiled catalog versions, `"withheld_by_egress"` when a filter literal matches the egress scanner, or `"other_organization"` for non-default org custom definitions in a `hub` bundle, which also omit `published_by_pair`). Org bundles keep the full definition for their own org.
   - Listed in `manifest.json` with its `sha256`, covered by `manifest.sig` (offline Ed25519 signature from `ua evidence sign --bundle`) and optional S6 git anchor (`anchor/commit`, `UA-Evidence-Checkpoint: <digest>`).
   - **Lockstep `ua.evidence.bundle.v3` compatibility updates required in Slice 3:**
     - `crates/ua-store/src/evidence_bundle/{mod,verify}.rs`: define `BUNDLE_FORMAT_V3 = "ua.evidence.bundle.v3"`, accept `v1 | v2 | v3` in `is_known_bundle_format`, return `true` for `v2 | v3` in `receipts_carry_pairs`, permit `computations/definitions.json` in `is_allowed_bundle_file`, and extend `ManifestCounts` (which uses `#[serde(deny_unknown_fields)]`) with optional `computations` count fields (`#[serde(default, skip_serializing_if = "Option::is_none")]`) so `v1`/`v2` bundles still deserialize unchanged.
     - `crates/ua-verify/src/{model,verify,handoff}.rs`: define `BUNDLE_FORMAT_V3`, accept `v1 | v2 | v3` in `verify.rs` (sharing `v2` receipt-pair rules for `v2 | v3`), permit `computations/definitions.json` in `is_bundle_file`, update `handoff.rs` to accept `v2 | v3`, update `Counts` (`#[serde(deny_unknown_fields)]`) with matching optional `computations` count fields, and append `"computations"` to `NOT_CHECKED`.
     - `spec/evidence/SPEC.md`: document `ua.evidence.bundle.v3`, `computations/definitions.json`, and core vs. extended conformance for computation claims.

### What Offline `ua evidence verify --bundle` Checks

`crates/ua-store/src/evidence_bundle/verify.rs` remains **100% offline with zero SQLite dependency**. Mirroring `anchor: ClaimReport` + `anchor_detail: Option<AnchorReport>`, it adds two fields to `BundleVerdict`:
- `computations: ClaimReport` (`{ status: ClaimStatus, basis: String }`), and
- `computations_detail: Option<ComputationsReport>` (`{ receipt_count, verified_count, failed_count, unattested_count, mismatch_codes }`, `skip_serializing_if = "Option::is_none"`).

Verification checks:

1. **Hash chain, signature, and anchor:** Every `agent.computation.*` row's `entry_hash` recomputes cleanly under `hash_v = 2`, fits continuously in `seq` (`hub`) or `org_seq` + `org_chain_hash` (`org`), and sits under the Ed25519-signed `manifest.json` / `ledger/checkpoint.json` (and S6 `anchor/commit` when `--git-anchor-key` is supplied).
2. **Receipt → verdict linkage:** For every hash-verified `agent.computation.verified` or `agent.computation.failed` event in clear:
   - Verify the event envelope links cleanly: `verdict.causal_parent_id == Some(verdict.payload.receipt_ulid)` (`computation_verdict_mismatch` → refuse, exit `1`) and envelope `verdict.org_id == verdict.payload.org_id` (`computation_verdict_mismatch` → refuse, exit `1`).
   - Look up `receipt_ulid` in `ledger/events.jsonl`:
     - If `receipt_ulid` matches a **redacted stub** (`redacted: true`) inside the bundle window, **refuse** (`computation_receipt_redacted`, exit `1`): `agent.computation.executed` is a strictly typed allow-listed channel, so an in-window stubbed receipt is never treated as out-of-window `hub-asserted`.
     - If `receipt_ulid` matches an in-clear `agent.computation.executed` event in the bundle window, it must precede the verdict in `seq`/`org_seq` (`computation_verdict_precedes_receipt` → refuse, exit `1`), envelope `verdict.org_id == receipt.org_id`, and `entry_hash`, `computation_id`, `computation_sha256`, `semantic_model`, `semantic_model_version`, `params_digest`, `compiled_sql_sha256`, `result_commitment`, `as_of`, and `org_id` must match identically (`computation_verdict_mismatch` → refuse, exit `1`).
     - For `agent.computation.verified`, `recompiled_sql_sha256` must equal `compiled_sql_sha256` and `recomputed_result_commitment` must equal `result_commitment` (`computation_verdict_inconsistent` → refuse, exit `1`).
     - If `receipt_ulid` is absent from the bundle (receipt preceded an incremental bundle's window), the verdict is reported as `hub-asserted` (naming the out-of-window receipt), never `verified`.
3. **Definition snapshot binding (`v3`):** Every receipt's `(semantic_model_version, computation_sha256)` must resolve to an entry in `computations/definitions.json` (`computation_definition_missing` → refuse, exit `1`). Each entry carries either `definition_canonical_json` whose canonical bytes hash to `computation_sha256` (`computation_definition_mismatch` → refuse, exit `1`), OR a closed-enum `unavailable_reason` (`version_not_in_catalog` | `withheld_by_egress` | `other_organization`, mutually exclusive with `definition_canonical_json`; missing both or carrying an unknown/out-of-scope reason refuses with exit `1`). An unavailable definition entry must also omit `published_by_pair` (enforced by both `ua evidence verify` and standalone `ua-verify`). When a referenced entry honestly omits its JSON with a valid `unavailable_reason`, the verifier keeps `exit_code = 0`, downgrades `computations` to `partial`, and appends a warning naming the metric and reason.
4. **Exit codes — authentic audit failures vs. tampering:**
   - **Tampering (`exit_code = 1`, refused):** Broken hash chain, forged `receipt_entry_hash`, mismatched digests or `org_id` / `causal_parent_id` between receipt and verdict, verdict preceding receipt, redacted in-window receipt stub, missing/mismatched definition hash, or unlisted payload in clear always refuses with exit code `1`.
   - **Authentic failed or unattested computation (`exit_code = 0`, never `deferred_cannot_verify` → exit `2`):** A properly hash-chained and linked `agent.computation.failed` verdict (e.g. `mismatch_code: "stale_definition"` or `"result_mismatch"`) or an in-window receipt with no verdict yet is an **authentic audit record**, not a tampered or unverifiable bundle. Provided integrity, authorship, and completeness checks pass, `ua evidence verify --bundle` keeps `exit_code = 0` (not `2`), populates `computations_detail` with exact counts and `mismatch_codes`, appends a warning naming the failed/unattested computation IDs, and sets `computations.status` truthfully (`verified` only when every in-window receipt has a bound passing verdict and `redacted_events == 0`; `partial` when `redacted_events > 0`, matching `approvals` and `artifacts`; `unverified` when failed or unattested receipts are present).
5. **Standalone `ua-verify` (`crates/ua-verify/`):** Runs the zero-dependency core checks from `spec/evidence/SPEC.md` §9 (verifying hash chain, checkpoint signature, manifest digests including `computations/definitions.json`, and git anchor) and lists `"computations"` in `NOT_CHECKED` until promoted into `SPEC.md` core conformance.

**What offline verification proves vs. does not prove:** Offline `ua evidence verify --bundle` proves that the hub recorded receipt `R` and deterministic attester verdict `V` over definition hash `D`, that all three match cryptographically, and that neither the ledger nor the exported definition snapshot was altered after the operator signed the checkpoint. Offline verification does **not** recompile SQL, rerun the query against database tables, or check `stale_after` against `as_of`; the hub (`SqliteAttester`) asserts those. For a `ua.evidence.bundle.v2` bundle, there is no `computations/definitions.json` file, so its `computations` claim rests only on the hash-chained receipt-to-verdict link.

## 6. Read and Display Gates (`context_pack` and Control Center)

Attestation only protects decisions if downstream readers can distinguish verified numbers from unverified, stale, or failed ones.

### `context_pack` Gating

Extending `crates/ua-tools/src/families/memory/mod.rs` and `crates/ua-memory/src/pack.rs` (which already reads OKF metadata via `crates/ua-memory/src/okf.rs`, omits retired concepts into `okf_retired`, and renders `format = "hook"` inside a 128-bit OS-CSPRNG untrusted fence):

- **Structured citation format (`computation:<ulid>`):** Slice 2 adds `"computation"` to `EVIDENCE_REF_KINDS` in `crates/ua-memory/src/note.rs` so memory notes and task records can carry validated `computation:<ulid>` evidence refs alongside `task:<id>` and `session:<id>`.
- **Attested metric citations:** When a `context_pack` request includes attested metric summaries or a packed note carries a `computation:<ulid>` ref, the pack resolves the latest linked verdict in `ctx.caller.org_id` using the same visibility rule as §4 Step 2 (a restricted caller sees only receipts whose bound caller/principal matches its own identity or org-wide receipts, never a peer's restricted receipt):
  - **`verified` (and definition not past `stale_after` at `as_of`):** Included with badge `attestation_status: "verified"`, `computation_id`, `verdict_id`, `semantic_model_version`, `as_of`, and `stale: false`.
  - **`verified` but definition now past `stale_after`:** Included only with `attestation_status: "stale"`, `stale: true`, and explicit warning text ("definition past `stale_after`; re-verify before acting") — matching OKF's rule that stale means re-check, not silently trusted.
  - **`failed` (any `mismatch_code`) or `pending` / `missing` (no bound verdict):** **Refused from trusted metric sections** in `context_pack` and listed instead under `unattested_computations: [{ computation_id, metric, status, mismatch_code?, as_of }]` (mirroring `okf_retired`), never presenting an unverified or failed value as a sanctioned number.
  - **Hook mode (`format = "hook"`):** Any included computation summary is rendered strictly inside the 128-bit OS-CSPRNG fence with its badge (`[ATTESTED verified]` or `[ATTESTED stale]`); failed/pending computations are omitted from the injected block and surfaced only as metadata pointers in `unattested_computations`.

### Control Center Display Gates (`web/src/` and `crates/ua-server/src/ui/`)

Control Center operational views (`/ui/app/work`, `/ui/app/costs`, `/ui/app/approvals`, and `/ui/app/computations`) call through `Registry::call` and render explicit attestation state beside every metric card backed by `#3123` / `#3158`:

| Attestation State | UI Rendering & Gate |
|---|---|
| **`verified` (fresh)** | Green `Attested` badge linking to receipt (`computation_id`), verdict (`verdict_id`), `semantic_model_version` short hash, `as_of`, and watermark (when present). |
| **`stale` (past `stale_after`)** | Amber `Stale definition` badge with `stale_after` timestamp and value visually flagged for re-verification; never displays green `Attested`. |
| **`pending` / `unattested`** | Neutral/amber `Unattested` banner; hides or dims the headline metric behind an explicit "Not yet attested" indicator and offers a CSRF-protected "Verify now" action (`computation_verify`) for authorized operators. |
| **`failed`** | Red `Attestation failed (<mismatch_code>)` refusal banner; **refuses to display the unverified value as a headline figure**, showing instead the `mismatch_code`, receipt ULID, and verdict ULID for operator investigation. |

## 7. Import Path: OKF §10 and Ossie Stage-2 Surfaces (`draft` Until Published)

External or agent-authored OKF v0.3 §10 Attested Computation concepts and `usecases/ossie` stage-2 YAML/Markdown definitions enter `ua` through the same fail-closed trust discipline as `#3118` (`memory_tier_set` canonical promotion in [memory.md](memory.md)) and `kg_ontology_publish` ([knowledge-graph.md](knowledge-graph.md)):

1. **Always imported as `draft`:** Importing an OKF §10 concept or Apache Ossie `0.1.1` YAML/JSON bundle (via `#3123` Slice 3's `metric_import` or `metric_propose`, or `kg_import format=okf` for documentation notes) parses `semantic_model`, `semantic_model_version`, `metric`, `dimensions`, `default_time_dimension`, `runtime`, `stale_after`, `generated`, and `verified`. Regardless of any `status: stable` or `verified: [{ by: human:... }]` declared in untrusted front matter (`trust_source: "frontmatter"` in `crates/ua-memory/src/okf.rs`), the imported definition enters the hub's `metric_definitions` registry strictly in **`lifecycle = "draft"`**.
2. **Closed-catalog validation on import:** Only `runtime: "sqlite"` definitions targeting `#3123`'s closed dataset catalog with a valid structured AST (`UA_METRICS`) are accepted for execution. Definitions targeting external runtimes (e.g. BigQuery, Snowflake) or carrying raw SQL without a structured AST are refused by `metric_import` (`unsupported_runtime` / `raw_sql_not_allowed`); they may be stored as read-only documentation concepts in the KG/vault, never promoted into `SqliteAttester`.
3. **Verified-human publication gate (`agent.computation.definition_published`):** Transitioning a definition from `draft` to `published` via `metric_publish` (and setting `stale_after` explicitly or from `published_at + stale_after_days`) or retiring a published definition via `metric_retire` requires verified-human authority (`require_org_operator(..., OrgRole::OrgAdmin, &org)` — i.e., verified human `OrgOwner`, `OrgAdmin`, or hub `Operator` in `default`, matching `#3118` and `kg_ontology_publish`). Agents and unverified callers are refused. Publication appends an immutable version row in `metric_definitions` and a hash-chained `agent.computation.definition_published` ledger event to the definition's own `org_id` ledger partition with strictly typed egress-safe fields (allow-listed in `CHANNEL_RULES` in `#3123` Slice 3):
   - `org_id` (`Label`), `semantic_model` (`Label`), `semantic_model_version` (`Id`), `metric` (`Label`), `computation_sha256` (`Hex`), `runtime` (`Enum(&["sqlite"])`), `previous_version` (`Id`, nullable), `stale_after` (`Timestamp`, nullable), `published_by_kind` (`Enum(&["user", "agent", "node", "system"])`), `published_by_id` (`Id`), `published_at` (`Timestamp`), and ledger-stamped `actor` (`Actor`).
4. **Attester refuses drafts (pinned superseded/retired remain verifiable):** `SqliteAttester` refuses to attest any computation whose resolved definition is in `draft`, emitting `agent.computation.failed` with `mismatch_code = "definition_not_found"`. Historical receipts pinned to `superseded` or `retired` definitions remain verifiable at their recorded `semantic_model_version` (still enforcing `stale_after`), and read/verify responses surface `definition_lifecycle` alongside the verdict.

## 8. Implementation Slices, Profile Placement, and Acceptance Criteria

### Slices

| Slice | Scope | Tier | Depends On |
|---|---|---|---|
| **Slice 0** (this doc) | `docs/attested-computations.md` design note fixing OKF §10 mapping, receipt/verdict schemas, SQLite tx semantics, `ua-store` SQL boundary, deterministic `ComputationAttester` ABI, offline bundle verification, display gates, and import rules. | Green (docs-only) | `#3123` Slice 0 |
| **Slice 1** | `ua-store` storage & query primitives (`computation.v1` + `organization.v1.computation` `tenant_part`, `computation_receipts` with per-receipt 128-bit `result_salt`, watermark reads for `tool_calls.id` and unrestricted `event_log.seq`, scoped execution helpers), `agent.computation.{executed,verified,failed}` egress rules in `export_schema.rs` (`FieldType::Watermark`) + `has_ownership_arm()` entry for `agent.computation.` in `crates/ua-store/src/evidence_bundle/mod.rs`, `ComputationAttester` trait + `SqliteAttester` (zero LLM) in `ua-tools`, `computation_execute` / `computation_verify` / `computation_get` / `computation_list` tools via `Registry::call`, `profiles.json` registration, and `event_log_reader_guard.rs` / `org_guard.rs` entries. | Red (schema + `profiles.json` + egress schema) | `#3123` Slice 1 |
| **Slice 2** | Add `"computation"` to `EVIDENCE_REF_KINDS` (`crates/ua-memory/src/note.rs`), `context_pack` attestation gating (`unattested_computations`, stale flagging, hook-mode fencing), and Control Center attestation badges / failure refusal banners across metric-backed UI cards. | Green | Slice 1 + `#3123` Slice 2 |
| **Slice 3a** *(done)* | `StoreDefinitionResolver` wiring `SqliteAttester`, `computation_{execute,verify,get,list}`, and `context_pack` onto `#3123` Slice 3's immutable `metric_definitions` table (published/superseded/retired verifiable with `definition_lifecycle` surfaced beside verdicts; drafts refused), custom `tool_calls` watermark replay, strict exact-key `ReceiptScopeSpec` parser separating `cost_operator` / `own_principal` from `tool_calls` unrestrictedness with dataset cross-checks, TOCTOU-free `metric_scope_on_conn` in Path B, and attested `cost_events` execution (`created_at_snapshot`, `watermark = null`, same-transaction verification at execute time). | Red (receipt access rules) | Slice 1 + `#3123` Slice 3 |
| **Slice 3b** *(done)* | Evidence bundle integration (`computations/definitions.json`, `ua.evidence.bundle.v3` lockstep updates in `ua-store/src/evidence_bundle/{mod,export,verify}.rs`, `crates/ua-verify/src/{model,verify,handoff}.rs`, and `spec/evidence/SPEC.md`, `is_evidence_channel`, `BundleVerdict.computations` + `computations_detail`). | Red (bundle format) | Slice 3a |

### Concrete `crates/ua-core/src/profiles.json` Placement (Red Tier in Slice 1 & Slice 3)

All tools run strictly through `Registry::call` with `#[serde(deny_unknown_fields)]` and preserve the `Developer ⊇ Reviewer` profile ladder:

| Tool | Kind | `RESEARCH_ALLOWED_TOOLS` | `OPERATOR_ALLOWED_TOOLS` | `DEVELOPER_DENIED_TOOLS` | `REVIEWER_DENIED_TOOLS` | Restricted Allow-Lists (`PUBLIC`, `REMOTE_*`, `ACP_SESSION`) |
|---|---|---|---|---|---|---|
| `computation_list` (Slice 1) | Read-only | **Include** | **Include** | Omit (allowed) | Omit (allowed) | Omit |
| `computation_get` (Slice 1) | Read-only | **Include** | **Include** | Omit (allowed) | Omit (allowed) | Omit |
| `computation_execute` (Slice 1) | Ledger write | Omit | **Include** | Omit (allowed) | **Deny** | Omit |
| `computation_verify` (Slice 1) | Ledger write | Omit | **Include** | Omit (allowed) | **Deny** | Omit |
| `metric_propose` (`#3123` S3) | Draft write | Omit | **Include** | Omit (allowed) | **Deny** | Omit |
| `metric_import` (`#3123` S3) | Draft write | Omit | **Include** | Omit (allowed) | **Deny** | Omit |
| `metric_publish` (`#3123` S3) | Human publish gate | Omit | **Include** | Omit (handler enforces verified human `OrgAdmin`) | **Deny** | Omit |
| `metric_retire` (`#3123` S3) | Human retire gate | Omit | **Include** | Omit (handler enforces verified human `OrgAdmin`) | **Deny** | Omit |

Note: Just like `memory_tier_set`, `metric_publish` and `metric_retire` stay out of `DEVELOPER_DENIED_TOOLS` because signed-in Control Center human sessions default to `Profile::Developer` (`crates/ua-core/src/profiles.rs`, task `#2936`) and because the `Developer ⊇ Reviewer` ladder must hold; their handlers enforce `require_org_operator(..., OrgRole::OrgAdmin, &org)` (verified human `OrgOwner` / `OrgAdmin`, or hub `Operator` in `default`) and refuse every agent caller. Editing `crates/ua-core/src/profiles.json` is red-tier and requires explicit maintainer approval when Slice 1 and `#3123` Slice 3 open.

### Test Acceptance Criteria

Every slice exercises tools through `builtin_registry().call(..)` in `crates/ua-tools/tests/` plus store/bundle/verifier tests in `crates/ua-store/tests/` and `crates/ua-verify/`:

1. **Rewritten query fails (`sql_mismatch`):** Mutating `compiled_sql` (e.g. changing a filter, dropping `page = 0`, or altering an aggregate expression) with a matching altered receipt digest causes `SqliteAttester` to emit `agent.computation.failed` with `mismatch_code = "sql_mismatch"` (and mutating stored `compiled_sql` without matching the ledger event's `compiled_sql_sha256` fails with `"tampered_receipt"`).
2. **Swapped computation fails (`definition_not_found` / `tampered_receipt`):** Pointing a receipt at an unknown `semantic_model_version` or a `draft` definition fails closed with `mismatch_code = "definition_not_found"`; pointing a receipt at a published definition whose canonical AST hash disagrees with `receipt.computation_sha256` fails with `mismatch_code = "tampered_receipt"`.
3. **Unlisted dimension fails (`dimension_not_allowed`):** Supplying a dimension or filter outside the metric's `dimensions` allow-list is refused at `computation_execute` and, if injected into a stored receipt row, fails attestation with `mismatch_code = "dimension_not_allowed"`.
4. **Tampered result, peer-restricted oracle, or cross-org scope fails (`result_mismatch` / `scope_violation` / `tampered_receipt`):** Altering stored `result_json` or `params_canonical` fails with `tampered_receipt`; re-execution divergence fails with `result_mismatch`; forging a wider `scope_mode`, crossing `org_id`, or having a peer restricted caller (`builder-2`) call `computation_verify` / `computation_get` on `builder-1`'s restricted (`own_calls` / `own_principal`) receipt fails with `scope_violation` (or hides the receipt on reads).
5. **Watermark replay determinism & restricted `event_log` visibility boundary:** On `tool_calls` (`tool_calls.id`) and unrestricted `event_log` (`event_log.seq`, `scope_mode = "all"`), inserting new rows after `computation_execute` commits does **not** break deferred `computation_verify`: re-execution pinned to `watermark = { table, max_id_or_seq }` reproduces the exact salted `result_commitment` and emits `agent.computation.verified`. For restricted `event_log` reads (`own_calls` / `note_reader`), `computation_execute` leaves `watermark = null` and verifies inline inside the single `BEGIN IMMEDIATE` transaction; a test mutating visibility joins (e.g. reassigning a message or session between execute and a deferred live verify) confirms the inline verdict stays valid while deferred live re-execution makes no false watermark-replay promise (`result_mismatch`). Salted `result_commitment` tests also confirm two identical counts produce distinct exported commitments (not brute-forceable from the bundle) while `metric_query`'s unsalted `result_digest` remains deterministic across identical queries.
6. **Stale definition fails (`stale_definition`) & read gates hold:** A definition past `stale_after` (explicit or `published_at + stale_after_days`) emits `stale_definition` on attestation; `context_pack` refuses `failed` and `pending` computations into `unattested_computations` and flags `stale` computations inside the untrusted fence; Control Center refuses to display a `failed` computation as a headline value.
7. **Draft-until-published import:** Importing an OKF §10 concept that claims `status: stable` and `verified: [{ by: human:x, at: ... }]` in front matter via `metric_import` stores it as `draft`; agent calls to `metric_publish` are refused; verified-human publication succeeds, emits `agent.computation.definition_published`, and enables attestation.
8. **Offline bundle verification & `v3` compatibility:** Exporting a `hub` and an `org` bundle with `ua evidence export`, signing offline with `ua evidence sign --bundle`, and running `ua evidence verify --bundle` (with zero SQLite DB open) and standalone `ua-verify` returns exit code `0` with `computations.status = "verified"` and populated `computations_detail`; tampering with receipt-to-verdict hashes, `causal_parent_id`, `org_id`, redacted in-window receipt stubs, definition snapshot hashes, or ordering fails with exit code `1`; an authentic `agent.computation.failed` verdict keeps exit code `0` (never exit `2`) and surfaces its `mismatch_code` in `computations_detail`; existing `v1` and `v2` fixtures continue to verify unchanged.
9. **Zero LLM in attester path:** Static dependency and runtime tests confirm `ua_tools::computation::attester` (and `SqliteAttester`) takes no `Extractor`, HTTP client, `ua-ingress` client, or model handle and executes purely against `&dyn ComputationStore` + `&dyn DefinitionResolver` with zero network I/O.
10. **Guard tests pass:** `every_hub_channel_is_classified_for_egress`, `has_ownership_arm` coverage, `sql_guard`, `event_log_reader_guard`, `org_guard`, `actor_key_guard`, and `profiles.json` registration parity tests all pass.
