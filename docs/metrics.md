# Declarative Metric Definitions (`#3123`)

> **Status:** Slices 1–3 implemented (`ua_hub_operations`, `ua_hub_cost`, and org-governed `metric_definitions` lifecycle).
> **Related:** [knowledge-graph.md](knowledge-graph.md) (Apache Ossie `0.1.1` adapter & OKF v0.3 bundle export), [evidence-export.md](evidence-export.md) (offline ledger verification), [cost-ledger.md](cost-ledger.md) (`cost_rollup`), [software-factory.md](software-factory.md) (scorecards), and task `#3158` (attested computations, built on this registry).

## 1. Problem and Goal

Operational numbers in `ua-rust` today are computed by bespoke SQL queries scattered across handlers:

- `metrics_snapshot`, `perf_summary`, `delegation_stats`, and `check_anomalies` in `crates/ua-tools/src/families/observability.rs` (dispatched via `observability_manage`)
- `rollup` in `crates/ua-cost/src/rollup.rs` backing `cost_rollup` in `crates/ua-tools/src/families/cost.rs` (and consumed by `/ui/app/costs` and `GET /api/costs`)
- Control Center summary pages (`crates/ua-server/src/ui/`) and CLI reports (`ua usage`, `ua doctor`)

When the UI, `ua doctor`, and an agent each compute "error rate", "approval queue age", or "cycle time" with separate queries — or worse, when an agent aggregates rows in prose — definitions drift, hidden-row scoping must be re-implemented per call site, and past numbers cannot be reproduced or audited.

**Goal:** One governed, versioned declarative metric definition compiles deterministically to SQLite SQL over `ua`'s own hub database. UI, CLI, `doctor`, and agents all call the same registry through `Registry::call` and receive the same number for a given `as_of`, together with the compiled SQL and definition content hash as machine-readable evidence. **An agent asks for a registered metric and allow-listed dimensions; it never writes its own aggregate SQL.**

## 2. Borrowed Model vs. Rejected Runtimes

This design borrows the **model shape** from dbt MetricFlow (`dbt-labs/metricflow`, Apache 2.0 from `0.209.0`) and aligns the **definition/interchange schema** with Apache Ossie `0.1.1` and Open Knowledge Format (OKF) v0.3 `usecases/ossie`, without adopting any external runtime:

| Adopted | Rejected (Out of Scope) |
|---|---|
| MetricFlow model shape: datasets/entities, typed dimensions (categorical + time grain), measures, `simple` and `ratio` metrics, deterministic SQL compilation, `explain`-only compilation without execution | Embedding MetricFlow, Python `dbt-metricflow`, the internal `mf-ipc` sidecar binary, dbt project parsing, or proprietary Semantic Layer APIs |
| Apache Ossie `0.1.1` YAML (`datasets`, `fields`, `metrics`, `relationships`, `ai_context`) as the portable definition / lossless export format (`ossie/0.1.1`, matching `crates/ua-graph/src/interchange.rs`) | Using Ossie as `ua`'s storage model, executing arbitrary external warehouse SQL, or shipping BI-tool connectors |
| OKF v0.3 `usecases/ossie` keys (`semantic_model`, `semantic_model_version` SHA-256 content hash, per-metric `dimensions` allow-list, `default_time_dimension`) | Letting agents supply free-form SQL expressions, ad-hoc joins, or unverified warehouse queries |

If a tenant ever exposes external data-warehouse analytics (Snowflake, BigQuery, Databricks, dbt Semantic Layer), that belongs behind an external MCP server (`mcp_gateway`), never inside this registry.

## 3. Confirmed First-Wave Consumers

Do not build a registry nothing reads. Slice 1 ships only metrics backed by confirmed hub consumers:

| Metric name | Type | Source dataset | Existing consumer(s) | Scope rule |
|---|---|---|---|---|
| `tasks_by_status` | `simple` (`COUNT`) | `tasks` | `metrics_snapshot`, `/ui/work` | `org_id = ?` |
| `done_task_cycle_days` | `simple` (`AVG`) | `tasks` | `metrics_snapshot` | `org_id = ?` |
| `tool_call_count` | `simple` (`COUNT`) | `tool_calls` | `metrics_snapshot`, `perf_summary` | `org_id = ?` + `EventReader` `CALL_SCOPE` |
| `tool_call_error_rate` | `ratio` (`errors / calls`) | `tool_calls` | `metrics_snapshot`, `perf_summary` | `org_id = ?` + `EventReader` `CALL_SCOPE` |
| `delegation_completion_rate` | `ratio` (`completed / terminal`) | `delegations` | `delegation_stats` | `org_id = ?` |
| `approval_queue_pending` | `simple` (`COUNT`) | `approvals` | `check_anomalies`, `/ui/inbox` | `org_id = ?` |

**Cost metric (`cost_spend_microusd`, Slice 3):** Ships in its own built-in semantic model `ua_hub_cost` (keeping `ua_hub_operations`'s `semantic_model_version` unchanged for existing attested receipts). It computes run-effective sticky-API spend over `cost_events` (`SUM(CASE WHEN EXISTS (SELECT 1 FROM cost_events r WHERE r.org_id = cost_events.org_id AND r.principal_kind = cost_events.principal_kind AND r.principal_id = cost_events.principal_id AND r.run_id = cost_events.run_id AND r.billing = 'api' AND r.recorded_at <= ?) OR (cost_events.run_id IS NULL AND cost_events.billing = 'api') THEN cost_microusd ELSE 0 END)`), matching `cost_rollup`'s `priced_microusd` across `api`, `subscription`, `local`, and mixed-billing runs, with `point_in_time = "created_at_snapshot"` (no watermark column mutation on append-only `cost_events`) and the same operator / own-principal visibility fence as `cost_rollup`. Attested `computation_execute`, `computation_verify`, `computation_get`, `computation_list`, and `context_pack` support `cost_events` metrics under strict `ReceiptScopeSpec` separation (`cost_operator` for `"all"`, `cost_operator || own_principal == bound` for `"own_principal"`, `#3158` Slice 3a).

Cumulative and multi-hop derived metrics are also deferred until a concrete consumer requires them.

## 4. Definition Format (Ossie `0.1.1` + OKF Stage-1/Stage-2 Keys)

Built-in definitions live in-repo as Ossie `0.1.1` YAML (`ossie/0.1.1`) compiled and validated at startup. Every definition bundle has a canonical content hash (`semantic_model_version = "sha256:<hex>"`) computed over canonicalized JSON (sorted keys, UTF-8, no trailing whitespace) matching `crates/ua-graph/src/interchange.rs`.

### Example Definition

```yaml
version: "0.1.1"
adapter: "ossie/0.1.1"
semantic_model:
  - name: "ua_hub_operations"
    description: "Core governed operational metrics over hub SQLite tables."
    datasets:
      - name: "tool_calls"
        source: "ua_hub.tool_calls"
        primary_key: ["id"]
        fields:
          - name: "id"
            expression:
              dialects: [{ dialect: "ANSI_SQL", expression: "id" }]
          - name: "tool"
            dimension: { is_time: false }
            expression:
              dialects: [{ dialect: "ANSI_SQL", expression: "tool" }]
          - name: "caller"
            dimension: { is_time: false }
            expression:
              dialects: [{ dialect: "ANSI_SQL", expression: "caller" }]
          - name: "outcome"
            dimension: { is_time: false }
            expression:
              dialects: [{ dialect: "ANSI_SQL", expression: "outcome" }]
          - name: "started_at"
            dimension: { is_time: true }
            expression:
              dialects: [{ dialect: "ANSI_SQL", expression: "started_at" }]
    metrics:
      - name: "tool_call_error_rate"
        description: "Fraction of non-paginated governed tool calls whose outcome is not 'ok'."
        # Generated on Ossie export from the structured UA_METRICS AST below;
        # never parsed or interpolated by ua's SQL compiler.
        expression:
          dialects:
            - dialect: "SQLITE"
              expression: "CAST(COALESCE(SUM(CASE WHEN outcome != 'ok' THEN 1 ELSE 0 END), 0) AS REAL) / NULLIF(COUNT(*), 0)"
        custom_extensions:
          - vendor_name: "UA_METRICS"
            data: |
              {
                "metric_type": "ratio",
                "dataset": "tool_calls",
                "owner": "platform",
                "dimensions": ["tool", "caller", "outcome", "started_at"],
                "default_time_dimension": "started_at",
                "allowed_grains": ["hour", "day", "week", "month"],
                "numerator": { "agg": "sum", "case_ne": ["outcome", "ok"] },
                "denominator": { "agg": "count" },
                "stale_after_days": 90
              }
```

### Compiler Safety Rules (No Raw SQL From Definitions or Callers)

The structured AST (`UA_METRICS` / Rust dataset & measure structs) is the **single source of truth**. Even though Ossie exports include `expression.dialects` for external consumers (dbt, Snowflake, Power BI), **`ua`'s Rust compiler never parses or interpolates `expression.dialects` strings**:

- On export (`ossie_yaml` / `ossie_json`), `expression.dialects` is **generated deterministically** from the structured AST so exported SQL cannot drift from compiled SQL.
- On load/validation, definitions missing a valid structured AST (or whose optional `expression.dialects` contradicts the generated AST when strict validation is enabled) are rejected at startup.

1. **Closed dataset catalog:** Only registered hub tables (`tasks`, `tool_calls`, `approvals`, `delegations`, `dispatch_runs`, `cost_events`, `event_log`) with typed column catalogs in Rust can be compiled. Unknown table or column names fail validation at load time.
2. **Structured measure AST:**
   - `simple`: `{ agg: count | count_distinct | sum | avg | min | max, column?, filter? }`
   - `ratio`: `{ numerator: SimpleMeasure, denominator: SimpleMeasure }` compiled as `CAST(<num> AS REAL) / NULLIF(<den>, 0)` (returning `NULL` when denominator is 0, never divide-by-zero). Both numerator and denominator always evaluate over the **same** fenced base relation (shared `WHERE` clause carrying org, dataset, reader, and caller filters), so neither side can ever escape a fence or observe a wider row set.
3. **Structured filter AST:** Optional definition `base_filters` accept `{ column, op: eq | in | gte | lt | is_null, operand }` over any catalog column on the dataset (for metric-specific predicates beyond the mandatory dataset fences in §5). Caller `filters` accept `{ dimension, op: eq | in | gte | lt | is_null, operand }`, where every `dimension` must appear in the metric's `dimensions` allow-list (`operand` rather than `value` keeps `approval_contract.rs`'s secret-name scanner strict). Every filter operand is bound strictly as a SQLite parameter (`?1`, `?2`, ...).
4. **Canonical time bucketing:** `time_grain` (`hour`, `day`, `week`, `month`) requires `default_time_dimension` to appear in the metric's `dimensions` allow-list, operates strictly in UTC with Monday ISO week starts via fixed `strftime(...)` / `date(..., 'weekday 0', '-6 days')` templates over ISO-8601 UTC text columns, and emits the time bucket in `SELECT`, `GROUP BY`, and `ORDER BY`.
5. **Deterministic ordering and `LIMIT`:** Every grouped query emits a deterministic `ORDER BY` over the requested dimensions (and time bucket when `time_grain` is set) before `LIMIT`, fetching `limit + 1` rows so `truncated: true` unambiguously signals a partial group set. A no-dimension scalar metric always returns **exactly one row**, and `limit` must never truncate or alter it.

## 5. Tenant Fence, Row Visibility, and `as_of` Determinism

### Mandatory Scope Injection Inside Compiled SQL

Hidden rows must never leak through counts, sums, or averages, so **every dataset-level and reader-level fence is injected unconditionally into the compiled `WHERE` clause** by the Rust dataset catalog before aggregation (never optional in YAML and never post-filtered in Rust):

- **Organization fence:** Every dataset query binds `org_id = ?` to `ctx.caller.org_id`. Cross-organization queries are impossible by construction.
- **Dataset & restricted-reader fences:**
  - `tool_calls`: unconditionally injects **both** `page = 0` (excluding `page = 1` rows written inside page compositions whose successful siblings are unrecorded, matching `metrics_snapshot` and `perf_summary`) **and** `EventReader`'s `CALL_SCOPE` predicate (`(org_id = ? AND (? OR caller = ?))`) bound via `EventReader::call_bindings()` so restricted callers aggregate only their own calls (`scope_mode = "own_calls"` vs `"all"`).
  - `event_log`: unconditionally injects `VISIBLE_EVENT` bound strictly with `EventReader::bindings()` (preserving its `active_message_index` liveness joins, handoff/session ownership checks, org isolation, and restricted-channel hiding) and obeys the same contract enforced by `crates/ua-core/tests/it/event_log_reader_guard.rs`.
  - `cost_events` (Slice 3): unconditionally injects the exact organization + `(principal_kind, principal_id)` / operator visibility fence used by `cost_rollup` (`ua_org::authz::holds_org_operator`; non-operators aggregate only rows matching their own `(principal_kind, principal_id)`).
  - Any future dataset over `memory` or `graph_nodes` must inject `ReadScope` / `VisibilityScope` inside the compiled SQL.

### `as_of` Reproducibility

- Every `metric_query` resolves an explicit `as_of` timestamp (caller-supplied RFC 3339 UTC, or `ctx.hub.cfg().clock.now()` when omitted), and formats both `since` and `as_of` to canonical storage-form UTC via `ua_core::time::format_ts` before binding so lexicographic SQLite text comparisons stay exact.
- The compiler appends `<time_col> <= ?` (bound to `as_of`) to the `WHERE` clause so the query never observes rows timestamped after `as_of`, and executes inside a single SQLite read transaction (`hub.db().read_async(...)`).
- **Deterministic compilation:** The same `(metric, semantic_model_version, dimensions, filters, time_grain, since, as_of, caller_scope)` always compiles to byte-identical SQL and bound parameter structure.
- **Execution reproducibility boundary:** Over the same database state (snapshot/transaction), execution produces identical numeric results. Across separate runs on a live hub, concurrent inserts with timestamps `<= as_of` (e.g., in-flight writes or backfilled `cost_events`), in-flight `tool_calls` reservations (`outcome = 'running'` updated or deleted by `record_call`), and retention pruning (`prune_retained` deleting old `tool_calls`) can still change results on append-mostly tables (`tool_calls`, `event_log`, `cost_events`). Strict cross-run replay in `#3158` therefore pins an explicit monotonic integer watermark (`tool_calls.id` only when no `'running'` row exists in the org at or below the watermark, or `event_log.seq` for `scope_mode = "all"` only — never SQLite's implicit `cost_events.rowid`, which `VACUUM` / `VACUUM INTO` backups can renumber; the `cost_events` watermark is deferred until Slice 3 adds an explicit monotonic column), falls back to an inline `created_at_snapshot` transaction when `'running'` rows are in flight, and requires a frozen backup/export snapshot for verification past the `tool_calls` retention window.
- **Mutable-state datasets:** For mutable tables (`tasks`, `approvals`, `delegations`), Slice 1 reads the current table bounded by `created_at <= as_of`; `metric_list` advertises this explicitly per dataset (`point_in_time: "append_only" | "created_at_snapshot"`), leaving ledger-backed historical state replay for a future slice if needed.

## 6. Governed Tool Contract (`metric_list` and `metric_query`)

Both tools are read-only, execute on `hub.db().read_async(...)`, and go through `Registry::call`.

### `metric_list`

Lists published metrics visible to `ctx.caller.org_id`.

- **Inputs:** `{ dataset?: string, format?: "summary" | "ossie_yaml" | "ossie_json", include_drafts?: bool, include_retired?: bool }`
- **Output (`summary`):**
  - `semantic_model`: primary built-in model name (`"ua_hub_operations"`)
  - `semantic_model_version`: `"sha256:<hex>"` (unchanged for `ua_hub_operations`)
  - `cost_semantic_model`: `"ua_hub_cost"` and `cost_semantic_model_version`: `"sha256:<hex>"`
  - `metrics[]`: `{ name, metric_type, dataset, description, owner, version, semantic_model, semantic_model_version, dimensions, default_time_dimension, allowed_grains, point_in_time, stale_after, lifecycle }` (plus `id` and `version_num` for org-governed definitions)
- **Output (`ossie_yaml` / `ossie_json`):** Lossless Apache Ossie `0.1.1` export matching `kg_export`'s `ossie/0.1.1` adapter conventions (`render_yaml`).

### `metric_query`

Compiles and optionally executes one registered metric.

- **Inputs** (`#[serde(deny_unknown_fields)]`):
  - `metric`: required metric name
  - `semantic_model_version`: optional `"sha256:<hex>"` — **OKF stage-1 guard**: if provided and unequal to the resolved published model hash, **refuse with `metric_version_mismatch`** (do not compute)
  - `dimensions`: optional `Vec<String>` — **OKF stage-2 guard**: every entry must be in the metric's `dimensions` allow-list; unlisted dimensions **refuse up front with `dimension_not_allowed`**
  - `time_grain`: optional `"hour" | "day" | "week" | "month"` (requires `default_time_dimension` in the metric's `dimensions` allow-list; UTC with Monday ISO week start; emitted in `SELECT`, `GROUP BY`, and `ORDER BY`)
  - `filters`: optional `Vec<{ dimension, op, operand? }>` (each `dimension` must be in the allow-list)
  - `since`: optional RFC 3339 UTC lower bound on `default_time_dimension` (canonicalized via `ua_core::time::format_ts`)
  - `as_of`: optional RFC 3339 UTC upper bound (defaults to hub clock `now()`, canonicalized via `ua_core::time::format_ts`)
  - `explain`: optional `bool` (default `false`); when `true`, compiles SQL and returns `{ metric, semantic_model, semantic_model_version, compiled_sql, bound_param_count, scope_mode }` without executing
  - `limit`: optional `usize` (default `100`, clamped to `1..=1000`; applies only to grouped queries after deterministic `ORDER BY`, never altering a no-dimension scalar single-row result)
- **Output (`explain = false`):**
  - `metric`, `semantic_model`, `semantic_model_version`, `as_of`, `scope_mode`
  - `compiled_sql`: exact deterministic SQLite SQL string executed (with positional `?` placeholders, never raw secret values)
  - `params_digest`: `"sha256:<hex>"` over canonical JSON of the resolved typed bound parameter sequence (logical query inputs + resolved `as_of` + injected scope bindings `{ org_id, scope_mode, principal_or_caller? }`, never secret values)
  - `result_digest`: `"sha256:<hex>"` over canonical JSON of `rows`
  - `rows[]`: array of `{ dimensions: { ... }, value: number | null, numerator?: number, denominator?: number }`
  - `truncated`: `bool`
  - `stale`: `bool` (true when definition's `stale_after` has passed)

### Organization-Governed Lifecycle Tools (`metric_propose`, `metric_import`, `metric_publish`, `metric_retire` — Slice 3)

Organization-governed custom metrics live in the tenant-scoped `metric_definitions` table (`metrics.v1` + `organization.v1.metrics`) with immutable published history (SQLite triggers block deletes and any update to published rows other than `published -> superseded | retired`):

- **`metric_propose`:** Validates a structured `CustomMetricSpec` against the closed hub dataset/column catalog (refusing built-in name shadowing, reserved model names `ua_hub_operations` / `ua_hub_cost`, and raw SQL) and inserts a `draft` revision (`version_num = MAX + 1`).
- **`metric_import`:** Parses Apache Ossie `0.1.1` YAML/JSON (`ossie_yaml`, `ossie_json`) or OKF stage-2 Markdown frontmatter (`okf_markdown`), refuses non-`sqlite` runtimes (`unsupported_runtime`) and raw-SQL-only definitions (`raw_sql_not_allowed`), strips/ignores untrusted `status: stable`/`published` and `verified:` claims, and always inserts `lifecycle = "draft"`.
- **`metric_publish`:** Enforces `ua_org::authz::require_org_operator(..., OrgRole::OrgAdmin, &org)` inside the write transaction (verified human `OrgAdmin`, `OrgOwner`, or default-org `Operator`; agents and unverified callers are refused), atomically supersedes any prior published revision of `(org_id, name)`, computes `stale_after` (`published_at + stale_after_days` if omitted), and appends `agent.computation.definition_published` to the org's ledger partition.
- **`metric_retire`:** Same `OrgAdmin` verified-human gate; transitions `published -> retired`, appends `agent.computation.definition_retired` to the org's ledger partition naming the retiring actor, and keeps the historical `semantic_model_version` immutable and queryable/explainable when explicitly pinned.

### Profile Access (Red Tier in Slice 1 & Slice 3)

`metric_list` and `metric_query` are read-only tools registered in `crates/ua-core/src/profiles.json` with the same allow/deny placement as `cost_rollup` and `kg_export`:

- **Explicitly added to:** `RESEARCH_ALLOWED_TOOLS` (`research`) and `OPERATOR_ALLOWED_TOOLS` (`operator`).
- **Not added to deny lists:** `DEVELOPER_DENIED_TOOLS` (`developer`) and `REVIEWER_DENIED_TOOLS` (`reviewer`), so `coordinator`, `lead`, `developer`, and `reviewer` profiles retain access through the existing default-allow rules.
- **Omitted from restricted allow-lists:** `PUBLIC_ALLOWED_TOOLS` (`public`), `REMOTE_ASSISTANT_ALLOWED_TOOLS` (`remote-assistant`), `REMOTE_VAULT_CURATOR_ALLOWED_TOOLS` (`remote-vault-curator`), and `ACP_SESSION_ALLOWED_TOOLS` (`acp-session`).

`metric_propose`, `metric_import`, `metric_publish`, and `metric_retire` are write tools added to `OPERATOR_ALLOWED_TOOLS` and `REVIEWER_DENIED_TOOLS`, omitted from `DEVELOPER_DENIED_TOOLS` (so signed-in Control Center human sessions retain access and `Developer ⊇ Reviewer` holds; `metric_publish` and `metric_retire` enforce `require_org_operator(..., OrgRole::OrgAdmin, &org)` in their handlers) and omitted from `RESEARCH_ALLOWED_TOOLS` and all restricted allow-lists (`PUBLIC`, `REMOTE_*`, `ACP_SESSION`).

## 7. Boundary With Attested Computations (`#3158`)

Task `#3158` builds directly on `#3123` without modifying the compiler:

1. **`#3123` provides:** versioned Ossie `0.1.1` definitions, `semantic_model_version` SHA-256 lookup/resolution (against built-in definitions in Slice 1 and immutable `metric_definitions` version history in Slice 3; unknown versions fail closed with `metric_version_not_found`), deterministic `compiled_sql`, `params_digest` over the resolved typed bound parameter sequence, and `result_digest`.
2. **`#3158` adds:**
   - Ledger receipt emission (`agent.computation.executed`) carrying `metric`, `semantic_model_version`, `params_digest`, `compiled_sql_sha256`, `result_commitment` (the per-receipt salted commitment, distinct from `metric_query`'s unsalted `result_digest`), `as_of`, and (for append-only strict replay) the dataset's monotonic watermark (`max_id` / `max_seq`).
   - Deterministic hub-side SQLite attester (zero LLM) that resolves the recorded `semantic_model_version`, re-compiles from the recorded definition + typed bound parameters, checks `compiled_sql_sha256` against the receipt, re-runs against the authoritative hub store/snapshot (bounded by watermark when present), and emits a linked verdict event included in evidence bundles for offline `ua evidence verify`.
   - `context_pack` / Control Center gating that flags or refuses values whose attestation failed or whose definition is past `stale_after`.

## 8. Implementation Slices & Acceptance Criteria

| Slice | Scope | Tier | Acceptance |
|---|---|---|---|
| **Slice 0** (this doc) | `docs/metrics.md` design note settling consumers, Ossie `0.1.1` + OKF stage-1/stage-2 format, scope injection, `as_of` semantics, and `#3158` boundary | Green (docs-only) | Design review PASS; unblocks Slice 1 and `#3158` design |
| **Slice 1** | Core compiler + built-in definitions for the 6 confirmed consumers + `metric_list` / `metric_query` MCP tools | Red (`profiles.json`, requires its own explicit approval) | Tests verify: identical `(definition, as_of)` yields byte-identical SQL and results; restricted-reader & cross-org rows cannot leak (including both sides of ratio metrics); unlisted dimension refused (`dimension_not_allowed`); version hash mismatch refused (`metric_version_mismatch`); deterministic `ORDER BY` + `truncated` on grouped queries and untouched single-row scalar queries; `time_grain` UTC Monday weeks; `explain: true` compiles without executing; `ossie_yaml` round-trips cleanly |
| **Slice 2** | Cut over `metrics_snapshot`, `perf_summary` totals, `delegation_stats` rates, and Control Center summary cards to call the same built-in definitions | Green | Existing `observability` and UI tests pass with identical numbers sourced from the registry |
| **Slice 3** | Optional org-governed `metric_definitions` table (draft -> verified-human published versioning, immutable history so old versions stay explainable) + OKF stage-2 concept import + `cost_spend_microusd` over a run-effective-billing `cost_events` projection | Red (schema + `profiles.json`) | Definition edit creates a new `semantic_model_version`; old version remains queryable/explainable; non-curator cannot publish; `cost_spend_microusd` passes parity test with `cost_rollup` (`priced_microusd`) across `api`, `subscription`, and `local` runs |
