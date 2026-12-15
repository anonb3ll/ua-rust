//! The cost ledger's schema parts (`docs/cost-ledger.md` §4).
//!
//! Both tables are born tenant-scoped (`org_id NOT NULL`); [`TENANT_PART`]
//! adds the generated `<table>_org_exists` / `<table>_org_immutable`
//! triggers and the no-move guards, as `memory.feedback.v1` does. `ua-tools`
//! registers both parts at the end of `schema_parts()`.

use ua_store::{Procedure, SchemaPart};

/// The name of [`SCHEMA`].
pub const SCHEMA_PART_NAME: &str = "cost.v1";

/// `cost.v1`: `cost_events` (one append-only, idempotency-keyed spend
/// record per report) and `budget_overrides` (operator-approved extra
/// headroom; written from slice S2).
///
/// As designed in §4.1 and §4.2, with three conventions of this repository:
/// - `IF NOT EXISTS` on every object, as every schema part here writes it;
/// - `budget_overrides.approval_id` is a foreign key to `approvals(id)`;
/// - `cost_events.session_id` (nullable) so a rollup can group by session
///   (approved in #3070).
///
/// Money is integer micro-USD. The `CHECK`s refuse a negative token count,
/// a negative cost, an `attempt` below 1, a value outside the known
/// sources and billings, and a non-positive override. Two triggers make
/// `cost_events` append-only (§4.3, §9): every `UPDATE` and `DELETE` aborts.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: SCHEMA_PART_NAME,
    sql: "
CREATE TABLE IF NOT EXISTS cost_events (
    id                 TEXT PRIMARY KEY,
    org_id             TEXT NOT NULL REFERENCES orgs(id),
    principal_kind     TEXT NOT NULL CHECK (principal_kind IN ('agent','node','user','system')),
    principal_id       TEXT NOT NULL,
    agent_label        TEXT NOT NULL,
    run_id             TEXT,
    task_id            INTEGER,
    session_id         TEXT,
    attempt            INTEGER NOT NULL DEFAULT 1 CHECK (attempt >= 1),
    idempotency_key    TEXT NOT NULL,
    source             TEXT NOT NULL
        CHECK (source IN ('executor_parsed','harness_reported','gateway_reported','manual_reconcile')),
    billing            TEXT NOT NULL CHECK (billing IN ('api','subscription','local','unknown')),
    provider           TEXT NOT NULL DEFAULT '',
    model              TEXT NOT NULL DEFAULT '',
    input_tokens       INTEGER NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens      INTEGER NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    cache_read_tokens  INTEGER NOT NULL DEFAULT 0 CHECK (cache_read_tokens >= 0),
    cache_write_tokens INTEGER NOT NULL DEFAULT 0 CHECK (cache_write_tokens >= 0),
    reasoning_tokens   INTEGER NOT NULL DEFAULT 0 CHECK (reasoning_tokens >= 0),
    cost_microusd      INTEGER CHECK (cost_microusd IS NULL OR cost_microusd >= 0),
    cost_complete      INTEGER NOT NULL DEFAULT 1 CHECK (cost_complete IN (0,1)),
    recorded_at        TEXT NOT NULL,
    ledger_ulid        TEXT NOT NULL,
    UNIQUE (org_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_cost_events_org_time
    ON cost_events (org_id, recorded_at);
CREATE INDEX IF NOT EXISTS idx_cost_events_org_principal_time
    ON cost_events (org_id, principal_id, recorded_at);
CREATE INDEX IF NOT EXISTS idx_cost_events_org_task_time
    ON cost_events (org_id, task_id, recorded_at)
    WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_cost_events_org_run
    ON cost_events (org_id, run_id)
    WHERE run_id IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS cost_events_append_only_update
BEFORE UPDATE ON cost_events
BEGIN SELECT RAISE(ABORT, 'cost_events is append-only: record a correcting event instead'); END;
CREATE TRIGGER IF NOT EXISTS cost_events_append_only_delete
BEFORE DELETE ON cost_events
BEGIN SELECT RAISE(ABORT, 'cost_events is append-only: record a correcting event instead'); END;

CREATE TABLE IF NOT EXISTS budget_overrides (
    id                 TEXT PRIMARY KEY,
    org_id             TEXT NOT NULL REFERENCES orgs(id),
    budget_name        TEXT NOT NULL,
    scope_kind         TEXT NOT NULL CHECK (scope_kind IN ('org','agent','task')),
    scope_id           TEXT NOT NULL,
    extra_microusd     INTEGER NOT NULL CHECK (extra_microusd > 0),
    reason             TEXT NOT NULL,
    approval_id        INTEGER NOT NULL REFERENCES approvals(id),
    granted_by_kind    TEXT NOT NULL,
    granted_by_id      TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    expires_at         TEXT NOT NULL CHECK (expires_at > created_at),
    revoked_at         TEXT,
    ledger_ulid        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_budget_overrides_active
    ON budget_overrides (org_id, budget_name, scope_kind, scope_id, expires_at)
    WHERE revoked_at IS NULL;
",
};

/// The name of [`TENANT_PART`].
pub const TENANT_PART_NAME: &str = "organization.v1.cost";

/// `organization.v1.cost`: the generated `cost_events_org_exists` /
/// `cost_events_org_immutable` and `budget_overrides_org_exists` /
/// `budget_overrides_org_immutable` triggers and the no-move guards. Both
/// tables already carry `org_id NOT NULL` from [`SCHEMA`].
pub const TENANT_PART: Procedure =
    ua_store::org::tenant_part(TENANT_PART_NAME, &["cost_events", "budget_overrides"]);
