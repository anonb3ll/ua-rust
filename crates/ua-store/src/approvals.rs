//! Approval-row marks and scoped reusable approval passes (`docs/approvals.md`
//! §2, task `#3185` Slice 1).
//!
//! Every SQL predicate over `approval_passes` keys on `(org_id, requester_kind,
//! requester_id)` — never on agent or person labels (`label_key_guard.rs`).

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ua_core::{CallerProvenance, ProvenanceSource, UaError, UaResult};

use crate::ledger::{self, EventInput};
use crate::{Procedure, SchemaPart, WriteTx};

tokio::task_local! {
    /// Client-asserted, strictly non-authoritative caller provenance scoped
    /// over the current async task (`docs/approvals.md` §3, `#3186` Slice 1).
    /// Captured onto `WriteTx` by `Db::write` / `Db::write_async` for recording
    /// on parked approvals and approval ledger events only; never read by
    /// authorization, pass matching, policy rules, or profile resolution.
    static CALLER_PROVENANCE: Option<CallerProvenance>;
}

/// Scope client-asserted caller provenance over `f` for audit/display recording
/// on approvals (`docs/approvals.md` §3, `#3186` Slice 1).
pub async fn with_caller_provenance<F: std::future::Future>(
    provenance: Option<CallerProvenance>,
    f: F,
) -> F::Output {
    CALLER_PROVENANCE.scope(provenance, f).await
}

/// Read the client-asserted caller provenance for the current async task, if any.
/// Restricted by static guard to approval recording and task-spawn forwarding only.
pub fn current_caller_provenance() -> Option<CallerProvenance> {
    CALLER_PROVENANCE.try_with(Clone::clone).ok().flatten()
}

/// `approvals.v7.caller_provenance`: client-asserted caller provenance columns
/// on `approvals` (`docs/approvals.md` §3.4, task `#3186` Slice 1). Strictly
/// nullable informational audit/display columns; no new triggers or indexes.
pub const CALLER_PROVENANCE_SCHEMA: SchemaPart = SchemaPart {
    name: "approvals.v7.caller_provenance",
    sql: "
ALTER TABLE approvals ADD COLUMN caller_provenance_source TEXT
    CHECK (caller_provenance_source IS NULL OR caller_provenance_source IN (
        'mcp_client_info','http_header','http_user_agent','cli','ui','slack','internal'
    ));
ALTER TABLE approvals ADD COLUMN caller_client_name TEXT;
ALTER TABLE approvals ADD COLUMN caller_client_version TEXT;
ALTER TABLE approvals ADD COLUMN caller_harness TEXT;
",
};

/// `approvals.v8.resolver_index`: org-scoped resolver lookup index for
/// `GET /api/platform/provenance-graph?query=by_human` (task `#3297` item 2).
/// Keeps `idx_approvals_org_status` intact and lets
/// [`approved_task_ids_for_resolver`] read one resolver's rows newest-first
/// without a temporary B-tree.
pub const RESOLVER_INDEX_SCHEMA: SchemaPart = SchemaPart {
    name: "approvals.v8.resolver_index",
    sql: "CREATE INDEX IF NOT EXISTS idx_approvals_org_resolver ON approvals(org_id, resolved_by, id);",
};

/// `approvals.v9.resolver_window_index`: org-scoped resolver + effective-time
/// partial expression index for windowed
/// `GET /api/platform/provenance-graph?query=by_human` (`since` / `until`,
/// task `#3297` follow-up). Keeps `idx_approvals_org_status` and
/// `idx_approvals_org_resolver` intact, scopes to accepted approvals
/// (`status IN ('approved', 'consumed')`), and lets
/// [`approved_task_ids_for_resolver`] range-seek directly into `[since, until]`
/// in reverse effective-timestamp order without scanning out-of-window rows or
/// building a temporary B-tree.
pub const RESOLVER_WINDOW_INDEX_SCHEMA: SchemaPart = SchemaPart {
    name: "approvals.v9.resolver_window_index",
    sql: "CREATE INDEX IF NOT EXISTS idx_approvals_org_resolver_window \
          ON approvals(org_id, resolved_by, COALESCE(resolved_at, updated_at, created_at), id) \
          WHERE status IN ('approved', 'consumed');",
};

/// `approvals.v10.oauth_grant_binding`: authoritative OAuth grant digest
/// columns on one-shot `approvals` rows (`#3425` Slice 2). Strictly additive
/// nullable columns with 64-char lowercase hex CHECK constraints and zero
/// backfill of legacy rows: OAuth callers fail closed on legacy `NULL` rows,
/// while non-OAuth callers match `NULL` rows only.
pub const OAUTH_GRANT_BINDING_SCHEMA: SchemaPart = SchemaPart {
    name: "approvals.v10.oauth_grant_binding",
    sql: "
ALTER TABLE approvals ADD COLUMN requested_by_oauth_grant_digest TEXT
    CHECK (requested_by_oauth_grant_digest IS NULL OR (length(requested_by_oauth_grant_digest) = 64 AND requested_by_oauth_grant_digest NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE approvals ADD COLUMN consumed_by_oauth_grant_digest TEXT
    CHECK (consumed_by_oauth_grant_digest IS NULL OR (length(consumed_by_oauth_grant_digest) = 64 AND consumed_by_oauth_grant_digest NOT GLOB '*[^0-9a-f]*'));
",
};

/// Filter client-asserted caller provenance through the evidence-bundle egress
/// scanner ([`crate::evidence_bundle::egress::find_forbidden_in_text`]) so
/// neither the `approvals` row nor any approval ledger event can carry a token
/// shape that would cause the exporter to withhold the row (`docs/approvals.md`
/// §3.2, `#3186` Slice 1). If `client_name` matches, the whole provenance is
/// dropped; `client_version` and `harness` drop individually.
pub fn sanitize_provenance_for_storage(provenance: &CallerProvenance) -> Option<CallerProvenance> {
    let clean = |s: &str| crate::evidence_bundle::egress::find_forbidden_in_text(s).is_none();
    if !clean(&provenance.client_name) {
        return None;
    }
    let client_version = provenance.client_version.as_deref().filter(|s| clean(s)).map(str::to_string);
    let harness = provenance.harness.as_deref().filter(|s| clean(s)).map(str::to_string);
    Some(CallerProvenance {
        source: provenance.source,
        client_name: provenance.client_name.clone(),
        client_version,
        harness,
    })
}

/// Record client-asserted provenance on a newly parked approval row in `org`.
/// Uses `caller_provenance_source IS NULL` so retries never overwrite an
/// already-recorded row, and runs [`sanitize_provenance_for_storage`] first so
/// the row and the ledger event always agree.
pub fn set_caller_provenance(
    tx: &mut WriteTx<'_>,
    org: &str,
    approval_id: i64,
    provenance: &CallerProvenance,
) -> UaResult<()> {
    let Some(provenance) = sanitize_provenance_for_storage(provenance) else {
        return Ok(());
    };
    tx.execute(
        "UPDATE approvals \
         SET caller_provenance_source = ?1, caller_client_name = ?2, \
             caller_client_version = ?3, caller_harness = ?4 \
         WHERE org_id = ?5 AND id = ?6 AND caller_provenance_source IS NULL",
        params![
            provenance.source.as_str(),
            &provenance.client_name,
            provenance.client_version.as_deref(),
            provenance.harness.as_deref(),
            org,
            approval_id,
        ],
    )?;
    Ok(())
}

/// Decode optional client-asserted provenance columns from an `approvals` row.
pub fn provenance_from_row(r: &Row<'_>) -> rusqlite::Result<Option<CallerProvenance>> {
    let source: Option<String> = r.get("caller_provenance_source")?;
    let client_name: Option<String> = r.get("caller_client_name")?;
    let Some((src_str, client_name)) = source.zip(client_name) else {
        return Ok(None);
    };
    let Some(source) = ProvenanceSource::parse(&src_str) else {
        return Ok(None);
    };
    if client_name.is_empty() {
        return Ok(None);
    }
    let client_version: Option<String> = r.get("caller_client_version")?;
    let harness: Option<String> = r.get("caller_harness")?;
    Ok(Some(CallerProvenance { source, client_name, client_version, harness }))
}

/// Attach optional normalized, egress-safe provenance fields onto an approval
/// ledger event payload (`agent.approval.{requested,consumed,refused}`). Uses
/// [`sanitize_provenance_for_storage`] so the event and the `approvals` row
/// always agree.
pub fn put_provenance_event_fields(event: &mut Value, provenance: Option<&CallerProvenance>) {
    let Some(p) = provenance.and_then(sanitize_provenance_for_storage) else {
        return;
    };
    let Some(obj) = event.as_object_mut() else {
        return;
    };
    obj.insert("provenance_source".into(), json!(p.source.as_str()));
    obj.insert("client_name".into(), json!(p.client_name));
    if let Some(ref v) = p.client_version {
        obj.insert("client_version".into(), json!(v));
    }
    if let Some(ref h) = p.harness {
        obj.insert("harness".into(), json!(h));
    }
}

/// `approvals.v6.reusable_passes`: server-verified `requested_session_anchor`
/// on `approvals` and tenant-scoped `approval_passes` table for optional
/// session-scoped reusable approval passes (`docs/approvals.md` §2.3, `#3185`).
pub const REUSABLE_PASSES_SCHEMA: SchemaPart = SchemaPart {
    name: "approvals.v6.reusable_passes",
    sql: "
ALTER TABLE approvals ADD COLUMN requested_session_anchor TEXT;
ALTER TABLE approvals ADD COLUMN requested_reusable_eligible INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS approval_passes (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id             TEXT NOT NULL REFERENCES orgs(id),
    source_approval_id INTEGER NOT NULL,
    tool               TEXT NOT NULL,
    requester_kind     TEXT NOT NULL CHECK (requester_kind IN ('agent','user','node')),
    requester_id       TEXT NOT NULL,
    requester_label    TEXT NOT NULL,
    scope_kind         TEXT NOT NULL CHECK (scope_kind IN ('session','repo','session_and_repo')),
    scope_session_key  TEXT,
    scope_repo         TEXT,
    status             TEXT NOT NULL DEFAULT 'active'
                       CHECK (status IN ('active','revoked','expired')),
    use_count          INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
    max_uses           INTEGER NOT NULL CHECK (max_uses >= 1),
    created_at         TEXT NOT NULL,
    expires_at         TEXT NOT NULL,
    approved_by        TEXT NOT NULL,
    approved_by_kind   TEXT,
    approved_by_id     TEXT,
    approved_transport TEXT NOT NULL,
    revoked_by         TEXT,
    revoked_by_kind    TEXT,
    revoked_by_id      TEXT,
    revoked_at         TEXT,
    reason             TEXT
);

CREATE TRIGGER IF NOT EXISTS approval_passes_same_org_approval
BEFORE INSERT ON approval_passes
WHEN NOT EXISTS (
    SELECT 1 FROM approvals WHERE id = NEW.source_approval_id AND org_id = NEW.org_id
)
BEGIN
    SELECT RAISE(ABORT, 'source_approval_id must belong to the same organization');
END;

CREATE INDEX IF NOT EXISTS idx_approval_passes_lookup
    ON approval_passes(org_id, status, tool, requester_kind, requester_id);
CREATE INDEX IF NOT EXISTS idx_approval_passes_source
    ON approval_passes(org_id, source_approval_id);
",
};

/// `organization.v1.tools.approval_passes`: generated org-existence,
/// org-immutability, and no-move triggers on `approval_passes`.
pub const REUSABLE_PASSES_TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.tools.approval_passes", &["approval_passes"]);

/// Exact compiled set of low-risk tools eligible for per-org opt-in to
/// session-scoped reusable approval passes (owner decision 2026-12-23, `#3185`).
/// Sorted alphabetically. Neither `task_update` nor `memory_save` is eligible.
pub const REUSABLE_PASS_ELIGIBLE_TOOLS: &[&str] = &[
    "board_post",
    "computation_execute",
    "git_worktree_add",
    "python_lint_and_format",
    "task_add",
    "task_comment",
    "vault_journal",
];

/// Hard ceiling (hours) on reusable pass duration (`docs/approvals.md` §2.3,
/// owner decision: 8 h maximum).
pub const REUSABLE_PASS_HARD_MAX_HOURS: f64 = 8.0;

/// Hard ceiling on reusable pass uses per grant (`docs/approvals.md` §2.3).
pub const REUSABLE_PASS_HARD_MAX_USES: i64 = 100;

/// Mark approval `id` of organization `org` as having queued its notify-only
/// chat notice at `now`. Returns `true` only for the call that set the mark
/// first, so an identical retry of a parked call (which reuses the pending
/// row) and every handler path that returns the same id send one notice and
/// no more.
pub fn claim_notice(tx: &mut WriteTx<'_>, org: &str, id: i64, now: &str) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE approvals SET notice_queued_at = ?1 WHERE org_id = ?2 AND id = ?3 AND notice_queued_at IS NULL",
        params![now, org, id],
    )?;
    Ok(n == 1)
}

/// Build the non-clear session anchor for a server-verified Streamable HTTP
/// `Mcp-Session-Id` by hashing it with SHA-256 (`"mcp:<64-hex>"`) so raw
/// session IDs are never persisted in clear in SQLite.
pub fn mcp_session_anchor(session_id: &str) -> String {
    format!("mcp:{}", crate::evidence_bundle::canonical::sha256_hex(session_id.as_bytes()))
}

/// Mark a newly parked `approval_tools`-gated, non-policy-gated, opt-in
/// approval row as reusable-pass eligible and record its verified session
/// anchor (without overwriting any anchor already stored).
pub fn mark_requested_reusable(
    tx: &mut WriteTx<'_>,
    org: &str,
    approval_id: i64,
    anchor: Option<&str>,
) -> UaResult<()> {
    tx.execute(
        "UPDATE approvals \
         SET requested_reusable_eligible = 1, \
             requested_session_anchor = COALESCE(requested_session_anchor, ?1) \
         WHERE org_id = ?2 AND id = ?3",
        params![anchor, org, approval_id],
    )?;
    Ok(())
}

/// Record the server-verified session anchor (`"cred:<id>"` or
/// `"mcp:<sha256>"`) on an already-pending reusable-eligible approval row
/// **only** when its anchor is still empty, so a second session retrying an
/// identical pending request cannot hijack or overwrite the original session's
/// anchor, and a non-eligible (e.g. policy-gated) row can never be promoted.
pub fn set_requested_session_anchor_if_empty(
    tx: &mut WriteTx<'_>,
    org: &str,
    approval_id: i64,
    anchor: &str,
) -> UaResult<()> {
    tx.execute(
        "UPDATE approvals SET requested_session_anchor = ?1 \
         WHERE org_id = ?2 AND id = ?3 AND requested_reusable_eligible = 1 AND requested_session_anchor IS NULL",
        params![anchor, org, approval_id],
    )?;
    Ok(())
}

/// Ids of every pending approval of `org`, oldest first.
pub fn pending_ids(conn: &Connection, org: &str) -> UaResult<Vec<i64>> {
    let mut stmt =
        conn.prepare("SELECT id FROM approvals WHERE org_id = ?1 AND status = 'pending' ORDER BY id")?;
    let ids = stmt.query_map([org], |r| r.get(0))?.collect::<Result<_, _>>()?;
    Ok(ids)
}

/// Read the server-verified session anchor recorded when `approval_id` was
/// parked, returning `None` (fail closed) unless the row was explicitly marked
/// reusable-eligible (`approval_tools`-gated, non-policy-gated).
pub fn requested_session_anchor(conn: &Connection, org: &str, approval_id: i64) -> UaResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT requested_session_anchor FROM approvals \
             WHERE org_id = ?1 AND id = ?2 AND requested_reusable_eligible = 1",
            params![org, approval_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

/// Whether `tool` is in the compiled Slice 1 opt-in eligible set.
pub fn is_reusable_pass_eligible_tool(tool: &str) -> bool {
    REUSABLE_PASS_ELIGIBLE_TOOLS.contains(&tool)
}

/// One row from `approval_passes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalPassRow {
    pub id: i64,
    pub org_id: String,
    pub source_approval_id: i64,
    pub tool: String,
    pub requester_kind: String,
    pub requester_id: String,
    pub requester_label: String,
    pub scope_kind: String,
    /// Server-verified session anchor (`cred:<id>` or `mcp:<sha256>`). Never
    /// serialized into tool or API responses so session identifiers never leave
    /// the hub.
    #[serde(skip_serializing)]
    pub scope_session_key: Option<String>,
    pub scope_repo: Option<String>,
    pub status: String,
    pub use_count: i64,
    pub max_uses: i64,
    pub created_at: String,
    pub expires_at: String,
    pub approved_by: String,
    pub approved_by_kind: Option<String>,
    pub approved_by_id: Option<String>,
    pub approved_transport: String,
    pub revoked_by: Option<String>,
    pub revoked_by_kind: Option<String>,
    pub revoked_by_id: Option<String>,
    pub revoked_at: Option<String>,
    pub reason: Option<String>,
}

const PASS_COLUMNS: &str = "id, org_id, source_approval_id, tool, requester_kind, requester_id, \
    requester_label, scope_kind, scope_session_key, scope_repo, status, use_count, max_uses, \
    created_at, expires_at, approved_by, approved_by_kind, approved_by_id, approved_transport, \
    revoked_by, revoked_by_kind, revoked_by_id, revoked_at, reason";

fn row_to_pass(r: &Row<'_>) -> rusqlite::Result<ApprovalPassRow> {
    Ok(ApprovalPassRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        source_approval_id: r.get(2)?,
        tool: r.get(3)?,
        requester_kind: r.get(4)?,
        requester_id: r.get(5)?,
        requester_label: r.get(6)?,
        scope_kind: r.get(7)?,
        scope_session_key: r.get(8)?,
        scope_repo: r.get(9)?,
        status: r.get(10)?,
        use_count: r.get(11)?,
        max_uses: r.get(12)?,
        created_at: r.get(13)?,
        expires_at: r.get(14)?,
        approved_by: r.get(15)?,
        approved_by_kind: r.get(16)?,
        approved_by_id: r.get(17)?,
        approved_transport: r.get(18)?,
        revoked_by: r.get(19)?,
        revoked_by_kind: r.get(20)?,
        revoked_by_id: r.get(21)?,
        revoked_at: r.get(22)?,
        reason: r.get(23)?,
    })
}

/// Parameters for creating one scoped reusable approval pass.
pub struct NewApprovalPass<'a> {
    pub org_id: &'a str,
    pub source_approval_id: i64,
    pub tool: &'a str,
    pub requester_kind: &'a str,
    pub requester_id: &'a str,
    pub requester_label: &'a str,
    pub scope_kind: &'a str,
    pub scope_session_key: Option<&'a str>,
    pub scope_repo: Option<&'a str>,
    pub max_uses: i64,
    pub created_at: &'a str,
    pub expires_at: &'a str,
    pub approved_by: &'a str,
    pub approved_by_kind: Option<&'a str>,
    pub approved_by_id: Option<&'a str>,
    pub approved_transport: &'a str,
    pub reason: Option<&'a str>,
}

/// Insert a new reusable approval pass and append `agent.approval.pass_granted`
/// to the pass's organization ledger in the same transaction.
pub fn insert_pass(tx: &mut WriteTx<'_>, pass: &NewApprovalPass<'_>) -> UaResult<ApprovalPassRow> {
    tx.execute(
        "INSERT INTO approval_passes (
            org_id, source_approval_id, tool, requester_kind, requester_id, requester_label,
            scope_kind, scope_session_key, scope_repo, status, use_count, max_uses,
            created_at, expires_at, approved_by, approved_by_kind, approved_by_id,
            approved_transport, reason
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'active', 0, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            pass.org_id,
            pass.source_approval_id,
            pass.tool,
            pass.requester_kind,
            pass.requester_id,
            pass.requester_label,
            pass.scope_kind,
            pass.scope_session_key,
            pass.scope_repo,
            pass.max_uses,
            pass.created_at,
            pass.expires_at,
            pass.approved_by,
            pass.approved_by_kind,
            pass.approved_by_id,
            pass.approved_transport,
            pass.reason,
        ],
    )?;
    let pass_id = tx.last_insert_rowid();
    let mut ev = json!({
        "pass_id": pass_id,
        "source_approval_id": pass.source_approval_id,
        "tool": pass.tool,
        "scope_kind": pass.scope_kind,
        "max_uses": pass.max_uses,
        "expires_at": pass.expires_at,
        "requester_kind": pass.requester_kind,
        "requester_id": pass.requester_id,
        "approved_by": pass.approved_by,
        "transport": pass.approved_transport,
    });
    if let (Some(k), Some(id)) = (pass.approved_by_kind, pass.approved_by_id) {
        ev["approved_by_kind"] = json!(k);
        ev["approved_by_id"] = json!(id);
    }
    let org_id = pass.org_id;
    ledger::append(tx, EventInput::new(org_id, "agent.approval.pass_granted", ev).by(pass.approved_by))?;
    get_pass(tx, org_id, pass_id)?
        .ok_or_else(|| UaError::internal(format!("approval pass {pass_id} missing after insert")))
}

/// Read one pass scoped strictly to `org_id`.
pub fn get_pass(conn: &Connection, org_id: &str, pass_id: i64) -> UaResult<Option<ApprovalPassRow>> {
    let sql = format!("SELECT {PASS_COLUMNS} FROM approval_passes WHERE org_id = ?1 AND id = ?2");
    Ok(conn.query_row(&sql, params![org_id, pass_id], row_to_pass).optional()?)
}

/// List active, unexpired, under-cap reusable passes for `org_id`.
pub fn list_active_passes(
    conn: &Connection,
    org_id: &str,
    tool: Option<&str>,
    now: &str,
    limit: i64,
) -> UaResult<Vec<ApprovalPassRow>> {
    let sql = format!(
        "SELECT {PASS_COLUMNS} FROM approval_passes \
         WHERE org_id = ?1 AND status = 'active' AND use_count < max_uses AND expires_at > ?2 \
           AND (?3 IS NULL OR tool = ?3) \
         ORDER BY id DESC LIMIT ?4"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows =
        stmt.query_map(params![org_id, now, tool, limit], row_to_pass)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Active `session`-scoped passes matching `(org_id, tool, requester_kind,
/// requester_id, session_anchor)`, oldest first.
pub fn find_matching_session_passes(
    conn: &Connection,
    org_id: &str,
    tool: &str,
    requester_kind: &str,
    requester_id: &str,
    session_anchor: &str,
) -> UaResult<Vec<ApprovalPassRow>> {
    let sql = format!(
        "SELECT {PASS_COLUMNS} FROM approval_passes \
         WHERE org_id = ?1 AND status = 'active' AND tool = ?2 \
           AND requester_kind = ?3 AND requester_id = ?4 \
           AND scope_kind = 'session' AND scope_session_key = ?5 \
         ORDER BY id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![org_id, tool, requester_kind, requester_id, session_anchor], row_to_pass)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Whether `source_approval_id` was resolved into a scoped reusable pass.
/// Used by the gate's one-shot step, `peek`, and `list_pending` so a source
/// approval upgraded to a reusable pass is always governed by the reusable
/// pass's cap, live re-checks, and revocation state rather than appearing or
/// double-counting as a separate one-shot pass.
pub fn has_reusable_pass_for_approval(
    conn: &Connection,
    org_id: &str,
    source_approval_id: i64,
) -> UaResult<bool> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS ( \
             SELECT 1 FROM approval_passes WHERE org_id = ?1 AND source_approval_id = ?2 \
         )",
        params![org_id, source_approval_id],
        |r| r.get(0),
    )?;
    Ok(exists)
}

/// Active reusable passes linked to `source_approval_id` in `org_id`.
pub fn find_active_passes_for_approval(
    conn: &Connection,
    org_id: &str,
    source_approval_id: i64,
) -> UaResult<Vec<ApprovalPassRow>> {
    let sql = format!(
        "SELECT {PASS_COLUMNS} FROM approval_passes \
         WHERE org_id = ?1 AND source_approval_id = ?2 AND status = 'active' \
         ORDER BY id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows =
        stmt.query_map(params![org_id, source_approval_id], row_to_pass)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Mark a reusable pass expired (and retire its source approval row if still
/// unconsumed `approved`).
pub fn expire_pass(tx: &mut WriteTx<'_>, org_id: &str, pass_id: i64, now: &str) -> UaResult<()> {
    let source_id: Option<i64> = tx
        .query_row(
            "SELECT source_approval_id FROM approval_passes WHERE org_id = ?1 AND id = ?2",
            params![org_id, pass_id],
            |r| r.get(0),
        )
        .optional()?;
    tx.execute(
        "UPDATE approval_passes SET status = 'expired' WHERE org_id = ?1 AND id = ?2 AND status = 'active'",
        params![org_id, pass_id],
    )?;
    if let Some(aid) = source_id {
        tx.execute(
            "UPDATE approvals SET status = 'expired', updated_at = ?3 \
             WHERE org_id = ?1 AND id = ?2 AND status = 'approved'",
            params![org_id, aid, now],
        )?;
    }
    Ok(())
}

/// Spend one use of `pass`, updating `use_count` (and marking `expired` once
/// `use_count >= max_uses`), stamping the consume-time evaluated policy onto
/// the source approval row in the same transaction, and appending one
/// `agent.approval.consumed` event carrying `pass_id`, `pass_scope`, this
/// call's `payload_sha256`, and the consume-time policy binding fields.
#[allow(clippy::too_many_arguments)]
pub fn consume_pass(
    tx: &mut WriteTx<'_>,
    pass: &ApprovalPassRow,
    payload_sha256: &str,
    via: Option<&str>,
    caller_label: &str,
    now: &str,
    policy_digest: &str,
    policy_revision: Option<i64>,
    policy_binding_mode: &str,
) -> UaResult<i64> {
    let next_uses = pass.use_count + 1;
    let next_status = if next_uses >= pass.max_uses { "expired" } else { "active" };
    let n = tx.execute(
        "UPDATE approval_passes SET use_count = ?3, status = ?4 \
         WHERE org_id = ?1 AND id = ?2 AND status = 'active' AND use_count = ?5",
        params![pass.org_id, pass.id, next_uses, next_status, pass.use_count],
    )?;
    if n != 1 {
        return Err(UaError::conflict(format!("approval pass {} is no longer active", pass.id)));
    }
    tx.execute(
        "UPDATE approvals SET status = 'consumed', consumed_at = ?3, updated_at = ?3, \
         consumed_policy_digest = ?4, consumed_policy_revision = ?5, consumed_policy_binding_mode = ?6 \
         WHERE org_id = ?1 AND id = ?2 AND status IN ('approved', 'consumed')",
        params![
            pass.org_id,
            pass.source_approval_id,
            now,
            policy_digest,
            policy_revision,
            policy_binding_mode,
        ],
    )?;
    let mut event = json!({
        "approval_id": pass.source_approval_id,
        "pass_id": pass.id,
        "pass_scope": pass.scope_kind,
        "tool": pass.tool,
        "payload_sha256": payload_sha256,
        "policy_document_sha256": policy_digest,
        "policy_binding_mode": policy_binding_mode,
    });
    if let Some(rev) = policy_revision {
        event["policy_revision"] = json!(rev);
    }
    if let Some(v) = via {
        event["via"] = json!(v);
    }
    put_provenance_event_fields(&mut event, tx.caller_provenance());
    let org_id = pass.org_id.as_str();
    ledger::append(tx, EventInput::new(org_id, "agent.approval.consumed", event).by(caller_label))?;
    Ok(next_uses)
}

/// Revoke an active reusable pass immediately and append
/// `agent.approval.pass_revoked` to its organization ledger.
pub fn revoke_pass(
    tx: &mut WriteTx<'_>,
    pass: &ApprovalPassRow,
    by_label: &str,
    by_kind: Option<&str>,
    by_id: Option<&str>,
    now: &str,
    reason: Option<&str>,
) -> UaResult<ApprovalPassRow> {
    if pass.status != "active" {
        return Err(UaError::conflict(format!(
            "only an active reusable pass can be revoked; pass {} is {}",
            pass.id, pass.status
        )));
    }
    tx.execute(
        "UPDATE approval_passes \
         SET status = 'revoked', revoked_by = ?3, revoked_by_kind = ?4, revoked_by_id = ?5, \
             revoked_at = ?6, reason = COALESCE(?7, reason) \
         WHERE org_id = ?1 AND id = ?2 AND status = 'active'",
        params![pass.org_id, pass.id, by_label, by_kind, by_id, now, reason],
    )?;
    tx.execute(
        "UPDATE approvals SET status = 'revoked', updated_at = ?3 \
         WHERE org_id = ?1 AND id = ?2 AND status = 'approved'",
        params![pass.org_id, pass.source_approval_id, now],
    )?;
    let mut ev = json!({
        "pass_id": pass.id,
        "source_approval_id": pass.source_approval_id,
        "tool": pass.tool,
        "revoked_by": by_label,
    });
    if let (Some(k), Some(id)) = (by_kind, by_id) {
        ev["revoked_by_kind"] = json!(k);
        ev["revoked_by_id"] = json!(id);
    }
    let org_id = pass.org_id.as_str();
    ledger::append(tx, EventInput::new(org_id, "agent.approval.pass_revoked", ev).by(by_label))?;
    get_pass(tx, org_id, pass.id)?
        .ok_or_else(|| UaError::internal(format!("approval pass {} missing after revoke", pass.id)))
}

/// Verify at spend time that the server-verified session anchor is still live.
/// - `cred:<credential_id>` checks `session_credentials` (`revoked_at IS NULL` and `expires_at > now`).
/// - `hdl:<handle_hash>` checks `mcp_context_handles` (`revoked_at IS NULL`, `idle_expires_at > now`, `hard_expires_at > now`).
/// - `mcp:<sid>` is verified per-request by `guard_mcp_session` (`McpSessionRegistry::check_access`).
/// - Anything else fails closed.
pub fn session_anchor_is_live(conn: &Connection, org_id: &str, anchor: &str, now: &str) -> UaResult<bool> {
    if let Some(cred_id) = anchor.strip_prefix("cred:") {
        if cred_id.is_empty() {
            return Ok(false);
        }
        let live: bool = conn.query_row(
            "SELECT EXISTS ( \
                 SELECT 1 FROM session_credentials \
                 WHERE org_id = ?1 AND credential_id = ?2 \
                   AND revoked_at IS NULL AND expires_at > ?3 AND idle_expires_at > ?3 \
             )",
            params![org_id, cred_id, now],
            |r| r.get(0),
        )?;
        return Ok(live);
    }
    if let Some(handle_hash) = crate::mcp_handles::parse_handle_anchor(anchor) {
        return crate::mcp_handles::is_live(conn, org_id, handle_hash, now);
    }
    if let Some(digest) = anchor.strip_prefix("mcp:") {
        return Ok(digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    Ok(false)
}

/// Verify at spend time that the pass's requester principal is still active
/// (not forgotten/deleted, paused, terminated, retired, or suspended).
/// Keyed strictly by `(org_id, requester_kind, requester_id)` — never by label.
pub fn requester_is_live(
    conn: &Connection,
    org_id: &str,
    requester_kind: &str,
    requester_id: &str,
) -> UaResult<bool> {
    match requester_kind {
        "agent" => {
            let live: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM agents WHERE org_id = ?1 AND agent_id = ?2) \
                 AND NOT EXISTS ( \
                     SELECT 1 FROM agent_lifecycle \
                     WHERE org_id = ?1 AND agent_id = ?2 AND state IN ('paused','terminated','retired') \
                 )",
                params![org_id, requester_id],
                |r| r.get(0),
            )?;
            Ok(live)
        }
        "user" => {
            let live: bool = conn.query_row(
                "SELECT EXISTS ( \
                     SELECT 1 FROM users u \
                     JOIN org_memberships m ON m.user_id = u.id \
                     JOIN orgs o ON o.id = m.org_id \
                     WHERE m.org_id = ?1 AND u.id = ?2 AND u.status = 'active' AND o.status = 'active' \
                 )",
                params![org_id, requester_id],
                |r| r.get(0),
            )?;
            Ok(live)
        }
        "node" => {
            let live: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM nodes WHERE org_id = ?1 AND node_id = ?2 AND retired_at IS NULL)",
                params![org_id, requester_id],
                |r| r.get(0),
            )?;
            Ok(live)
        }
        _ => Ok(false),
    }
}

/// Bounded set of positive task IDs extracted from accepted approvals resolved
/// by one exact resolver inside an organization (`#3257` S2 `by_human` query).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedTaskIds {
    pub task_ids: Vec<i64>,
    pub truncated: bool,
}

/// Classification of an approval resolver string inside one organization for
/// provenance-graph `human` node emission (`#3257` S2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HumanResolverClass {
    /// Active organization member (`org_memberships` + active `users`/`orgs`) or
    /// default-organization configured human / bootstrap owner.
    VerifiedHuman,
    /// Label-only resolver not matching an agent or node principal in `org_id`.
    UnverifiedLabel,
    /// Matches an agent or node principal in `org_id` — never emitted as `human`.
    AgentOrNode,
}

fn table_exists(conn: &Connection, name: &str) -> UaResult<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [name], |_| Ok(true))
        .optional()?
        .unwrap_or(false))
}

fn parse_positive_task_id(value: &Value) -> Option<i64> {
    let id = match value {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }?;
    (id > 0).then_some(id)
}

/// Shared org + accepted-status + exact-resolver base query for
/// [`approved_task_ids_for_resolver`] and its `EXPLAIN QUERY PLAN` unit tests
/// (`#3297`). Kept as a single literal so the reviewed `label_key_guard`
/// exception stays pinned at count 1.
const APPROVED_TASK_IDS_FOR_RESOLVER_BASE_SQL: &str = "SELECT payload FROM approvals \
     WHERE org_id = ?1 \
       AND status IN ('approved', 'consumed') \
       AND resolved_by = ?2";

/// Build the exact SQL for [`approved_task_ids_for_resolver`] for the requested
/// window bounds. Splitting the optional bounds avoids `(? IS NULL OR ...)`
/// predicates so SQLite range-seeks `idx_approvals_org_resolver_window` on
/// `COALESCE(resolved_at, updated_at, created_at)` without a temporary B-tree,
/// while unbounded reads continue to use `idx_approvals_org_resolver` in
/// `id DESC` order.
fn approved_task_ids_for_resolver_sql(has_since: bool, has_until: bool) -> String {
    match (has_since, has_until) {
        (false, false) => format!("{APPROVED_TASK_IDS_FOR_RESOLVER_BASE_SQL} ORDER BY id DESC LIMIT ?3"),
        (true, false) => format!(
            "{APPROVED_TASK_IDS_FOR_RESOLVER_BASE_SQL} \
             AND COALESCE(resolved_at, updated_at, created_at) >= ?3 \
             ORDER BY COALESCE(resolved_at, updated_at, created_at) DESC, id DESC \
             LIMIT ?4"
        ),
        (false, true) => format!(
            "{APPROVED_TASK_IDS_FOR_RESOLVER_BASE_SQL} \
             AND COALESCE(resolved_at, updated_at, created_at) <= ?3 \
             ORDER BY COALESCE(resolved_at, updated_at, created_at) DESC, id DESC \
             LIMIT ?4"
        ),
        (true, true) => format!(
            "{APPROVED_TASK_IDS_FOR_RESOLVER_BASE_SQL} \
             AND COALESCE(resolved_at, updated_at, created_at) >= ?3 \
             AND COALESCE(resolved_at, updated_at, created_at) <= ?4 \
             ORDER BY COALESCE(resolved_at, updated_at, created_at) DESC, id DESC \
             LIMIT ?5"
        ),
    }
}

/// Collect unique positive `COALESCE(task_id, parent_task_id)` values from
/// accepted (`approved` / `consumed`) approvals in `org_id` whose `resolved_by`
/// matches `resolver` exactly and whose effective timestamp
/// `COALESCE(resolved_at, updated_at, created_at)` falls within the optional
/// inclusive `[since, until]` window, bounded to at most `cap` matching rows.
///
/// Reviewed `label_key_guard` exception (`#3257` S2, CTO Option B): this is an
/// org-scoped, display-only historical lookup over `approvals.resolved_by` for
/// `GET /api/platform/provenance-graph?query=by_human` — never admission,
/// ownership, or authorization. Filtering by `resolved_by` and the optional
/// time window in SQL before `LIMIT (cap + 1)` keeps other resolvers and
/// out-of-window approvals from crowding out the requested slice.
///
/// Payload JSON parsing stays in Rust: positive integer task IDs are accepted
/// whether stored as JSON numbers or numeric strings (matching `evidence_report`
/// and `inbox_owed`), while malformed JSON payloads and non-positive or
/// non-integer task IDs are ignored without failing the query; a missing
/// `approvals` table is treated as empty.
pub fn approved_task_ids_for_resolver(
    conn: &Connection,
    org_id: &str,
    resolver: &str,
    since: Option<&str>,
    until: Option<&str>,
    cap: usize,
) -> UaResult<ApprovedTaskIds> {
    if !table_exists(conn, "approvals")? {
        return Ok(ApprovedTaskIds { task_ids: Vec::new(), truncated: false });
    }
    let limit = cap.saturating_add(1) as i64;
    let sql = approved_task_ids_for_resolver_sql(since.is_some(), until.is_some());
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = match (since, until) {
        (Some(s), Some(u)) => stmt.query(params![org_id, resolver, s, u, limit])?,
        (Some(s), None) => stmt.query(params![org_id, resolver, s, limit])?,
        (None, Some(u)) => stmt.query(params![org_id, resolver, u, limit])?,
        (None, None) => stmt.query(params![org_id, resolver, limit])?,
    };
    let mut matched = 0usize;
    let mut truncated = false;
    let mut task_ids = BTreeSet::new();
    while let Some(row) = rows.next()? {
        matched += 1;
        if matched > cap {
            truncated = true;
            break;
        }
        let payload: Option<String> = row.get(0)?;
        let Some(raw) = payload else { continue };
        let Ok(parsed) = serde_json::from_str::<Value>(&raw) else { continue };
        let raw_id = parsed
            .get("task_id")
            .filter(|v| !v.is_null())
            .or_else(|| parsed.get("parent_task_id").filter(|v| !v.is_null()));
        if let Some(tid) = raw_id.and_then(parse_positive_task_id) {
            task_ids.insert(tid);
        }
    }
    Ok(ApprovedTaskIds { task_ids: task_ids.into_iter().collect(), truncated })
}

/// Classify a non-empty resolver label inside `org_id`.
///
/// Registered agents and nodes in `org_id` are checked **first** so a label
/// colliding with both an agent/node and a human name fails safe as
/// [`HumanResolverClass::AgentOrNode`] and is never emitted as a `human` node.
/// Otherwise, active org members and (in the default organization) configured
/// `human_identities` or `org_bootstrap` owners are
/// [`HumanResolverClass::VerifiedHuman`]; any other label is
/// [`HumanResolverClass::UnverifiedLabel`].
pub fn classify_human_resolver(
    conn: &Connection,
    org_id: &str,
    label: &str,
    configured_humans: &[String],
) -> UaResult<HumanResolverClass> {
    if table_exists(conn, "agents")? {
        let mut stmt = conn.prepare("SELECT label FROM agents WHERE org_id = ?1")?;
        let mut rows = stmt.query([org_id])?;
        while let Some(row) = rows.next()? {
            let agent_label: String = row.get(0)?;
            if agent_label.eq_ignore_ascii_case(label) {
                return Ok(HumanResolverClass::AgentOrNode);
            }
        }
    }
    if table_exists(conn, "nodes")? {
        let mut stmt = conn.prepare("SELECT node FROM nodes WHERE org_id = ?1")?;
        let mut rows = stmt.query([org_id])?;
        while let Some(row) = rows.next()? {
            let node_name: String = row.get(0)?;
            if node_name.eq_ignore_ascii_case(label) {
                return Ok(HumanResolverClass::AgentOrNode);
            }
        }
    }
    if table_exists(conn, "org_memberships")? && table_exists(conn, "users")? && table_exists(conn, "orgs")? {
        let mut stmt = conn.prepare(
            "SELECT m.name FROM org_memberships m \
             JOIN users u ON u.id = m.user_id \
             JOIN orgs o ON o.id = m.org_id \
             WHERE m.org_id = ?1 AND u.status = 'active' AND o.status = 'active'",
        )?;
        let mut rows = stmt.query([org_id])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            if name.eq_ignore_ascii_case(label) {
                return Ok(HumanResolverClass::VerifiedHuman);
            }
        }
    }
    if org_id == ua_core::DEFAULT_ORG {
        if configured_humans.iter().any(|h| h.eq_ignore_ascii_case(label)) {
            return Ok(HumanResolverClass::VerifiedHuman);
        }
        if table_exists(conn, "org_bootstrap")? {
            let mut stmt = conn.prepare("SELECT label FROM org_bootstrap")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let boot: String = row.get(0)?;
                if boot.eq_ignore_ascii_case(label) {
                    return Ok(HumanResolverClass::VerifiedHuman);
                }
            }
        }
    }
    Ok(HumanResolverClass::UnverifiedLabel)
}

// ---------------------------------------------------------------------------
// Policy binding repository helpers (`#3416`, `#3397` S1)
// ---------------------------------------------------------------------------

/// Latest captured `(revision, document_sha256)` row in `config_revisions` for
/// `kind = 'policy'`, if any.
pub fn latest_captured_policy(conn: &Connection) -> UaResult<Option<(i64, String)>> {
    if !table_exists(conn, "config_revisions")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT revision, document_sha256 FROM config_revisions WHERE kind = 'policy' \
             ORDER BY revision DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

/// Stamp request-time evaluated policy identity onto a newly parked approval row.
pub fn stamp_approval_policy_request(
    tx: &mut WriteTx<'_>,
    org: &str,
    approval_id: i64,
    digest: &str,
    revision: Option<i64>,
    mode: &str,
    rule: Option<&str>,
) -> UaResult<()> {
    tx.execute(
        "UPDATE approvals SET policy_digest = ?3, policy_revision = ?4, policy_binding_mode = ?5, \
         policy_rule = ?6 WHERE org_id = ?1 AND id = ?2",
        params![org, approval_id, digest, revision, mode, rule],
    )?;
    Ok(())
}

/// Stamp consume-time evaluated policy identity onto an approval row without
/// overwriting its request-time `policy_digest`.
pub fn stamp_approval_policy_consumed(
    tx: &mut WriteTx<'_>,
    org: &str,
    approval_id: i64,
    digest: &str,
    revision: Option<i64>,
    mode: &str,
) -> UaResult<()> {
    tx.execute(
        "UPDATE approvals SET consumed_policy_digest = ?3, consumed_policy_revision = ?4, \
         consumed_policy_binding_mode = ?5 WHERE org_id = ?1 AND id = ?2",
        params![org, approval_id, digest, revision, mode],
    )?;
    Ok(())
}

/// Read the request-time `(policy_digest, policy_revision, policy_binding_mode)`
/// recorded on an approval row.
pub fn approval_policy_fields(
    conn: &Connection,
    org: &str,
    approval_id: i64,
) -> UaResult<(Option<String>, Option<i64>, Option<String>)> {
    Ok(conn
        .query_row(
            "SELECT policy_digest, policy_revision, policy_binding_mode FROM approvals \
             WHERE org_id = ?1 AND id = ?2",
            params![org, approval_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .unwrap_or((None, None, None)))
}

/// Read the consume-time
/// `(consumed_policy_digest, consumed_policy_revision, consumed_policy_binding_mode)`
/// recorded on an approval row.
pub fn approval_consumed_policy_fields(
    conn: &Connection,
    org: &str,
    approval_id: i64,
) -> UaResult<(Option<String>, Option<i64>, Option<String>)> {
    Ok(conn
        .query_row(
            "SELECT consumed_policy_digest, consumed_policy_revision, consumed_policy_binding_mode \
             FROM approvals WHERE org_id = ?1 AND id = ?2",
            params![org, approval_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .unwrap_or((None, None, None)))
}

/// Retire a one-shot approved pass whose bound `policy_digest` no longer
/// matches the live policy so subsequent retries can park and consume a fresh
/// approval under the live policy.
pub fn expire_approval_for_policy_change(
    tx: &mut WriteTx<'_>,
    org: &str,
    approval_id: i64,
    now: &str,
) -> UaResult<()> {
    tx.execute(
        "UPDATE approvals SET status = 'expired', updated_at = ?3 \
         WHERE org_id = ?1 AND id = ?2 AND status = 'approved'",
        params![org, approval_id, now],
    )?;
    Ok(())
}

/// Retire a single `pending` approval row by `(org_id, id)` when its bound
/// `policy_digest` no longer matches the live policy.
pub fn expire_pending_approval_by_id(
    tx: &mut WriteTx<'_>,
    org: &str,
    approval_id: i64,
    now: &str,
) -> UaResult<()> {
    tx.execute(
        "UPDATE approvals SET status = 'expired', updated_at = ?3 \
         WHERE org_id = ?1 AND id = ?2 AND status = 'pending'",
        params![org, approval_id, now],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// OAuth grant binding repository helpers (`#3425` Slice 2)
// ---------------------------------------------------------------------------

/// Stamp the requesting OAuth grant's `ua-oauth-grant-v1` digest onto a newly
/// parked approval row.
pub fn stamp_approval_oauth_grant_request(
    tx: &mut WriteTx<'_>,
    org: &str,
    approval_id: i64,
    grant_digest: &str,
) -> UaResult<()> {
    tx.execute(
        "UPDATE approvals SET requested_by_oauth_grant_digest = ?3 \
         WHERE org_id = ?1 AND id = ?2",
        params![org, approval_id, grant_digest],
    )?;
    Ok(())
}

/// Stamp the consuming OAuth grant's `ua-oauth-grant-v1` digest onto a
/// one-shot approval row in the same transaction that marks it `consumed`.
pub fn stamp_approval_oauth_grant_consumed(
    tx: &mut WriteTx<'_>,
    org: &str,
    approval_id: i64,
    grant_digest: &str,
) -> UaResult<()> {
    tx.execute(
        "UPDATE approvals SET consumed_by_oauth_grant_digest = ?3 \
         WHERE org_id = ?1 AND id = ?2",
        params![org, approval_id, grant_digest],
    )?;
    Ok(())
}

/// Read `(requested_by_oauth_grant_digest, consumed_by_oauth_grant_digest)`
/// recorded on an approval row.
pub fn approval_oauth_grant_fields(
    conn: &Connection,
    org: &str,
    approval_id: i64,
) -> UaResult<(Option<String>, Option<String>)> {
    Ok(conn
        .query_row(
            "SELECT requested_by_oauth_grant_digest, consumed_by_oauth_grant_digest \
             FROM approvals WHERE org_id = ?1 AND id = ?2",
            params![org, approval_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .unwrap_or((None, None)))
}

#[cfg(test)]
mod provenance_resolver_tests {
    use super::*;

    fn mem_approvals_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE approvals ( \
                id INTEGER PRIMARY KEY AUTOINCREMENT, \
                org_id TEXT NOT NULL, \
                status TEXT NOT NULL, \
                resolved_by TEXT, \
                payload TEXT, \
                created_at TEXT NOT NULL, \
                updated_at TEXT NOT NULL, \
                resolved_at TEXT \
             );",
        )
        .unwrap();
        conn
    }

    fn insert_approval_at(
        conn: &Connection,
        org_id: &str,
        status: &str,
        resolved_by: Option<&str>,
        payload: Option<&str>,
        times: (&str, &str, Option<&str>),
    ) {
        let (created_at, updated_at, resolved_at) = times;
        conn.execute(
            "INSERT INTO approvals (org_id, status, resolved_by, payload, created_at, updated_at, resolved_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![org_id, status, resolved_by, payload, created_at, updated_at, resolved_at],
        )
        .unwrap();
    }

    fn insert_approval(
        conn: &Connection,
        org_id: &str,
        status: &str,
        resolved_by: Option<&str>,
        payload: Option<&str>,
    ) {
        let ts = "2026-12-24T12:00:00+00:00";
        insert_approval_at(conn, org_id, status, resolved_by, payload, (ts, ts, Some(ts)));
    }

    #[test]
    fn approved_task_ids_non_crowding_exact_match_truncation_and_malformed_payloads() {
        let conn = mem_approvals_db();

        // Older accepted approvals for `alice`, including parent_task_id fallback,
        // numeric string IDs (matching `evidence_report`), and malformed payloads.
        insert_approval(&conn, "default", "approved", Some("alice"), Some(r#"{"task_id":10}"#));
        insert_approval(&conn, "default", "consumed", Some("alice"), Some(r#"{"parent_task_id":11}"#));
        insert_approval(&conn, "default", "approved", Some("alice"), Some(r#"{"task_id":"42"}"#));
        insert_approval(&conn, "default", "consumed", Some("alice"), Some(r#"{"parent_task_id":" 43 "}"#));
        insert_approval(&conn, "default", "approved", Some("alice"), Some("not-json"));
        insert_approval(&conn, "default", "approved", Some("alice"), Some(r#"{"task_id":0}"#));
        insert_approval(&conn, "default", "approved", Some("alice"), Some(r#"{"task_id":-5}"#));
        insert_approval(&conn, "default", "approved", Some("alice"), Some(r#"{"task_id":"0"}"#));
        insert_approval(&conn, "default", "approved", Some("alice"), Some(r#"{"task_id":"-5"}"#));
        insert_approval(&conn, "default", "approved", Some("alice"), Some(r#"{"task_id":"42abc"}"#));
        insert_approval(&conn, "default", "approved", Some("alice"), Some(r#"{"task_id":"not-a-number"}"#));
        insert_approval(&conn, "default", "approved", Some("alice"), Some(r#"{"task_id":42.5}"#));
        insert_approval(&conn, "default", "approved", Some("alice"), None);

        // Non-exact matches, denied rows, and other-org rows must never match `alice`.
        insert_approval(&conn, "default", "approved", Some("Alice"), Some(r#"{"task_id":70}"#));
        insert_approval(&conn, "default", "approved", Some("alice "), Some(r#"{"task_id":71}"#));
        insert_approval(&conn, "default", "denied", Some("alice"), Some(r#"{"task_id":72}"#));
        insert_approval(&conn, "org-b", "approved", Some("alice"), Some(r#"{"task_id":73}"#));

        // >cap newer rows from another resolver must NOT crowd out `alice`.
        for tid in 200..210 {
            let pl = format!(r#"{{"task_id":{tid}}}"#);
            insert_approval(&conn, "default", "approved", Some("busy-other"), Some(&pl));
        }

        let got = approved_task_ids_for_resolver(&conn, "default", "alice", None, None, 20).unwrap();
        assert_eq!(got.task_ids, vec![10, 11, 42, 43]);
        assert!(!got.truncated);

        // Own matches > cap truncate cleanly to the newest `cap` matching rows.
        let conn2 = mem_approvals_db();
        for tid in [101, 102, 103, 104] {
            let pl = format!(r#"{{"task_id":{tid}}}"#);
            insert_approval(&conn2, "default", "approved", Some("alice"), Some(&pl));
        }
        let capped = approved_task_ids_for_resolver(&conn2, "default", "alice", None, None, 3).unwrap();
        assert_eq!(capped.task_ids, vec![102, 103, 104]);
        assert!(capped.truncated);
    }

    #[test]
    fn approved_task_ids_window_filters_before_cap_and_falls_back_when_resolved_at_is_null() {
        let conn = mem_approvals_db();

        // Too old (before window).
        insert_approval_at(
            &conn,
            "default",
            "approved",
            Some("alice"),
            Some(r#"{"task_id":1}"#),
            ("2026-10-01T00:00:00+00:00", "2026-10-01T00:00:00+00:00", Some("2026-10-15T12:00:00+00:00")),
        );
        // Inside November window by `resolved_at` (even though created in October).
        insert_approval_at(
            &conn,
            "default",
            "approved",
            Some("alice"),
            Some(r#"{"task_id":2}"#),
            ("2026-10-01T00:00:00+00:00", "2026-11-10T09:00:00+00:00", Some("2026-11-10T09:00:00+00:00")),
        );
        // Inside November window via COALESCE fallback to `updated_at` when `resolved_at` is NULL.
        insert_approval_at(
            &conn,
            "default",
            "consumed",
            Some("alice"),
            Some(r#"{"task_id":3}"#),
            ("2026-10-01T00:00:00+00:00", "2026-11-20T18:00:00+00:00", None),
        );
        // >cap newer approvals in December must NOT crowd out November's window.
        for tid in 10..15 {
            let pl = format!(r#"{{"task_id":{tid}}}"#);
            insert_approval_at(
                &conn,
                "default",
                "approved",
                Some("alice"),
                Some(&pl),
                ("2026-12-05T00:00:00+00:00", "2026-12-05T00:00:00+00:00", Some("2026-12-05T00:00:00+00:00")),
            );
        }

        // Unbounded query with cap=3 sees only the 3 newest December rows and truncates.
        let unbounded = approved_task_ids_for_resolver(&conn, "default", "alice", None, None, 3).unwrap();
        assert_eq!(unbounded.task_ids, vec![12, 13, 14]);
        assert!(unbounded.truncated);

        // Windowed query over November applies the window before the cap and finds [2, 3] untruncated.
        let nov = approved_task_ids_for_resolver(
            &conn,
            "default",
            "alice",
            Some("2026-11-01T00:00:00+00:00"),
            Some("2026-11-30T23:59:59+00:00"),
            3,
        )
        .unwrap();
        assert_eq!(nov.task_ids, vec![2, 3]);
        assert!(!nov.truncated);

        // `until`-only window ignores >cap newer December rows and returns [1, 2, 3] untruncated.
        let until_nov = approved_task_ids_for_resolver(
            &conn,
            "default",
            "alice",
            None,
            Some("2026-11-30T23:59:59+00:00"),
            3,
        )
        .unwrap();
        assert_eq!(until_nov.task_ids, vec![1, 2, 3]);
        assert!(!until_nov.truncated);

        // `since`-only window ignores older October/November rows and caps only inside the window.
        let since_dec = approved_task_ids_for_resolver(
            &conn,
            "default",
            "alice",
            Some("2026-12-01T00:00:00+00:00"),
            None,
            3,
        )
        .unwrap();
        assert_eq!(since_dec.task_ids, vec![12, 13, 14]);
        assert!(since_dec.truncated);

        // Half-open `since`-only with >cap older rows before `since` does not crowd out newer rows.
        for tid in 50..55 {
            let pl = format!(r#"{{"task_id":{tid}}}"#);
            insert_approval_at(
                &conn,
                "default",
                "approved",
                Some("alice"),
                Some(&pl),
                ("2026-09-01T00:00:00+00:00", "2026-09-01T00:00:00+00:00", Some("2026-09-01T00:00:00+00:00")),
            );
        }
        // Denied rows inside the November window must not consume the cap either.
        for tid in 60..65 {
            let pl = format!(r#"{{"task_id":{tid}}}"#);
            insert_approval_at(
                &conn,
                "default",
                "denied",
                Some("alice"),
                Some(&pl),
                ("2026-11-15T00:00:00+00:00", "2026-11-15T00:00:00+00:00", Some("2026-11-15T00:00:00+00:00")),
            );
        }
        let nov_after_noise = approved_task_ids_for_resolver(
            &conn,
            "default",
            "alice",
            Some("2026-11-01T00:00:00+00:00"),
            Some("2026-11-30T23:59:59+00:00"),
            3,
        )
        .unwrap();
        assert_eq!(nov_after_noise.task_ids, vec![2, 3]);
        assert!(!nov_after_noise.truncated);

        // When >cap approvals fall INSIDE the window, newest effective timestamps win.
        let conn3 = mem_approvals_db();
        insert_approval_at(
            &conn3,
            "default",
            "approved",
            Some("alice"),
            Some(r#"{"task_id":301}"#),
            ("2026-11-01T00:00:00+00:00", "2026-11-25T00:00:00+00:00", Some("2026-11-25T00:00:00+00:00")),
        );
        insert_approval_at(
            &conn3,
            "default",
            "approved",
            Some("alice"),
            Some(r#"{"task_id":302}"#),
            ("2026-11-02T00:00:00+00:00", "2026-11-05T00:00:00+00:00", Some("2026-11-05T00:00:00+00:00")),
        );
        insert_approval_at(
            &conn3,
            "default",
            "approved",
            Some("alice"),
            Some(r#"{"task_id":303}"#),
            ("2026-11-03T00:00:00+00:00", "2026-11-20T00:00:00+00:00", Some("2026-11-20T00:00:00+00:00")),
        );
        let in_win_cap = approved_task_ids_for_resolver(
            &conn3,
            "default",
            "alice",
            Some("2026-11-01T00:00:00+00:00"),
            Some("2026-11-30T23:59:59+00:00"),
            2,
        )
        .unwrap();
        assert_eq!(in_win_cap.task_ids, vec![301, 303]);
        assert!(in_win_cap.truncated);
    }

    #[test]
    fn approved_task_ids_uses_resolver_index_without_temp_btree() {
        let mut conn = mem_approvals_db();
        conn.execute_batch("CREATE INDEX idx_approvals_org_status ON approvals(org_id, status, id);")
            .unwrap();
        let applied =
            crate::schema::apply(&mut conn, &[RESOLVER_INDEX_SCHEMA, RESOLVER_WINDOW_INDEX_SCHEMA]).unwrap();
        assert_eq!(applied, vec![RESOLVER_INDEX_SCHEMA.name, RESOLVER_WINDOW_INDEX_SCHEMA.name]);
        // Re-applying is a no-op and keeps every prior index intact.
        let again =
            crate::schema::apply(&mut conn, &[RESOLVER_INDEX_SCHEMA, RESOLVER_WINDOW_INDEX_SCHEMA]).unwrap();
        assert!(again.is_empty());

        let indexes: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'approvals' ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(indexes.iter().any(|n| n == "idx_approvals_org_status"), "{indexes:?}");
        assert!(indexes.iter().any(|n| n == "idx_approvals_org_resolver"), "{indexes:?}");
        assert!(indexes.iter().any(|n| n == "idx_approvals_org_resolver_window"), "{indexes:?}");

        // Seed rows across resolvers, statuses, and months so we can verify
        // plans both before and after `ANALYZE`.
        for i in 1..=300 {
            let who = if i % 3 == 0 { "alice" } else { "bob" };
            let status = if i % 5 == 0 { "denied" } else { "approved" };
            let month = (i % 12) + 1;
            let ts = format!("2026-{month:02}-15T12:00:00+00:00");
            let pl = format!(r#"{{"task_id":{i}}}"#);
            insert_approval_at(&conn, "default", status, Some(who), Some(&pl), (&ts, &ts, Some(&ts)));
        }

        type PlanCase<'a> = (&'a str, Option<&'a str>, Option<&'a str>, &'a str, &'a [&'a str]);
        let check_plans = |phase: &str, c: &Connection| {
            let cases: [PlanCase<'_>; 4] = [
                ("unbounded", None, None, "idx_approvals_org_resolver", &["org_id=? AND resolved_by=?"]),
                (
                    "since+until",
                    Some("2026-11-01T00:00:00+00:00"),
                    Some("2026-11-30T23:59:59+00:00"),
                    "idx_approvals_org_resolver_window",
                    &["<expr>>?", "<expr><?"],
                ),
                (
                    "since-only",
                    Some("2026-11-01T00:00:00+00:00"),
                    None,
                    "idx_approvals_org_resolver_window",
                    &["<expr>>?"],
                ),
                (
                    "until-only",
                    None,
                    Some("2026-11-30T23:59:59+00:00"),
                    "idx_approvals_org_resolver_window",
                    &["<expr><?"],
                ),
            ];
            for (label, since, until, expected_idx, expected_bounds) in cases {
                let sql = approved_task_ids_for_resolver_sql(since.is_some(), until.is_some());
                let explain_sql = format!("EXPLAIN QUERY PLAN {sql}");
                let mut stmt = c.prepare(&explain_sql).unwrap();
                let details: Vec<String> = match (since, until) {
                    (Some(s), Some(u)) => stmt
                        .query_map(params!["default", "alice", s, u, 2001i64], |r| r.get(3))
                        .unwrap()
                        .collect::<Result<_, _>>()
                        .unwrap(),
                    (Some(s), None) => stmt
                        .query_map(params!["default", "alice", s, 2001i64], |r| r.get(3))
                        .unwrap()
                        .collect::<Result<_, _>>()
                        .unwrap(),
                    (None, Some(u)) => stmt
                        .query_map(params!["default", "alice", u, 2001i64], |r| r.get(3))
                        .unwrap()
                        .collect::<Result<_, _>>()
                        .unwrap(),
                    (None, None) => stmt
                        .query_map(params!["default", "alice", 2001i64], |r| r.get(3))
                        .unwrap()
                        .collect::<Result<_, _>>()
                        .unwrap(),
                };
                let joined = details.join(" | ");
                assert!(
                    joined.contains(&format!("USING INDEX {expected_idx}")),
                    "{phase} {label} plan did not use {expected_idx}: {joined}"
                );
                for bound in expected_bounds {
                    assert!(
                        joined.contains(bound),
                        "{phase} {label} plan missing index seek bound {bound}: {joined}"
                    );
                }
                assert!(
                    !joined.contains("TEMP B-TREE"),
                    "{phase} {label} plan unexpectedly used a temp B-tree: {joined}"
                );
            }
        };

        check_plans("before ANALYZE", &conn);
        conn.execute_batch("ANALYZE;").unwrap();
        check_plans("after ANALYZE", &conn);
    }

    #[test]
    fn session_anchor_is_live_checks_hdl_handles_in_sqlite() {
        let parts: Vec<crate::Part> = vec![
            crate::ledger::SCHEMA.into(),
            crate::org::STORE_PART.into(),
            crate::mcp_handles::SCHEMA.into(),
            crate::mcp_handles::TENANT_PART.into(),
        ];
        let db = crate::Db::open_in_memory(&parts).unwrap();
        let hash = "ab".repeat(32);
        let owner = "cd".repeat(32);
        let anchor = crate::mcp_handles::handle_anchor(&hash);

        // Missing handle fails closed.
        assert!(
            !db.read(|c| session_anchor_is_live(c, "default", &anchor, "2026-12-27T00:05:00+00:00")).unwrap()
        );

        db.write(|tx| {
            crate::mcp_handles::insert_or_return_live(
                tx,
                &crate::mcp_handles::NewMcpContextHandle {
                    handle_hash: &hash,
                    org_id: "default",
                    owner_key: &owner,
                    principal_digest: None,
                    now: "2026-12-27T00:00:00+00:00",
                    idle_expires_at: "2026-12-27T00:30:00+00:00",
                    hard_expires_at: "2026-12-28T00:00:00+00:00",
                },
                crate::mcp_handles::MAX_HUB_HANDLES,
            )?;
            Ok(())
        })
        .unwrap();

        assert!(
            db.read(|c| session_anchor_is_live(c, "default", &anchor, "2026-12-27T00:05:00+00:00")).unwrap()
        );
        // Foreign org fails closed.
        assert!(
            !db.read(|c| session_anchor_is_live(c, "org-b", &anchor, "2026-12-27T00:05:00+00:00")).unwrap()
        );
        // Idle-expired and hard-expired fail closed.
        assert!(
            !db.read(|c| session_anchor_is_live(c, "default", &anchor, "2026-12-27T00:30:00+00:00")).unwrap()
        );
        assert!(
            !db.read(|c| session_anchor_is_live(c, "default", &anchor, "2026-12-28T00:00:00+00:00")).unwrap()
        );
        // Malformed hdl anchor fails closed.
        assert!(
            !db.read(|c| session_anchor_is_live(
                c,
                "default",
                "hdl:not-a-sha256",
                "2026-12-27T00:05:00+00:00"
            ))
            .unwrap()
        );

        // Revoked handle immediately fails closed.
        db.write(|tx| crate::mcp_handles::revoke_by_hash(tx, "default", &hash, "2026-12-27T00:10:00+00:00"))
            .unwrap();
        assert!(
            !db.read(|c| session_anchor_is_live(c, "default", &anchor, "2026-12-27T00:10:00+00:00")).unwrap()
        );
    }
}
