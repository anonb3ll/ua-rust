//! A populated legacy identity store (`docs/identity-migration.md`, slice I3).
//!
//! [`build`] creates a hub database with the schema parts it is given (the
//! parts registered before the slice under test, so a later slice can pass
//! the set without its own part, as `code_tenant.rs` does) and fills every
//! label-keyed table of §1.1 and every label reference of §1.2 that exists in
//! that schema, keyed by label as a pre-migration hub stores them.
//!
//! The data carries one of each shape the migration must handle:
//!
//! - a case-variant agent collision, [`AGENT_A`] and [`AGENT_B`] (two
//!   `agents` rows whose labels differ only in letter case), which I4's
//!   collision refusal fires on (build the fixture with
//!   [`parts_before_i4`]);
//! - a case-variant node collision, [`NODE_A`] and [`NODE_B`];
//! - an agent label and a node name outside the charset ([`ODD_AGENT`],
//!   [`ODD_NODE`]);
//! - a reference into the agent collision ([`AMBIGUOUS_REF`]);
//! - dangling references to an agent and a node that do not exist
//!   ([`DANGLING_AGENT_REF`], [`DANGLING_NODE_REF`]);
//! - a pre-migration forget-and-reuse: a `lifecycle.forgotten` event for
//!   [`REUSED`] followed by a later `agents` row under the same label.
//!
//! Every other reference names [`AGENT`], [`LEAD`] or [`NODE`], which
//! resolve cleanly.
//!
//! Shared by test crates through `#[path]`; not every user calls every item.
#![allow(dead_code)]

use std::path::Path;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension};
use serde_json::json;
use ua_store::{Db, Part};

/// The agent every clean reference names.
pub const AGENT: &str = "reviewer-1";
/// A second clean agent, where a row needs two different agents.
pub const LEAD: &str = "lead-1";
/// The node every clean node reference names.
pub const NODE: &str = "node-2";
/// Two agents whose labels differ only in letter case.
pub const AGENT_A: &str = "builder-1";
pub const AGENT_B: &str = "Builder-1";
/// Two nodes whose names differ only in letter case.
pub const NODE_A: &str = "node-1";
pub const NODE_B: &str = "NODE-1";
/// An agent label a legacy validator accepted and §3 does not (`.` and `@`).
pub const ODD_AGENT: &str = "legacy.agent@v1";
/// A node name outside the node rule (a space).
pub const ODD_NODE: &str = "node one";
/// A forgotten label registered again later.
pub const REUSED: &str = "reused-1";
/// `(table, column, value)`: a reference that matches both collision rows.
pub const AMBIGUOUS_REF: (&str, &str, &str) = ("tasks", "claimed_by", "BUILDER-1");
/// `(table, column, value)`: a reference to an agent that does not exist.
pub const DANGLING_AGENT_REF: (&str, &str, &str) = ("delegations", "to_agent", "ghost-1");
/// `(table, column, value)`: a reference to a node that does not exist.
pub const DANGLING_NODE_REF: (&str, &str, &str) = ("node_dispatch", "node", "node-gone");

/// Agent rows: the two clean agents, the collision pair, the odd label, the
/// reused label.
pub const AGENT_ROWS: u64 = 6;
/// Node rows: the clean node, the collision pair, the odd name.
pub const NODE_ROWS: u64 = 4;

/// The timestamp of every legacy row.
const OLD: &str = "2025-01-01T00:00:00+00:00";
/// Later than any event the fixture appends (the forget is stamped with the
/// real clock), so the reused agent row is a registration after the forget.
const LATER: &str = "2100-01-01T00:00:00+00:00";

/// What [`build`] did.
#[derive(Debug, Default)]
pub struct Built {
    /// Tables the fixture fills that the given schema does not have.
    pub skipped: Vec<&'static str>,
    /// Tables that received at least one row.
    pub filled: Vec<&'static str>,
}

type Cols<'a> = &'a [(&'a str, Value)];

fn t(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn i(n: i64) -> Value {
    Value::Integer(n)
}

/// Insert one row into `table`, giving `cols` and filling every other
/// `NOT NULL` column without a default with a placeholder: `{}` for JSON
/// columns, [`OLD`] for timestamps, `1` for integers and a unique text
/// otherwise. Returns false when the table does not exist.
fn row(conn: &Connection, seq: &mut u64, table: &str, cols: Cols<'_>) -> anyhow::Result<bool> {
    let exists: Option<i64> = conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |r| r.get(0))
        .optional()?;
    if exists.is_none() {
        return Ok(false);
    }
    let mut stmt =
        conn.prepare("SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info(?1)")?;
    let info = stmt
        .query_map([table], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? != 0,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut names: Vec<String> = Vec::new();
    let mut values: Vec<Value> = Vec::new();
    for (name, value) in cols {
        names.push((*name).to_string());
        values.push(value.clone());
    }
    let pk_columns = info.iter().filter(|c| c.4 > 0).count();
    for (name, ty, notnull, dflt, pk) in &info {
        if names.iter().any(|n| n == name) || !notnull || dflt.is_some() {
            continue;
        }
        // The rowid alias fills itself.
        if *pk == 1 && pk_columns == 1 && ty.eq_ignore_ascii_case("INTEGER") {
            continue;
        }
        *seq += 1;
        let ty = ty.to_ascii_uppercase();
        let v = if name == "org_id" {
            t(ua_core::DEFAULT_ORG)
        } else if ty.contains("INT") {
            i(1)
        } else if ty.contains("REAL") {
            Value::Real(1.0)
        } else if name.ends_with("_json") || name == "payload" || name == "meta" {
            t("{}")
        } else if name.ends_with("_at") || name == "since" {
            t(OLD)
        } else {
            t(&format!("{table}-{name}-{seq}"))
        };
        names.push(name.clone());
        values.push(v);
    }
    let quoted: Vec<String> = names.iter().map(|n| format!("\"{n}\"")).collect();
    let marks: Vec<String> = (1..=names.len()).map(|k| format!("?{k}")).collect();
    let sql = format!("INSERT INTO \"{table}\" ({}) VALUES ({})", quoted.join(", "), marks.join(", "));
    conn.execute(&sql, rusqlite::params_from_iter(values.iter()))
        .map_err(|e| anyhow::anyhow!("legacy fixture: inserting into {table}: {e}"))?;
    Ok(true)
}

/// The parts registered before slice I4 (`identity.v1.store` and every part
/// after it left out): the schema of a hub from before the identity parts,
/// which is the store I4 upgrades. `all` is normally
/// `ua_tools::schema_parts()`.
pub fn parts_before_i4(all: Vec<Part>) -> Vec<Part> {
    let end = all.iter().position(|p| p.name == ua_store::principals::STORE_PART_NAME).unwrap_or(all.len());
    all.into_iter().take(end).collect()
}

/// The parts registered before slice I5a (`identity.v1.tools.credentials`
/// and every part after it left out): a store with I4's principal ids, which
/// is the store I5a upgrades.
pub fn parts_before_i5a(all: Vec<Part>) -> Vec<Part> {
    let end = all
        .iter()
        .position(|p| p.name == ua_store::principal_refs::CREDENTIALS_PART_NAME)
        .unwrap_or(all.len());
    all.into_iter().take(end).collect()
}

/// The parts registered before slice I5b (`identity.v1.tools.work` and
/// every part after it left out): a store with I4's ids and I5a's
/// credential ids, which is the store I5b upgrades.
pub fn parts_before_i5b(all: Vec<Part>) -> Vec<Part> {
    let end =
        all.iter().position(|p| p.name == ua_store::principal_refs::WORK_PART_NAME).unwrap_or(all.len());
    all.into_iter().take(end).collect()
}

/// The parts registered before slice I6 (`identity.v1.backfill` and every
/// part after it left out): a store with I4's principal ids and every I5
/// reference column, which is the store I6 upgrades.
pub fn parts_before_i6(all: Vec<Part>) -> Vec<Part> {
    let end = all
        .iter()
        .position(|p| p.name == ua_store::principal_backfill::BACKFILL_PART_NAME)
        .unwrap_or(all.len());
    all.into_iter().take(end).collect()
}

/// Insert one row as [`build`] does: `cols` given, every other `NOT NULL`
/// column without a default filled with a placeholder. Returns the rowid.
pub fn insert(conn: &Connection, table: &str, cols: &[(&str, Value)]) -> anyhow::Result<i64> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1_000_000);
    let mut seq = SEQ.fetch_add(1000, std::sync::atomic::Ordering::Relaxed);
    if !row(conn, &mut seq, table, cols)? {
        anyhow::bail!("{table} does not exist");
    }
    Ok(conn.last_insert_rowid())
}

/// Build the populated legacy store at `path` with `parts`. With the I4
/// parts among them the build fails: the fixture's case-variant pairs are
/// exactly what the org-local name keys refuse. Retired parts
/// ([`Part::retired_with`]) are applied as the builds of that time did.
pub fn build(path: &Path, parts: &[Part]) -> anyhow::Result<Built> {
    let parts: Vec<Part> = parts.iter().map(|p| p.as_released()).collect();
    let db = Db::open(path, &parts)?;
    let mut built = Built::default();
    db.write(|tx| {
        // The forget comes first, so the reused row below is a later registration.
        // It is a pre-#2887 row: its payload carries the string `actor` those
        // builds wrote, which the stamping writer now refuses (`#3008`), so the
        // chain is written directly the way such a row came to exist.
        let payload = json!({
            "kind": "lifecycle.forgotten", "agent": REUSED, "reason": "fixture", "actor": "operator"
        });
        let payload_str = ua_core::canonical::to_string(&payload);
        let ulid = "01LEGFX00000000000000001";
        let created_at = ua_core::time::now();
        let entry_hash = ua_store::ledger::compute_entry_hash_v2(
            Some(ua_store::ledger::GENESIS_HASH),
            ulid,
            "agent.lifecycle",
            &payload_str,
            Some("operator"),
            None,
            None,
            &created_at,
            None,
            ua_core::DEFAULT_ORG,
        );
        tx.execute(
            "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 2)",
            rusqlite::params![
                ulid,
                "agent.lifecycle",
                payload_str,
                "operator",
                created_at,
                ua_store::ledger::GENESIS_HASH,
                entry_hash,
                ua_core::DEFAULT_ORG
            ],
        )?;
        fill(tx, &mut built)?;
        Ok(())
    })?;
    Ok(built)
}

fn fill(conn: &Connection, built: &mut Built) -> anyhow::Result<()> {
    let mut seq = 0u64;
    let mut put = |table: &'static str, cols: Cols<'_>| -> anyhow::Result<()> {
        if row(conn, &mut seq, table, cols)? {
            if !built.filled.contains(&table) {
                built.filled.push(table);
            }
        } else if !built.skipped.contains(&table) {
            built.skipped.push(table);
        }
        Ok(())
    };

    // §1.1 principals.
    let agents =
        [(AGENT, OLD), (LEAD, OLD), (AGENT_A, OLD), (AGENT_B, OLD), (ODD_AGENT, OLD), (REUSED, LATER)];
    for (label, created) in agents {
        put(
            "agents",
            &[
                ("label", t(label)),
                ("kind", t("claude")),
                ("known", i(1)),
                ("created_at", t(created)),
                ("updated_at", t(created)),
            ],
        )?;
    }
    for node in [NODE, NODE_A, NODE_B, ODD_NODE] {
        put(
            "nodes",
            &[("node", t(node)), ("agent", t(AGENT)), ("registered_at", t(OLD)), ("updated_at", t(OLD))],
        )?;
    }

    // Work: tasks first, the parent of several references.
    put(
        "tasks",
        &[("title", t("legacy task")), ("claimed_by", t(AMBIGUOUS_REF.2)), ("current_run_agent", t(AGENT))],
    )?;
    put("tasks", &[("title", t("second legacy task")), ("claimed_by", t(AGENT))])?;
    let task: i64 = conn.query_row("SELECT MIN(id) FROM tasks", [], |r| r.get(0))?;

    // §1.1 keys led by a name.
    put(
        "agent_lifecycle",
        &[("agent", t(AGENT)), ("state", t("active")), ("action", t("register")), ("actor", t("operator"))],
    )?;
    put(
        "session_profiles",
        &[("identity", t(AGENT)), ("session_key", t("s-1")), ("profile", t("developer"))],
    )?;
    put(
        "node_claim_ops",
        &[
            ("node", t(NODE)),
            ("op_id", t("op-1")),
            ("identity", t(AGENT)),
            ("issued_at", i(1)),
            ("state", t("pending")),
            ("fence_expires_at", i(1)),
        ],
    )?;
    put(
        "node_acceptance",
        &[
            ("node", t(NODE)),
            ("run_id", t("run-1")),
            ("agent", t(AGENT)),
            ("state", t("pending")),
            ("started_by", t("operator")),
        ],
    )?;
    put("harness_config_report_window", &[("node", t(NODE)), ("window_start", t(OLD))])?;
    put("org_role_grants", &[("label", t(AGENT)), ("role", t("member")), ("added_by", t("operator"))])?;
    put(
        "offices",
        &[
            ("id", t("office-1")),
            ("slug", t("office-1")),
            ("name", t("Office")),
            ("profiles", t("[\"developer\"]")),
        ],
    )?;
    put(
        "org_seats",
        &[
            ("label", t(AGENT)),
            ("office_id", t("office-1")),
            ("profile", t("developer")),
            ("agent_kind", t("local")),
        ],
    )?;
    put("org_service_identities", &[("label", t(AGENT))])?;
    put("zulip_fetch_cursors", &[("agent_label", t(AGENT)), ("channel", t("general")), ("topic", t("t"))])?;
    // Human credentials, keyed by a human label (no principal table yet).
    put("ui_sessions", &[("id_hash", t("ui-1")), ("label", t("operator"))])?;
    put("passkeys", &[("cred_id", t("cred-1")), ("label", t("operator"))])?;
    put("webauthn_states", &[("id_hash", t("wa-1")), ("kind", t("login")), ("label", t("operator"))])?;
    put(
        "login_links",
        &[("token_hash", t("ll-1")), ("label", t("operator")), ("created_by", t("operator"))],
    )?;

    // §1.2 credentials and sessions.
    put(
        "agent_tokens",
        &[("agent_label", t(AGENT)), ("token_hash", t("fixture-token-hash")), ("issued_by", t("operator"))],
    )?;
    put(
        "agent_sessions",
        &[("id", t("sess-1")), ("agent", t(AGENT)), ("kind", t("claude")), ("task_id", i(task))],
    )?;
    put(
        "session_credentials",
        &[
            ("credential_id", t("cred-1")),
            ("agent_label", t(AGENT)),
            ("node", t(NODE)),
            ("tools_json", t("[]")),
            ("issued_by", t("operator")),
        ],
    )?;
    put("session_handoff_notes", &[("session_id", t("sess-1")), ("agent", t(AGENT))])?;
    put("session_wake", &[("session_id", t("sess-1")), ("node", t(NODE))])?;
    put(
        "session_wake_offers",
        &[("offer_id", t("offer-1")), ("session_id", t("sess-1")), ("node", t(NODE))],
    )?;
    put("oauth_grants", &[("family_id", t("fam-1")), ("subject", t(AGENT)), ("approved_by", t("operator"))])?;
    put("oauth_codes", &[("code_hash", t("code-1")), ("family_id", t("fam-1")), ("subject", t(AGENT))])?;
    // A pending authorization request (no label; the copy deletes it).
    put("oauth_requests", &[("id_hash", t("req-1")), ("params", t("{}"))])?;
    put(
        "oauth_tokens",
        &[
            ("token_hash", t("tok-1")),
            ("kind", t("access")),
            ("family_id", t("fam-1")),
            ("subject", t(AGENT)),
        ],
    )?;

    // Nodes, leases and queues.
    put(
        "node_dispatch",
        &[
            ("id", t("nd-1")),
            ("node", t(DANGLING_NODE_REF.2)),
            ("agent", t(AGENT)),
            ("created_by", t("operator")),
        ],
    )?;
    put(
        "node_dispatch",
        &[("id", t("nd-2")), ("node", t(NODE)), ("agent", t(AGENT)), ("created_by", t("operator"))],
    )?;
    put("node_command", &[("item_id", t("nd-2")), ("owner_agent", t(AGENT))])?;
    put(
        "node_command_notice",
        &[("item_id", t("nd-2")), ("attempt", i(1)), ("terminal", t("finished")), ("owner_agent", t(AGENT))],
    )?;
    put(
        "dispatch_runs",
        &[
            ("run_id", t("run-1")),
            ("task_id", i(task)),
            ("agent_label", t(AGENT)),
            ("state", t("finished")),
            ("actor", t("operator")),
        ],
    )?;
    put(
        "dispatch_receipts",
        &[("run_id", t("run-1")), ("task_id", i(task)), ("agent_label", t(AGENT)), ("reported_by", t(AGENT))],
    )?;
    put("task_holds", &[("root_task_id", i(task)), ("mode", t("pause")), ("created_by", t("operator"))])?;
    let hold: i64 = conn.query_row("SELECT MIN(id) FROM task_holds", [], |r| r.get(0))?;
    put(
        "task_hold_members",
        &[
            ("hold_id", i(hold)),
            ("task_id", i(task)),
            ("status_at_hold", t("doing")),
            ("cancelled_run_agent", t(AGENT)),
        ],
    )?;

    // Delegation and approvals.
    let to = DANGLING_AGENT_REF.2;
    put(
        "delegations",
        &[("from_agent", t(AGENT)), ("to_agent", t(to)), ("task_id", i(task)), ("task_spec", t("spec"))],
    )?;
    put(
        "delegations",
        &[("from_agent", t(AGENT)), ("to_agent", t(LEAD)), ("task_id", i(task)), ("task_spec", t("spec"))],
    )?;
    put("approvals", &[("tool", t("fs_write")), ("requested_by", t(AGENT)), ("resolved_by", t(LEAD))])?;
    let approval: i64 = conn.query_row("SELECT MIN(id) FROM approvals", [], |r| r.get(0))?;
    put(
        "deliverables",
        &[("task_id", i(task)), ("kind", t("file")), ("title", t("legacy file")), ("created_by", t(AGENT))],
    )?;
    let deliverable: i64 = conn.query_row("SELECT MIN(id) FROM deliverables", [], |r| r.get(0))?;
    put(
        "deliverable_revisions",
        &[
            ("deliverable_id", i(deliverable)),
            ("rev_no", i(1)),
            ("identity", t(&"a".repeat(64))),
            ("producer", t(AGENT)),
        ],
    )?;
    let revision: i64 = conn.query_row("SELECT MIN(id) FROM deliverable_revisions", [], |r| r.get(0))?;
    put(
        "deliverable_files",
        &[("revision_id", i(revision)), ("source_path", t("out/report.md")), ("size_bytes", i(1))],
    )?;
    put(
        "deliverable_releases",
        &[
            ("approval_id", i(approval)),
            ("revision_id", i(revision)),
            ("requester", t(AGENT)),
            ("approver", t(LEAD)),
            // A pending release holds its payload until it completes.
            ("payload", Value::Blob(b"legacy".to_vec())),
        ],
    )?;

    // Messaging and ingress.
    put(
        "message_index",
        &[
            ("message_id", t("m-1")),
            ("recipient", t(AGENT)),
            ("sender", t(LEAD)),
            ("act", t("inform")),
            ("conversation_id", t("c-1")),
            ("event_seq", i(1)),
        ],
    )?;
    put(
        "relay_messages",
        &[("target", t(AGENT)), ("verdict", t("pass")), ("status", t("draft")), ("requested_by", t(AGENT))],
    )?;
    put("notify_outbox", &[("kind", t("notify")), ("agent", t(AGENT)), ("status", t("pending"))])?;
    put("pending_notifications", &[("agent", t(AGENT))])?;
    put("zulip_sends", &[("agent_label", t(AGENT)), ("status", t("sent"))])?;
    put("vault_ingest_ledger", &[("path", t("inbox/note.md")), ("agent", t(AGENT))])?;

    // Ownership.
    put(
        "routines",
        &[
            ("title", t("legacy routine")),
            ("trigger", t("api")),
            ("concurrency", t("skip")),
            ("catch_up", t("none")),
            ("owner", t(AGENT)),
        ],
    )?;
    put(
        "workflow_runs",
        &[("run_id", t("wf-1")), ("owner", t(AGENT)), ("status", t("done")), ("task_id", i(task))],
    )?;
    put("plans", &[("id", t("plan-1")), ("goal", t("legacy plan")), ("author", t(AGENT))])?;
    put("plan_steps", &[("plan_id", t("plan-1")), ("step_idx", i(0)), ("owner", t(AGENT))])?;
    put("memory", &[("id", t("mem-1")), ("content", t("legacy note")), ("author", t(AGENT))])?;
    put(
        "skill_assignments",
        &[
            ("skill_name", t("review")),
            ("target_type", t("agent")),
            ("target", t(AGENT)),
            ("assigned_by", t("operator")),
        ],
    )?;
    conn.execute(
        "UPDATE orgs SET memory_consolidator_label = ?1 WHERE id = ?2",
        rusqlite::params![AGENT, ua_core::DEFAULT_ORG],
    )?;

    // Harness config.
    put("harness_config_proposals", &[("id", t("hcp-1")), ("node", t(NODE)), ("agent", t(AGENT))])?;
    put("harness_config_drift", &[("node", t(NODE))])?;
    Ok(())
}
