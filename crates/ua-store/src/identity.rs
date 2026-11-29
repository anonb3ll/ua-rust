//! Identity-migration groundwork (`docs/identity-migration.md`, slice I3):
//! the rehearsal marker, the read-only identity preflight and the census
//! `ua org rehearsal-check` compares across a migration.
//!
//! Nothing here adds a schema part. The marker is the `ledger_meta` key
//! [`REHEARSAL_KEY`] (open question 13 of the design: there is no `meta`
//! table). Every query reads whole columns and does the matching in Rust, so
//! no label-keyed predicate is added (the label-key ratchet,
//! `docs/identity-migration.md` slice I2).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, bail};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};

use ua_core::names::{self, NameKind};

use crate::backup::open_read_only;

/// The `ledger_meta` key that marks a store as an identity-migration
/// rehearsal copy. `ua serve` refuses a store where it is set to a non-zero
/// value ([`refuse_serving_rehearsal`]).
pub const REHEARSAL_KEY: &str = "rehearsal";

fn table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |_| Ok(true))
        .optional()
        .map(|o| o.unwrap_or(false))
}

fn columns(conn: &Connection, table: &str) -> rusqlite::Result<BTreeSet<String>> {
    let mut stmt = conn.prepare("SELECT name FROM pragma_table_info(?1)")?;
    let names = stmt.query_map([table], |r| r.get::<_, String>(0))?.collect::<Result<BTreeSet<_>, _>>()?;
    Ok(names)
}

/// Whether the store carries the rehearsal marker. A store without
/// `ledger_meta` carries none.
pub fn is_rehearsal(conn: &Connection) -> anyhow::Result<bool> {
    if !table_exists(conn, "ledger_meta")? {
        return Ok(false);
    }
    let v: Option<i64> = conn
        .query_row("SELECT value FROM ledger_meta WHERE key = ?1", [REHEARSAL_KEY], |r| r.get(0))
        .optional()?;
    Ok(v.is_some_and(|v| v != 0))
}

/// Set the rehearsal marker. Refuses a store without `ledger_meta` (not a hub
/// store). The copy is never served afterwards, so the marker is never
/// cleared by any command: to serve real data, restore the original backup.
pub fn mark_rehearsal(conn: &Connection) -> anyhow::Result<()> {
    if !table_exists(conn, "ledger_meta")? {
        bail!("the database has no ledger_meta table, so it is not a hub store; refusing to mark it");
    }
    conn.execute(
        "INSERT INTO ledger_meta (key, value) VALUES (?1, 1) ON CONFLICT(key) DO UPDATE SET value = 1",
        [REHEARSAL_KEY],
    )?;
    Ok(())
}

/// Whether the database file at `path` carries the rehearsal marker, read
/// through a read-only connection. A missing file carries none.
pub fn rehearsal_marker_at(path: &Path) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
        Ok(_) => {}
    }
    let conn = open_read_only(path)?;
    is_rehearsal(&conn)
}

/// Refuse to serve a rehearsal copy. Called before the serving open applies
/// any schema part, so a refused serve has written nothing.
pub fn refuse_serving_rehearsal(path: &Path) -> anyhow::Result<()> {
    if rehearsal_marker_at(path)? {
        bail!(
            "ua serve refuses the database {}: it is an identity-migration rehearsal copy (ledger_meta key \
             `{REHEARSAL_KEY}` is set by `ua org rehearsal-create`). A rehearsal copy is never served. Point \
             UA_HOME (or db_path) at the hub's own home, or restore a backup of the serving store with \
             `ua restore`; never a backup taken from a rehearsal copy",
            path.display()
        );
    }
    Ok(())
}

/// Refuse to open a rehearsal copy as a hub (`Hub::open_with`: `ua mcp`,
/// `ua call`, `ua tools`, `ua token`, `ua login-link`, `ua init`,
/// `ua evidence`, `ua import`). Checked read-only, before any part is
/// applied. Only the `ua org` commands, `ua doctor` and `ua backup` read a
/// rehearsal copy; none of them goes through a hub open.
pub fn refuse_opening_rehearsal(path: &Path) -> anyhow::Result<()> {
    if rehearsal_marker_at(path)? {
        bail!(
            "refusing to open the database {} as a hub: it is an identity-migration rehearsal copy (ledger_meta \
             key `{REHEARSAL_KEY}` is set by `ua org rehearsal-create`). No hub command runs on a rehearsal \
             copy; only `ua org identity-preflight`, `ua org rehearsal-check`, `ua doctor` and `ua backup` read \
             it. Point UA_HOME (or db_path) at the hub's own home",
            path.display()
        );
    }
    Ok(())
}

/// What the unknown-part fence decides for this store, read without opening
/// it as a hub: the parts it records that `known` does not name. A non-empty
/// list means every hub open of this build refuses the store
/// (`docs/identity-migration.md`, section 5 step 5).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FenceReport {
    pub refuses: bool,
    pub unknown_parts: Vec<String>,
}

/// [`FenceReport`] for the database file at `path`, read-only.
pub fn fence_at(path: &Path, known: &[&str]) -> anyhow::Result<FenceReport> {
    let conn = open_read_only(path)?;
    let unknown_parts = crate::schema::unknown_parts(&conn, known)?;
    Ok(FenceReport { refuses: !unknown_parts.is_empty(), unknown_parts })
}

// --- preflight ---------------------------------------------------------------

/// A principal table keyed by a name.
struct Principal {
    resource: &'static str,
    table: &'static str,
    column: &'static str,
    kind: NameKind,
}

const PRINCIPALS: &[Principal] = &[
    Principal { resource: "agent", table: "agents", column: "label", kind: NameKind::Agent },
    Principal { resource: "node", table: "nodes", column: "node", kind: NameKind::Node },
];

/// A column that refers to a principal by name and carries a credential,
/// ownership, work or authority (`docs/identity-migration.md` §1.2).
struct Reference {
    table: &'static str,
    column: &'static str,
    resource: &'static str,
    /// The column holding the row's organization; `None` when the table has
    /// none, in which case the reference is matched hub-wide.
    org: Option<&'static str>,
    /// A code-defined restriction on which rows refer to this resource.
    only: Option<&'static str>,
}

const fn agent_ref(table: &'static str, column: &'static str) -> Reference {
    Reference { table, column, resource: "agent", org: Some("org_id"), only: None }
}

const fn node_ref(table: &'static str, column: &'static str) -> Reference {
    Reference { table, column, resource: "node", org: Some("org_id"), only: None }
}

/// A human's credential, keyed by a label and no organization. No principal
/// table holds people until `#2791`, so such a reference resolves only as
/// `no_membership_yet` (a configured human label) or is `dangling`.
const fn person_ref(table: &'static str, column: &'static str) -> Reference {
    Reference { table, column, resource: "person", org: None, only: None }
}

/// The §1.2 references, plus the §1.1 tables whose key leads with a principal
/// name but that are not the principal table itself.
const REFERENCES: &[Reference] = &[
    // §1.1 keys led by a name.
    agent_ref("agent_lifecycle", "agent"),
    agent_ref("session_profiles", "identity"),
    node_ref("node_claim_ops", "node"),
    node_ref("node_acceptance", "node"),
    node_ref("harness_config_report_window", "node"),
    agent_ref("org_role_grants", "label"),
    agent_ref("org_seats", "label"),
    agent_ref("org_service_identities", "label"),
    agent_ref("zulip_fetch_cursors", "agent_label"),
    // Credentials and sessions.
    agent_ref("agent_tokens", "agent_label"),
    agent_ref("agent_sessions", "agent"),
    agent_ref("session_credentials", "agent_label"),
    node_ref("session_credentials", "node"),
    agent_ref("session_handoff_notes", "agent"),
    node_ref("session_wake", "node"),
    node_ref("session_wake_offers", "node"),
    agent_ref("oauth_codes", "subject"),
    agent_ref("oauth_grants", "subject"),
    agent_ref("oauth_tokens", "subject"),
    // Nodes, leases and queues.
    agent_ref("nodes", "agent"),
    node_ref("node_dispatch", "node"),
    agent_ref("node_dispatch", "agent"),
    agent_ref("node_claim_ops", "identity"),
    agent_ref("node_acceptance", "agent"),
    agent_ref("node_command", "owner_agent"),
    agent_ref("node_command_notice", "owner_agent"),
    agent_ref("dispatch_runs", "agent_label"),
    agent_ref("dispatch_receipts", "agent_label"),
    agent_ref("tasks", "claimed_by"),
    agent_ref("tasks", "current_run_agent"),
    agent_ref("task_hold_members", "cancelled_run_agent"),
    // Delegation and approvals.
    agent_ref("delegations", "from_agent"),
    agent_ref("delegations", "to_agent"),
    agent_ref("approvals", "requested_by"),
    agent_ref("approvals", "resolved_by"),
    agent_ref("deliverable_releases", "requester"),
    agent_ref("deliverable_releases", "approver"),
    // Messaging and ingress.
    agent_ref("message_index", "recipient"),
    agent_ref("message_index", "sender"),
    agent_ref("relay_messages", "target"),
    agent_ref("relay_messages", "requested_by"),
    agent_ref("notify_outbox", "agent"),
    agent_ref("pending_notifications", "agent"),
    agent_ref("zulip_sends", "agent_label"),
    agent_ref("vault_ingest_ledger", "agent"),
    // Ownership.
    agent_ref("routines", "owner"),
    agent_ref("workflow_runs", "owner"),
    agent_ref("plan_steps", "owner"),
    agent_ref("memory", "author"),
    Reference {
        table: "skill_assignments",
        column: "target",
        resource: "agent",
        org: Some("org_id"),
        only: Some("target_type = 'agent'"),
    },
    Reference {
        table: "orgs",
        column: "memory_consolidator_label",
        resource: "agent",
        org: Some("id"),
        only: None,
    },
    // Harness config.
    node_ref("harness_config_proposals", "node"),
    agent_ref("harness_config_proposals", "agent"),
    node_ref("harness_config_drift", "node"),
    // §1.1 human credentials.
    person_ref("ui_sessions", "label"),
    person_ref("passkeys", "label"),
    person_ref("webauthn_states", "label"),
    person_ref("login_links", "label"),
];

/// Values that name no principal by design and are never counted as a
/// reference.
const NOT_A_PRINCIPAL: &[&str] = &["", "system"];

/// Whether a stored name passes the rule for a new name of `kind`
/// ([`ua_core::names::clean_name`]: §3 for agents, the node rule for nodes)
/// exactly as stored. `clean_name` trims surrounding whitespace, so a stored
/// name that only passes once trimmed does not conform: the unique index and
/// every lookup see the stored bytes.
fn conforms(kind: NameKind, stored: &str) -> bool {
    names::clean_name(kind, "name", stored).is_ok_and(|clean| clean == stored)
}

/// One finding: how many distinct names (or name groups) and how many rows.
/// `names` is filled only when the caller asked for names, and is never
/// serialized when empty.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub count: u64,
    pub rows: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
}

impl Finding {
    fn add(&mut self, rows: u64, name: Option<String>) {
        self.count += 1;
        self.rows += rows;
        if let Some(n) = name {
            self.names.push(n);
        }
    }
}

/// The findings for one principal table.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ResourceFindings {
    pub resource: &'static str,
    pub table: &'static str,
    pub column: &'static str,
    pub rows: u64,
    /// Names spelled two or more ways that differ only in letter case, in one
    /// organization: `count` is the number of such groups, `rows` the rows in
    /// them. The future unique index `(org_id, name COLLATE NOCASE)` refuses
    /// every one.
    pub case_collisions: Finding,
    /// Names outside the charset (§3 for agents, the node rule for nodes),
    /// including a stored value that is not text.
    pub nonconforming: Finding,
}

/// The findings for one referring column.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ReferenceFindings {
    pub table: &'static str,
    pub column: &'static str,
    pub resource: &'static str,
    /// Rows holding a name (not `NULL`, empty or `system`).
    pub rows: u64,
    /// References that name no agent but resolve to a person, so they
    /// resolve once people have memberships (`#2791`), counted per branch
    /// that forgave them. May remain at I4.
    pub no_membership_yet: NoMembershipYet,
    /// Names that match no principal of their organization, even ignoring
    /// letter case, and resolve to no person. Blocks.
    pub dangling: Finding,
    /// Names that match two or more principal rows ignoring letter case (a
    /// reference into a case collision). Blocks.
    pub ambiguous: Finding,
}

/// The two ways a reference with no agent row resolves to a person, counted
/// apart (never summed), so an auditor sees why each label was forgiven.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct NoMembershipYet {
    /// A configured human identity (`ua_org::authz::person_labels`).
    pub person_identity: Finding,
    /// A configured authority label that is not a human identity (a
    /// lifecycle operator) and that the org registry grants a role
    /// (`org_role_grants`) in the reference's organization: the membership
    /// that grant materialises is the person it names.
    pub operator_seat: Finding,
}

/// The configured labels the preflight classifies with, read through
/// `ua_org::authz` by the caller.
#[derive(Debug, Clone, Default)]
pub struct ConfiguredLabels {
    /// The configured people (human identities).
    pub people: Vec<String>,
    /// Every configured authority label: the people and the lifecycle
    /// operators.
    pub authority: Vec<String>,
}

/// The identity-migration readiness of one store. Read-only.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct IdentityPreflight {
    /// No case collision, no non-conforming name and no `dangling` or
    /// `ambiguous` reference: the budget for slice I4. `no_membership_yet`
    /// and forget-and-reuse candidates are reported but do not block.
    pub ready: bool,
    pub resources: Vec<ResourceFindings>,
    pub references: Vec<ReferenceFindings>,
    /// Agent labels forgotten (`lifecycle.forgotten` in the ledger) and later
    /// registered again: under a label key the new agent inherits whatever
    /// still names the old one.
    pub forget_reuse: Finding,
    /// Tables the preflight knows that this store does not have.
    pub absent_tables: Vec<&'static str>,
    /// `table.column` pairs the preflight knows whose table exists but whose
    /// column does not.
    pub absent_columns: Vec<String>,
}

/// One resource's principals: by `(organization, lowercased name)`, each
/// spelling with its row count.
type Index = BTreeMap<(String, String), Vec<(String, u64)>>;

/// A stored name: its text, or, for a value of another type (which no
/// validator accepts), a printable stand-in that never shows its content.
fn name_of(v: Value) -> Result<String, String> {
    match v {
        Value::Text(s) => Ok(s),
        Value::Integer(_) => Err("<integer>".to_string()),
        Value::Real(_) => Err("<real>".to_string()),
        Value::Blob(b) => Err(format!("<blob of {} bytes>", b.len())),
        Value::Null => Err("<null>".to_string()),
    }
}

fn org_of(v: Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::Text(s) => Some(s),
        Value::Integer(n) => Some(n.to_string()),
        Value::Real(f) => Some(f.to_string()),
        Value::Blob(b) => Some(hex::encode(b)),
    }
}

/// Run the preflight on `conn`. `labels` are the configured people and
/// authority labels (from `ua_org::authz`), matched exactly as the hub matches
/// them. A reference that names no agent is `no_membership_yet` only when it
/// resolves to a person: a configured person (`person_identity`), or a
/// configured authority label the org registry grants a role in that
/// organization (`operator_seat`). Every other one is `dangling`. With
/// `with_names`, every finding lists the names it counts; without it the
/// report carries counts only.
pub fn identity_preflight(
    conn: &Connection,
    labels: &ConfiguredLabels,
    with_names: bool,
) -> anyhow::Result<IdentityPreflight> {
    let role_grants = role_grants(conn)?;
    let mut absent_tables = Vec::new();
    let mut absent_columns = Vec::new();
    let mut resources = Vec::new();
    let mut by_org: BTreeMap<&'static str, Index> = BTreeMap::new();
    let mut hub_wide: BTreeMap<&'static str, BTreeMap<String, usize>> = BTreeMap::new();

    for p in PRINCIPALS {
        if !table_exists(conn, p.table)? {
            absent_tables.push(p.table);
            continue;
        }
        let cols = columns(conn, p.table)?;
        let org = if cols.contains("org_id") { "org_id" } else { "'default'" };
        let sql = format!(
            "SELECT {org}, {col}, COUNT(*) FROM {table} WHERE {col} IS NOT NULL GROUP BY 1, 2",
            col = p.column,
            table = p.table
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, Value>(0)?, r.get::<_, Value>(1)?, r.get::<_, i64>(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut findings = ResourceFindings {
            resource: p.resource,
            table: p.table,
            column: p.column,
            rows: 0,
            case_collisions: Finding::default(),
            nonconforming: Finding::default(),
        };
        let index = by_org.entry(p.resource).or_default();
        let wide = hub_wide.entry(p.resource).or_default();
        for (org, name, n) in rows {
            let n = u64::try_from(n).unwrap_or(0);
            findings.rows += n;
            let name = match name_of(name) {
                Ok(name) => name,
                Err(shown) => {
                    findings.nonconforming.add(n, with_names.then_some(shown));
                    continue;
                }
            };
            if !conforms(p.kind, &name) {
                findings.nonconforming.add(n, with_names.then(|| name.clone()));
            }
            let org = org_of(org).unwrap_or_default();
            index.entry((org, name.to_ascii_lowercase())).or_default().push((name.clone(), n));
            *wide.entry(name.to_ascii_lowercase()).or_default() += 1;
        }
        for ((_, folded), spellings) in index.iter() {
            if spellings.len() > 1 {
                let rows = spellings.iter().map(|(_, n)| n).sum();
                let names = with_names.then(|| {
                    let list: Vec<&str> = spellings.iter().map(|(s, _)| s.as_str()).collect();
                    format!("{folded}: {}", list.join(", "))
                });
                findings.case_collisions.add(rows, names);
            }
        }
        resources.push(findings);
    }

    let mut references = Vec::new();
    for r in REFERENCES {
        if !table_exists(conn, r.table)? {
            if !absent_tables.contains(&r.table) {
                absent_tables.push(r.table);
            }
            continue;
        }
        let cols = columns(conn, r.table)?;
        if !cols.contains(r.column) {
            absent_columns.push(format!("{}.{}", r.table, r.column));
            continue;
        }
        let org = r.org.filter(|c| cols.contains(*c));
        let org_expr = org.unwrap_or("NULL");
        let only = r.only.map(|w| format!(" AND {w}")).unwrap_or_default();
        let sql = format!(
            "SELECT {org_expr}, {col}, COUNT(*) FROM {table} WHERE {col} IS NOT NULL{only} GROUP BY 1, 2",
            col = r.column,
            table = r.table
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, Value>(0)?, row.get::<_, Value>(1)?, row.get::<_, i64>(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut findings = ReferenceFindings {
            table: r.table,
            column: r.column,
            resource: r.resource,
            rows: 0,
            no_membership_yet: NoMembershipYet::default(),
            dangling: Finding::default(),
            ambiguous: Finding::default(),
        };
        let empty_index = Index::new();
        let empty_wide = BTreeMap::new();
        let index = by_org.get(r.resource).unwrap_or(&empty_index);
        let wide = hub_wide.get(r.resource).unwrap_or(&empty_wide);
        for (row_org, name, n) in rows {
            let n = u64::try_from(n).unwrap_or(0);
            let name = match name_of(name) {
                Ok(name) => name,
                Err(shown) => {
                    findings.rows += n;
                    findings.dangling.add(n, with_names.then_some(shown));
                    continue;
                }
            };
            if NOT_A_PRINCIPAL.contains(&name.as_str()) {
                continue;
            }
            findings.rows += n;
            let folded = name.to_ascii_lowercase();
            let row_org = org_of(row_org);
            let matches = match &row_org {
                Some(o) => index.get(&(o.clone(), folded.clone())).map_or(0, Vec::len),
                None => wide.get(&folded).copied().unwrap_or(0),
            };
            let shown = with_names.then(|| name.clone());
            let person = r.resource != "node" && labels.people.contains(&name);
            let seat = r.resource != "node"
                && labels.authority.contains(&name)
                && role_grants.iter().any(|(o, l)| *l == folded && row_org.as_ref().is_none_or(|ro| ro == o));
            match matches {
                0 if person => findings.no_membership_yet.person_identity.add(n, shown),
                0 if seat => findings.no_membership_yet.operator_seat.add(n, shown),
                0 => findings.dangling.add(n, shown),
                1 => {}
                _ => findings.ambiguous.add(n, shown),
            }
        }
        references.push(findings);
    }

    let forget_reuse = forget_reuse(conn, with_names)?;
    let ready = resources.iter().all(|r| r.case_collisions.count == 0 && r.nonconforming.count == 0)
        && references.iter().all(|r| r.dangling.count == 0 && r.ambiguous.count == 0);
    Ok(IdentityPreflight { ready, resources, references, forget_reuse, absent_tables, absent_columns })
}

/// `(org_id, lowercased label)` of every org-registry role grant; none when
/// the registry is not in this store.
fn role_grants(conn: &Connection) -> anyhow::Result<BTreeSet<(String, String)>> {
    let mut out = BTreeSet::new();
    if !table_exists(conn, "org_role_grants")? {
        return Ok(out);
    }
    let mut stmt = conn.prepare("SELECT org_id, label FROM org_role_grants")?;
    for row in stmt.query_map([], |r| Ok((r.get::<_, Value>(0)?, r.get::<_, Value>(1)?)))? {
        let (org, label) = row?;
        if let (Some(org), Ok(label)) = (org_of(org), name_of(label)) {
            out.insert((org, label.to_ascii_lowercase()));
        }
    }
    Ok(out)
}

/// Agent labels that a `lifecycle.forgotten` event names and that an
/// `agents` row created after that event holds again (ignoring case).
fn forget_reuse(conn: &Connection, with_names: bool) -> anyhow::Result<Finding> {
    let mut out = Finding::default();
    if !table_exists(conn, "event_log")? || !table_exists(conn, "agents")? {
        return Ok(out);
    }
    let mut stmt = conn.prepare(
        "SELECT json_extract(payload, '$.agent'), created_at, ulid FROM event_log \
         WHERE channel = 'agent.lifecycle' AND json_extract(payload, '$.kind') = 'lifecycle.forgotten'",
    )?;
    // Per lowercased label, the earliest forget: its time and its event id.
    // Every candidate is found through a ledger forget event, so each one
    // names it (with `--names`); none rests on a guessed start.
    let mut forgotten: BTreeMap<String, (String, String)> = BTreeMap::new();
    for row in
        stmt.query_map([], |r| Ok((r.get::<_, Value>(0)?, r.get::<_, Value>(1)?, r.get::<_, Value>(2)?)))?
    {
        let (agent, at, ulid) = row?;
        // A value that is not text names no label (and no time).
        if let (Ok(agent), Ok(at), Ok(ulid)) = (name_of(agent), name_of(at), name_of(ulid)) {
            let e = forgotten.entry(agent.to_ascii_lowercase()).or_insert_with(|| (at.clone(), ulid.clone()));
            if at < e.0 {
                *e = (at, ulid);
            }
        }
    }
    if forgotten.is_empty() {
        return Ok(out);
    }
    let mut stmt = conn.prepare("SELECT label, created_at FROM agents")?;
    for row in stmt.query_map([], |r| Ok((r.get::<_, Value>(0)?, r.get::<_, Value>(1)?)))? {
        let (label, created) = row?;
        let (Ok(label), Ok(created)) = (name_of(label), name_of(created)) else {
            continue;
        };
        if let Some((at, ulid)) = forgotten.get(&label.to_ascii_lowercase())
            && created > *at
        {
            out.add(1, with_names.then(|| format!("{label} (forget event {ulid})")));
        }
    }
    Ok(out)
}

/// [`identity_preflight`] on the database file at `path`, through a read-only
/// connection (`SQLITE_OPEN_READ_ONLY` and `PRAGMA query_only`).
pub fn identity_preflight_at(
    path: &Path,
    labels: &ConfiguredLabels,
    with_names: bool,
) -> anyhow::Result<IdentityPreflight> {
    if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        bail!("database {} does not exist or is not a regular file", path.display());
    }
    let conn = open_read_only(path)?;
    identity_preflight(&conn, labels, with_names)
}

// --- census ------------------------------------------------------------------

/// Row count and organization distribution of one table. The distribution is
/// a SHA-256 over the sorted `org_id`/count pairs, so a report carries no
/// organization id.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TableCensus {
    pub rows: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orgs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_distribution: Option<String>,
}

/// Every ordinary table's [`TableCensus`], by table name. Virtual tables are
/// skipped (their module may not be loaded); their shadow tables are counted.
pub fn census(conn: &Connection) -> anyhow::Result<BTreeMap<String, TableCensus>> {
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
         AND sql NOT LIKE 'CREATE VIRTUAL TABLE%' ORDER BY name",
    )?;
    let tables = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
    let mut out = BTreeMap::new();
    for t in tables {
        let quoted = t.replace('"', "\"\"");
        let rows: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM \"{quoted}\""), [], |r| r.get(0))
            .with_context(|| format!("counting rows in {t}"))?;
        let (orgs, org_distribution) = if columns(conn, &t)?.contains("org_id") {
            let mut s = conn.prepare(&format!(
                "SELECT CAST(org_id AS TEXT), COUNT(*) FROM \"{quoted}\" GROUP BY 1 ORDER BY 1"
            ))?;
            let pairs = s
                .query_map([], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut h = Sha256::new();
            for (org, n) in &pairs {
                h.update(org.as_deref().unwrap_or("\u{0}NULL").as_bytes());
                h.update(b"\t");
                h.update(n.to_string().as_bytes());
                h.update(b"\n");
            }
            (Some(pairs.len() as u64), Some(hex::encode(h.finalize())))
        } else {
            (None, None)
        };
        out.insert(t, TableCensus { rows: u64::try_from(rows).unwrap_or(0), orgs, org_distribution });
    }
    Ok(out)
}

/// [`census`] on the database file at `path`, read-only.
pub fn census_at(path: &Path) -> anyhow::Result<BTreeMap<String, TableCensus>> {
    let conn = open_read_only(path)?;
    census(&conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_name_conforms_only_as_stored() {
        assert!(conforms(NameKind::Agent, "builder-1"));
        assert!(conforms(NameKind::Node, "1node.local_x"));
        for bad in ["agent.v2", "1builder", " builder-1", "builder-1 ", ""] {
            assert!(!conforms(NameKind::Agent, bad), "{bad:?}");
        }
        for bad in ["node one", "-node", " node-1"] {
            assert!(!conforms(NameKind::Node, bad), "{bad:?}");
        }
    }

    #[test]
    fn a_non_text_name_is_counted_not_fatal_and_references_split_three_ways() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label PRIMARY KEY, org_id TEXT NOT NULL, created_at TEXT);
             CREATE TABLE tasks (claimed_by, org_id TEXT NOT NULL);
             INSERT INTO agents VALUES ('builder-1', 'default', 't'), (x'00ff', 'default', 't'),
                                       (7, 'default', 't'), ('Builder-1', 'default', 't');
             INSERT INTO tasks VALUES ('operator', 'default'), ('ghost-1', 'default'), (x'01', 'default'),
                                      ('BUILDER-1', 'default'), ('builder-1', 'other'), ('system', 'default');",
        )
        .unwrap();
        let labels = ConfiguredLabels {
            people: vec!["operator".to_string()],
            authority: vec!["operator".to_string()],
        };
        let r = identity_preflight(&conn, &labels, false).unwrap();
        let agents = &r.resources[0];
        assert_eq!(agents.rows, 4);
        assert_eq!(agents.nonconforming.count, 2);
        assert_eq!((agents.case_collisions.count, agents.case_collisions.rows), (1, 2));
        let t = r.references.iter().find(|f| f.table == "tasks" && f.column == "claimed_by").unwrap();
        assert_eq!(t.rows, 5);
        assert_eq!(t.no_membership_yet.person_identity.count, 1);
        assert_eq!(t.no_membership_yet.operator_seat.count, 0);
        // `ghost-1`, the blob, and `builder-1` in an organization with no such agent.
        assert_eq!(t.dangling.count, 3);
        assert_eq!(t.ambiguous.count, 1);
        assert!(!r.ready);
        let named = identity_preflight(&conn, &labels, true).unwrap();
        let names = serde_json::to_string(&named).unwrap();
        assert!(names.contains("<blob of 2 bytes>") && !names.contains("00ff"), "{names}");
    }

    #[test]
    fn only_a_person_is_forgiven_and_the_branch_is_recorded() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label PRIMARY KEY, org_id TEXT NOT NULL, created_at TEXT);
             CREATE TABLE org_role_grants (org_id TEXT NOT NULL, label TEXT NOT NULL COLLATE NOCASE, role TEXT);
             CREATE TABLE approvals (requested_by, org_id TEXT NOT NULL);
             INSERT INTO org_role_grants VALUES ('default', 'seated-op', 'member'), ('other', 'elsewhere-op', 'member');
             INSERT INTO approvals VALUES ('operator', 'default'), ('lifecycle-op', 'default'),
                                          ('seated-op', 'default'), ('elsewhere-op', 'default'),
                                          ('stranger', 'default');",
        )
        .unwrap();
        let labels = ConfiguredLabels {
            people: vec!["operator".to_string()],
            authority: ["operator", "lifecycle-op", "seated-op", "elsewhere-op"].map(String::from).to_vec(),
        };
        let r = identity_preflight(&conn, &labels, true).unwrap();
        let a = r.references.iter().find(|f| f.table == "approvals" && f.column == "requested_by").unwrap();
        // A configured human identity: forgiven as a person.
        assert_eq!(a.no_membership_yet.person_identity.names, ["operator"]);
        // A lifecycle operator the registry grants a role here: forgiven as a seat.
        assert_eq!(a.no_membership_yet.operator_seat.names, ["seated-op"]);
        // A lifecycle operator with no role grant (or one only in another
        // organization), and an unconfigured label: dangling.
        let mut dangling = a.dangling.names.clone();
        dangling.sort();
        assert_eq!(dangling, ["elsewhere-op", "lifecycle-op", "stranger"]);
        assert!(!r.ready);
    }

    #[test]
    fn the_marker_round_trips_and_needs_ledger_meta() {
        let conn = Connection::open_in_memory().unwrap();
        assert!(!is_rehearsal(&conn).unwrap());
        assert!(mark_rehearsal(&conn).is_err());
        conn.execute_batch(crate::ledger::META_SCHEMA.sql).unwrap();
        assert!(!is_rehearsal(&conn).unwrap());
        mark_rehearsal(&conn).unwrap();
        mark_rehearsal(&conn).unwrap();
        assert!(is_rehearsal(&conn).unwrap());
    }
}
