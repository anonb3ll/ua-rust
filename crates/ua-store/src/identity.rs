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
/// through a read-only connection. A missing file (or dangling symlink)
/// carries none; symlinks to regular files are followed, while non-regular
/// targets (directories, FIFOs, devices) are refused.
pub fn rehearsal_marker_at(path: &Path) -> anyhow::Result<bool> {
    let meta = match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
        Ok(m) => m,
    };
    if !meta.file_type().is_file() {
        bail!("refusing to inspect non-regular file {}", path.display());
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

/// Hub-internal service sender labels (`docs/organization.md` §3, "Names the
/// hub keeps for itself"): the hub writes these directly into
/// `message_index.sender` via `send_system` without an `agents` row.
///
/// Exempt on `message_index.sender` only — never on recipients, task claims,
/// or any other principal reference.
pub fn is_hub_reserved_sender(name: &str) -> bool {
    name.eq_ignore_ascii_case("pr-watch")
        || (name.len() > 4 && name.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("hub-")))
}

/// Whether `name` is kept for the hub's own messages, so no new agent may
/// take it and no unverified caller may send as it: `system`, `pr-watch` and
/// everything starting with `hub-`, ignoring ASCII case. The whole prefix is
/// kept, so a hub sender added later is covered before it ships. The one rule
/// for every path that creates an agent label, for `message_send` and for the
/// importer; [`is_hub_reserved_sender`] is the narrower set the identity
/// report exempts on stored senders.
pub fn is_reserved_agent_label(name: &str) -> bool {
    name.eq_ignore_ascii_case("system")
        || name.eq_ignore_ascii_case("pr-watch")
        || name.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("hub-"))
}

/// The distinct labels [`is_reserved_agent_label`] keeps for the hub that an
/// agent already holds, in any organization: an agent row that is not retired,
/// or an active, unexpired managed token bound to no agent (a bound one speaks
/// as its agent's current label, whatever label the token row recorded). They
/// were stored before the rule and keep working; `ua doctor` lists them. A
/// default-organization token whose label `is_person` accepts is a person's,
/// not an agent's. Empty when the tables do not exist.
pub fn stored_reserved_labels(
    conn: &Connection,
    now: &str,
    is_person: impl Fn(&str) -> bool,
) -> rusqlite::Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let mut add = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> rusqlite::Result<()> {
        let mut stmt = conn.prepare(sql)?;
        let mut rows = stmt.query(params)?;
        while let Some(r) = rows.next()? {
            if let Value::Text(s) = r.get::<_, Value>(0)?
                && is_reserved_agent_label(&s)
                && !(r.get::<_, bool>(1)? && is_person(&s))
            {
                out.insert(s);
            }
        }
        Ok(())
    };
    if table_exists(conn, "agents")? {
        if table_exists(conn, "agent_lifecycle")? {
            let scoped = columns(conn, "agents")?.contains("org_id")
                && columns(conn, "agent_lifecycle")?.contains("org_id");
            let org = if scoped { "l.org_id = a.org_id AND" } else { "" };
            add(
                &format!(
                    "SELECT a.label, 0 FROM agents a WHERE NOT EXISTS (SELECT 1 FROM agent_lifecycle l \
                     WHERE {org} l.agent = a.label AND l.state = 'retired')"
                ),
                &[],
            )?;
        } else {
            add("SELECT label, 0 FROM agents", &[])?;
        }
    }
    if table_exists(conn, "agent_tokens")? {
        // A store not yet upgraded may have neither column: its tokens are
        // bound to no agent and all belong to the default organization.
        let cols = columns(conn, "agent_tokens")?;
        let unbound = if cols.contains("agent_id") { "agent_id IS NULL" } else { "1" };
        let default_org = if cols.contains("org_id") { "org_id = ?2" } else { "?2 IS NOT NULL" };
        add(
            &format!(
                "SELECT agent_label, {default_org} FROM agent_tokens WHERE status = 'active' \
                 AND (expires_at IS NULL OR expires_at > ?1) AND {unbound}"
            ),
            &[&now, &ua_core::DEFAULT_ORG],
        )?;
    }
    Ok(out)
}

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
    /// `blocking` is empty: no case collision, no non-conforming name, no
    /// `dangling` or `ambiguous` reference and no unpointable
    /// forget-and-reuse candidate (the budget for slice I4).
    pub ready: bool,
    /// The classes that stop the run, by name (keys of `classes`), in a
    /// fixed order. Empty exactly when `ready`.
    pub blocking: Vec<&'static str>,
    /// The classes the budget allows to remain, each with its own count
    /// (always all three keys): `person_identity` and `operator_seat` (the
    /// two `no_membership_yet` branches, never summed; they must reach 0 once
    /// I5 and I7 land) and `forget_reuse` (only as listed, pointable
    /// exceptions).
    pub allowed_remaining: BTreeMap<&'static str, u64>,
    /// Every class with its own counters and the reason it blocks or is
    /// allowed. Counts are never summed across classes.
    pub classes: BTreeMap<&'static str, ClassReport>,
    pub resources: Vec<ResourceFindings>,
    pub references: Vec<ReferenceFindings>,
    /// Agent labels forgotten (`lifecycle.forgotten` in the ledger) and later
    /// registered again: under a label key the new agent inherits whatever
    /// still names the old one. Each candidate names its forget event; one
    /// that cannot is in `forget_reuse.dangling` and blocks.
    pub forget_reuse: ForgetReuse,
    /// Tables the preflight knows that this store does not have.
    pub absent_tables: Vec<&'static str>,
    /// `table.column` pairs the preflight knows whose table exists but whose
    /// column does not.
    pub absent_columns: Vec<String>,
}

/// One budget class of the preflight: its own counters (`count` names or
/// groups, `rows` rows), whether it stops the run, and why.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ClassReport {
    pub count: u64,
    pub rows: u64,
    pub blocks: bool,
    pub reason: &'static str,
}

/// Forget-and-reuse candidates (`docs/identity-migration.md`, the I4
/// budget): an `agents` row whose label an earlier holder had.
///
/// A candidate is legitimate only when it is **pointable**: the latest
/// earlier ledger event for its label is a `lifecycle.forgotten` event, and
/// the candidate names it (`forget_events`, the event's `ulid`, a hub-minted
/// id that carries no name). A candidate whose latest earlier event is
/// another registration (`agent.agent.registered`) had a previous holder
/// that nothing forgot, so no event explains the reuse: it is counted in
/// `dangling`, which blocks. "Latest" is in ledger order (`event_log.seq`),
/// not timestamp order.
///
/// The events carry a label and no organization: the hub writes them to the
/// default organization, and outside it writes no label at all. So a
/// label-only event explains only a **default-organization** row. A row of
/// any other organization that such an event would explain is `dangling`:
/// the event may be another principal's, and a false "pointable" would let
/// I6 stamp an unknown start on a principal that was never a reuse. Such a row
/// that has its id already (`agents.agent_id`, given at birth since slice I4)
/// is no candidate at all: its own birth opened its name interval, and since
/// slice I9 the same label in the default organization is another agent.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ForgetReuse {
    /// Pointable candidates (rows).
    pub count: u64,
    pub rows: u64,
    /// One ledger event id (`event_log.ulid`) per pointable candidate: the
    /// forget event it names.
    pub forget_events: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// Candidates no forget event explains. Counted as `dangling`; blocks.
    pub dangling: Finding,
}

/// A registration event this close before an agent row's `created_at` is
/// read as that row's own registration, not an earlier holder's: the hub
/// stamps the row before it appends the event, and an imported hub may have
/// done it the other way round within a second.
const OWN_REGISTRATION_SLACK_S: i64 = 60;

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
            if NOT_A_PRINCIPAL.contains(&name.as_str())
                || (r.table == "message_index" && r.column == "sender" && is_hub_reserved_sender(&name))
            {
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
    let (classes, blocking, allowed_remaining) = budget(&resources, &references, &forget_reuse);
    Ok(IdentityPreflight {
        ready: blocking.is_empty(),
        blocking,
        allowed_remaining,
        classes,
        resources,
        references,
        forget_reuse,
        absent_tables,
        absent_columns,
    })
}

/// The budget classes, in report order: name, whether it blocks, why.
const CLASSES: &[(&str, bool, &str)] = &[
    (
        "case_collisions",
        true,
        "blocks: two rows of one organization spell one name in two letter cases; identity.v1.principals \
         refuses to add the org-local name key while one exists",
    ),
    (
        "nonconforming",
        true,
        "blocks: a stored name outside the charset (section 3 for agents, the node rule for nodes); resolve it \
         on the source store",
    ),
    (
        "dangling",
        true,
        "blocks: a reference that resolves to no principal of its organization, or a forget-and-reuse \
         candidate that names no ledger forget event",
    ),
    ("ambiguous", true, "blocks: a reference that matches two or more case variants of one name"),
    (
        "person_identity",
        false,
        "allowed for now (no_membership_yet): a configured human identity with no membership yet (#2791); \
         must reach 0 once I5 and I7 land",
    ),
    (
        "operator_seat",
        false,
        "allowed for now (no_membership_yet): a configured authority label the org registry grants a role, \
         with no membership yet (#2791); must reach 0 once I5 and I7 land",
    ),
    (
        "forget_reuse",
        false,
        "allowed only as a listed, pointable exception: each candidate names the ledger forget event that \
         freed its label (forget_reuse.forget_events); I6 records its interval with an unknown start",
    ),
];

type Budget = (BTreeMap<&'static str, ClassReport>, Vec<&'static str>, BTreeMap<&'static str, u64>);

/// Per-class counters, the blocking classes and the allowed remainder.
fn budget(resources: &[ResourceFindings], references: &[ReferenceFindings], reuse: &ForgetReuse) -> Budget {
    let sum =
        |fs: Vec<&Finding>| -> (u64, u64) { fs.iter().fold((0, 0), |(c, r), f| (c + f.count, r + f.rows)) };
    let mut classes = BTreeMap::new();
    let mut blocking = Vec::new();
    let mut allowed = BTreeMap::new();
    for (name, blocks, reason) in CLASSES {
        let (count, rows) = match *name {
            "case_collisions" => sum(resources.iter().map(|r| &r.case_collisions).collect()),
            "nonconforming" => sum(resources.iter().map(|r| &r.nonconforming).collect()),
            "dangling" => sum(references.iter().map(|r| &r.dangling).chain([&reuse.dangling]).collect()),
            "ambiguous" => sum(references.iter().map(|r| &r.ambiguous).collect()),
            "person_identity" => {
                sum(references.iter().map(|r| &r.no_membership_yet.person_identity).collect())
            }
            "operator_seat" => sum(references.iter().map(|r| &r.no_membership_yet.operator_seat).collect()),
            "forget_reuse" => (reuse.count, reuse.rows),
            _ => unreachable!("every class is counted"),
        };
        if *blocks && count > 0 {
            blocking.push(*name);
        }
        if !*blocks {
            allowed.insert(*name, count);
        }
        classes.insert(*name, ClassReport { count, rows, blocks: *blocks, reason });
    }
    (classes, blocking, allowed)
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

/// One forget-and-reuse candidate ([`ForgetReuse`]): an `agents` row whose
/// label an earlier holder had, named by its rowid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReuseCandidate {
    /// The candidate's `agents` rowid.
    pub rowid: i64,
    /// Its label, as stored.
    pub label: String,
    /// The ledger forget event (`event_log.ulid`) that explains the reuse:
    /// `Some` only for a **pointable** candidate. `None` means no forget
    /// event explains it (an earlier holder that nothing forgot, or a row
    /// outside the default organization), which counts as `dangling`.
    pub forget_event: Option<String>,
    /// A row outside the default organization that has its `agent_id`. The
    /// backfill mints every missing id before it reads this list, so it
    /// tells nothing apart there; only the preflight reads it.
    pub has_own_id: bool,
}

/// The forget-and-reuse candidates ([`ForgetReuse`]), in `agents` rowid
/// order. An `agents` row is a candidate when the ledger has, for its label
/// (ignoring case), a `lifecycle.forgotten` event at or before the row's
/// `created_at`, or an `agent.agent.registered` event more than
/// [`OWN_REGISTRATION_SLACK_S`] before it (an earlier holder). The latest
/// such event in ledger order (`seq`, not timestamp) decides: a forget makes
/// a default-organization candidate pointable and is named; a registration
/// leaves it unexplained (`dangling`). A candidate in another organization is
/// always `dangling`: the events are label-only (see [`ForgetReuse`]). The
/// preflight's budget (slice I4) and the backfill (slice I6,
/// `crate::principal_backfill`) both read this one list; the budget leaves out
/// a row [`ReuseCandidate::has_own_id`] says is explained.
pub fn forget_reuse_candidates(conn: &Connection) -> anyhow::Result<Vec<ReuseCandidate>> {
    let mut out = Vec::new();
    if !table_exists(conn, "event_log")? || !table_exists(conn, "agents")? {
        return Ok(out);
    }
    // Ledger order is `seq`; a store without it (a Python hub source, which
    // `ua import python-hub` points here) is read in rowid order, and an
    // event without a `ulid` is named by its rowid. When `event_log` has an
    // `org_id` column, key events by `(org_id, folded_label)` so one
    // organization's registration or forget never flags a same-named agent in
    // another organization; when absent (a legacy Python-hub DB), fall back to
    // label-only matching across rows.
    let log_cols = columns(conn, "event_log")?;
    let order = if log_cols.contains("seq") { "seq" } else { "rowid" };
    let id = if log_cols.contains("ulid") { "ulid" } else { "'rowid:' || rowid" };
    let has_log_org = log_cols.contains("org_id");
    let log_org = if has_log_org { "org_id" } else { "NULL" };
    let mut stmt = conn.prepare(&format!(
        "SELECT {order}, CAST({id} AS TEXT), created_at, channel = 'agent.lifecycle', \
                CASE WHEN channel = 'agent.lifecycle' THEN json_extract(payload, '$.agent') \
                     ELSE json_extract(payload, '$.label') END, \
                {log_org} \
         FROM event_log \
         WHERE (channel = 'agent.lifecycle' AND json_extract(payload, '$.kind') = 'lifecycle.forgotten') \
            OR channel = 'agent.agent.registered' \
         ORDER BY {order}"
    ))?;
    // By (Some(org_id) when event_log has org_id else None, folded label):
    // (ulid, at, is_forget), in ledger (`seq`) order.
    type ReuseEventKey = (Option<String>, String);
    type ReuseEventRow = (String, String, bool);
    let mut events: BTreeMap<ReuseEventKey, Vec<ReuseEventRow>> = BTreeMap::new();
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(1)?,
            r.get::<_, Value>(2)?,
            r.get::<_, bool>(3)?,
            r.get::<_, Value>(4)?,
            r.get::<_, Value>(5)?,
        ))
    })?;
    for row in rows {
        let (ulid, at, is_forget, label, ev_org) = row?;
        // A value that is not text names no label (and no time).
        if let (Ok(label), Ok(at)) = (name_of(label), name_of(at)) {
            let org_key =
                has_log_org.then(|| org_of(ev_org).unwrap_or_else(|| ua_core::DEFAULT_ORG.to_string()));
            events.entry((org_key, label.to_ascii_lowercase())).or_default().push((ulid, at, is_forget));
        }
    }
    if events.is_empty() {
        return Ok(out);
    }
    let cols = columns(conn, "agents")?;
    let org = if cols.contains("org_id") { "org_id" } else { "'default'" };
    let has_id = if cols.contains("agent_id") { "agent_id IS NOT NULL" } else { "0" };
    let mut stmt = conn
        .prepare(&format!("SELECT rowid, label, created_at, {org}, {has_id} FROM agents ORDER BY rowid"))?;
    for row in stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, Value>(1)?,
            r.get::<_, Value>(2)?,
            r.get::<_, Value>(3)?,
            r.get::<_, bool>(4)?,
        ))
    })? {
        let (rowid, label, created, row_org, has_id) = row?;
        let row_org_str = org_of(row_org).unwrap_or_else(|| ua_core::DEFAULT_ORG.to_string());
        let default_org = row_org_str == ua_core::DEFAULT_ORG;
        let (Ok(label), Ok(created)) = (name_of(label), name_of(created)) else {
            continue;
        };
        let lookup_key = (has_log_org.then_some(row_org_str), label.to_ascii_lowercase());
        let Some(history) = events.get(&lookup_key) else {
            continue;
        };
        let earlier = |at: &str, is_forget: bool| -> bool {
            if is_forget {
                return at <= created.as_str();
            }
            match (ua_core::time::parse_ts(at), ua_core::time::parse_ts(&created)) {
                (Some(at), Some(c)) => c.as_second() - at.as_second() > OWN_REGISTRATION_SLACK_S,
                _ => at < created.as_str(),
            }
        };
        let Some((ulid, _, is_forget)) = history.iter().rev().find(|(_, at, f)| earlier(at, *f)) else {
            continue;
        };
        let forget_event = (*is_forget && default_org).then(|| ulid.clone());
        out.push(ReuseCandidate { rowid, label, forget_event, has_own_id: has_id && !default_org });
    }
    Ok(out)
}

/// The preflight's [`ForgetReuse`] report over [`forget_reuse_candidates`].
fn forget_reuse(conn: &Connection, with_names: bool) -> anyhow::Result<ForgetReuse> {
    let mut out = ForgetReuse::default();
    for c in forget_reuse_candidates(conn)?.into_iter().filter(|c| !c.has_own_id) {
        match c.forget_event {
            Some(ulid) => {
                out.count += 1;
                out.rows += 1;
                out.names.extend(with_names.then(|| format!("{} (forget event {ulid})", c.label)));
                out.forget_events.push(ulid);
            }
            None => out.dangling.add(1, with_names.then(|| c.label.clone())),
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

/// Return the ASCII-lowercased set of text `label` values in `agents` (empty
/// if the table does not exist). Reads the whole column with no label
/// predicate, for `ua-import`'s `--identity-map` duplicate folding.
pub fn collect_agent_labels_folded(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    if !table_exists(conn, "agents")? {
        return Ok(BTreeSet::new());
    }
    let mut stmt = conn.prepare("SELECT label FROM agents WHERE label IS NOT NULL")?;
    let mut out = BTreeSet::new();
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        if let Value::Text(s) = r.get::<_, Value>(0)? {
            out.insert(s.to_ascii_lowercase());
        }
    }
    Ok(out)
}

/// Counts of agents pre-seeded during `ua import python-hub --identity-map`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeedImportAgentsReport {
    pub retired_agents_inserted: usize,
    pub retired_lifecycle_inserted: usize,
    pub roster_agents_inserted: usize,
}

/// Seed pre-registered retired labels (`agents` + `agent_lifecycle` in state
/// `'retired'`) and dormant roster labels (`agents`, `known = 1`) into
/// `org_id` before `identity.v1.backfill` runs. Uses `INSERT OR IGNORE` with
/// explicit `org_id` so existing rows (in any letter case) are preserved and
/// no label-keyed predicate is introduced.
pub fn seed_import_agents(
    tx: &mut crate::WriteTx<'_>,
    org_id: &str,
    register_retired: &[String],
    register_agents: &[String],
    now: &str,
) -> rusqlite::Result<SeedImportAgentsReport> {
    let mut rep = SeedImportAgentsReport::default();
    let has_lifecycle = table_exists(tx, "agent_lifecycle")?;
    for label in register_retired {
        let n = tx.execute(
            "INSERT OR IGNORE INTO agents \
             (org_id, label, kind, known, first_seen, last_seen, last_seen_via, created_at, updated_at) \
             VALUES (?1, ?2, 'retired', 0, ?3, ?3, 'import_retired', ?3, ?3)",
            rusqlite::params![org_id, label, now],
        )?;
        rep.retired_agents_inserted += n;
        if has_lifecycle {
            let ln = tx.execute(
                "INSERT OR IGNORE INTO agent_lifecycle \
                 (org_id, agent, state, action, reason, actor, since) \
                 VALUES (?1, ?2, 'retired', 'retire', 'registered retired label via import identity-map', 'system', ?3)",
                rusqlite::params![org_id, label, now],
            )?;
            rep.retired_lifecycle_inserted += ln;
        }
    }
    for label in register_agents {
        let n = tx.execute(
            "INSERT OR IGNORE INTO agents \
             (org_id, label, kind, known, first_seen, last_seen, last_seen_via, created_at, updated_at) \
             VALUES (?1, ?2, 'unknown', 1, ?3, ?3, 'import_seed', ?3, ?3)",
            rusqlite::params![org_id, label, now],
        )?;
        rep.roster_agents_inserted += n;
    }
    Ok(rep)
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

impl TableCensus {
    /// The distribution this table's rows have, read as the organization
    /// parts read them: a table without `org_id` holds every row in
    /// `'default'`, which is where a part that adds the column puts them
    /// (`tenant_part`, and `oauth_grants.org_id` in slice I5a). So gaining
    /// the column with every row in `'default'` is no change.
    pub fn implied_distribution(&self) -> String {
        match &self.org_distribution {
            Some(d) => d.clone(),
            None if self.rows == 0 => distribution_digest(&[]),
            None => distribution_digest(&[(Some(ua_core::DEFAULT_ORG.to_string()), self.rows as i64)]),
        }
    }
}

fn distribution_digest(pairs: &[(Option<String>, i64)]) -> String {
    let mut h = Sha256::new();
    for (org, n) in pairs {
        h.update(org.as_deref().unwrap_or("\u{0}NULL").as_bytes());
        h.update(b"\t");
        h.update(n.to_string().as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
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
            (Some(pairs.len() as u64), Some(distribution_digest(&pairs)))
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
    fn a_table_gaining_org_id_in_default_keeps_its_implied_distribution() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE g (k TEXT); CREATE TABLE e (k TEXT); INSERT INTO g VALUES ('a'), ('b');",
        )
        .unwrap();
        let before = census(&conn).unwrap();
        assert_eq!(before["g"].org_distribution, None);
        conn.execute_batch(
            "ALTER TABLE g ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';
             ALTER TABLE e ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default';",
        )
        .unwrap();
        let after = census(&conn).unwrap();
        for t in ["g", "e"] {
            assert_eq!(before[t].implied_distribution(), after[t].implied_distribution(), "{t}");
            assert_eq!(after[t].org_distribution.as_deref(), Some(before[t].implied_distribution().as_str()));
        }
        // Rows that land in another organization are a change.
        conn.execute_batch("UPDATE g SET org_id = 'org-b' WHERE k = 'b';").unwrap();
        assert_ne!(census(&conn).unwrap()["g"].implied_distribution(), before["g"].implied_distribution());
    }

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
    fn hub_reserved_senders_are_exempt_on_message_sender_only() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label PRIMARY KEY, org_id TEXT NOT NULL, created_at TEXT);
             CREATE TABLE message_index (sender TEXT, recipient TEXT, org_id TEXT NOT NULL);
             CREATE TABLE tasks (claimed_by TEXT, org_id TEXT NOT NULL);
             INSERT INTO agents VALUES ('builder-1', 'default', 't');
             INSERT INTO message_index VALUES
                 ('hub-node', 'builder-1', 'default'),
                 ('hub-approvals', 'builder-1', 'default'),
                 ('hub-delivery', 'builder-1', 'default'),
                 ('hub-mailbox', 'builder-1', 'default'),
                 ('pr-watch', 'builder-1', 'default'),
                 ('HUB-github', 'builder-1', 'default'),
                 ('builder-1', 'hub-approvals', 'default'),
                 ('hub-', 'builder-1', 'default'),
                 ('Ré—Bot', 'builder-1', 'default');
             INSERT INTO tasks VALUES ('pr-watch', 'default'), ('hub-approvals', 'default');",
        )
        .unwrap();
        let r = identity_preflight(&conn, &ConfiguredLabels::default(), true).unwrap();
        let sender =
            r.references.iter().find(|f| f.table == "message_index" && f.column == "sender").unwrap();
        // Bare `hub-` (len == 4) and non-ASCII sender where byte 4 falls inside a
        // multi-byte UTF-8 character (`Ré—Bot`) are dangling on sender (never panic);
        // all valid hub-* and pr-watch are exempt.
        assert_eq!(sender.dangling.count, 2, "{sender:?}");
        let mut dangling = sender.dangling.names.clone();
        dangling.sort();
        assert_eq!(dangling, ["Ré—Bot", "hub-"]);

        // Reserved senders are NOT exempt on message_index.recipient or tasks.claimed_by.
        let recip =
            r.references.iter().find(|f| f.table == "message_index" && f.column == "recipient").unwrap();
        assert_eq!(recip.dangling.names, ["hub-approvals"]);
        let claimed = r.references.iter().find(|f| f.table == "tasks" && f.column == "claimed_by").unwrap();
        assert_eq!(claimed.dangling.names, ["hub-approvals", "pr-watch"]);
    }

    #[test]
    fn labels_kept_for_the_hub_are_matched_whole_or_by_prefix_in_any_case() {
        for kept in ["system", "System", "pr-watch", "PR-Watch", "hub-node", "HUB-anything", "hub-"] {
            assert!(is_reserved_agent_label(kept), "{kept}");
        }
        for free in ["", "hub", "hubble-1", "my-hub-node", "systems", "pr-watcher", "Ré—Bot", "builder-1"]
        {
            assert!(!is_reserved_agent_label(free), "{free}");
        }
    }

    #[test]
    fn stored_reserved_labels_lists_live_agents_and_tokens_only() {
        let conn = Connection::open_in_memory().unwrap();
        let person = |l: &str| l == "hub-owner";
        assert!(stored_reserved_labels(&conn, "2026-01-01", person).unwrap().is_empty(), "no tables yet");
        conn.execute_batch(
            "CREATE TABLE agents (label TEXT, org_id TEXT NOT NULL);
             CREATE TABLE agent_lifecycle (agent TEXT COLLATE NOCASE, org_id TEXT NOT NULL, state TEXT);
             CREATE TABLE agent_tokens (agent_label TEXT, status TEXT, expires_at TEXT, org_id TEXT, agent_id TEXT);
             INSERT INTO agents VALUES ('hub-live', 'default'), ('Hub-Gone', 'default'), ('builder-1', 'default'),
                 ('hub-paused', 'org-b');
             INSERT INTO agent_lifecycle VALUES ('hub-gone', 'default', 'retired'), ('hub-live', 'org-b', 'retired'),
                 ('hub-paused', 'org-b', 'paused');
             INSERT INTO agent_tokens VALUES ('hub-token', 'active', NULL, 'default', NULL),
                 ('hub-old', 'revoked', NULL, 'default', NULL), ('hub-past', 'active', '2020-01-01', 'default', NULL),
                 ('builder-2', 'active', NULL, 'default', NULL), ('hub-renamed', 'active', NULL, 'default', 'agt_1'),
                 ('hub-owner', 'active', NULL, 'default', NULL);",
        )
        .unwrap();
        let got = |person: &dyn Fn(&str) -> bool| -> Vec<_> {
            stored_reserved_labels(&conn, "2026-01-01", person).unwrap().into_iter().collect()
        };
        assert_eq!(got(&person), ["hub-live", "hub-paused", "hub-token"]);
        // Only the default organization has hub owners, and an agent row
        // under a person's name is still an agent's.
        conn.execute("UPDATE agent_tokens SET org_id = 'org-b' WHERE agent_label = 'hub-owner'", []).unwrap();
        assert_eq!(got(&person), ["hub-live", "hub-owner", "hub-paused", "hub-token"]);
        assert_eq!(got(&|_| true), ["hub-live", "hub-owner", "hub-paused"]);
    }

    /// `ua doctor` also reads a store a newer build has not upgraded yet, whose
    /// tables have neither `org_id` nor `agent_id`.
    #[test]
    fn stored_reserved_labels_reads_a_store_from_before_organizations() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label TEXT);
             CREATE TABLE agent_lifecycle (agent TEXT COLLATE NOCASE, state TEXT);
             CREATE TABLE agent_tokens (agent_label TEXT, status TEXT, expires_at TEXT);
             INSERT INTO agents VALUES ('hub-live'), ('hub-gone');
             INSERT INTO agent_lifecycle VALUES ('hub-gone', 'retired');
             INSERT INTO agent_tokens VALUES ('hub-old', 'active', NULL), ('hub-owner', 'active', NULL);",
        )
        .unwrap();
        let got = stored_reserved_labels(&conn, "2026-01-01", |l| l == "hub-owner").unwrap();
        assert_eq!(got.into_iter().collect::<Vec<_>>(), ["hub-live", "hub-old"]);
    }

    /// A store with `agents` and the ledger, for the forget-and-reuse and
    /// budget checks.
    fn ledgered() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::schema::apply(&mut conn, &[crate::ledger::SCHEMA, crate::ledger::META_SCHEMA]).unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', created_at TEXT);",
        )
        .unwrap();
        conn
    }

    fn event(conn: &Connection, at: &str, channel: &str, payload: serde_json::Value) -> String {
        conn.execute(
            "INSERT INTO event_log (ulid, channel, payload, created_at) \
             VALUES ('u' || (SELECT COUNT(*) FROM event_log), ?1, ?2, ?3)",
            rusqlite::params![channel, payload.to_string(), at],
        )
        .unwrap();
        conn.query_row("SELECT ulid FROM event_log WHERE seq = last_insert_rowid()", [], |r| r.get(0))
            .unwrap()
    }

    fn registered(conn: &Connection, at: &str, label: &str) -> String {
        event(conn, at, "agent.agent.registered", serde_json::json!({ "label": label, "via": "test" }))
    }

    fn forgotten(conn: &Connection, at: &str, label: &str) -> String {
        event(
            conn,
            at,
            "agent.lifecycle",
            serde_json::json!({ "kind": "lifecycle.forgotten", "agent": label }),
        )
    }

    #[test]
    fn a_forget_and_reuse_candidate_is_pointable_or_dangling() {
        let conn = ledgered();
        const T0: &str = "2026-01-01T00:00:00+00:00";
        const T1: &str = "2026-01-02T00:00:00+00:00";
        const T2: &str = "2026-01-03T00:00:00+00:00";
        // Registered, forgotten, registered again: points at the forget.
        registered(&conn, T0, "reused-1");
        let forget = forgotten(&conn, T1, "reused-1");
        // A forget with no ledgered first registration (an imported hub).
        let imported = forgotten(&conn, T1, "imported-1");
        // Registered, then the row is gone without a forget, then registered
        // again: nothing explains the reuse.
        registered(&conn, T0, "orphan-1");
        // An agent whose only event is its own registration, stamped just
        // after its row: not a candidate.
        registered(&conn, T2, "plain-1");
        conn.execute_batch(&format!(
            "INSERT INTO agents (label, created_at) VALUES ('Reused-1', '{T2}'), ('imported-1', '{T2}'),
                                                           ('orphan-1', '{T2}'), ('plain-1', '{T2}');"
        ))
        .unwrap();
        registered(&conn, T2, "reused-1");
        registered(&conn, T2, "orphan-1");

        let r = forget_reuse(&conn, true).unwrap();
        assert_eq!((r.count, r.rows), (2, 2), "{r:?}");
        assert_eq!(r.forget_events, [forget.clone(), imported.clone()]);
        assert_eq!(
            r.names,
            [format!("Reused-1 (forget event {forget})"), format!("imported-1 (forget event {imported})")]
        );
        assert_eq!((r.dangling.count, r.dangling.names.clone()), (1, vec!["orphan-1".to_string()]));

        // The budget: an unpointable candidate is dangling and blocks; the
        // pointable ones are allowed, listed and counted on their own.
        let report = identity_preflight(&conn, &ConfiguredLabels::default(), false).unwrap();
        assert!(!report.ready);
        assert_eq!(report.blocking, ["dangling"]);
        assert_eq!(report.classes["dangling"].count, 1);
        assert_eq!(report.classes["forget_reuse"].count, 2);
        assert!(!report.classes["forget_reuse"].blocks && report.classes["dangling"].blocks);
        assert_eq!(
            report.allowed_remaining,
            BTreeMap::from([("forget_reuse", 2), ("operator_seat", 0), ("person_identity", 0)])
        );
        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains("orphan") && !text.contains("eused"), "counts only: {text}");
        assert!(text.contains(&format!("\"forget_events\":[\"{forget}\",\"{imported}\"]")), "{text}");
    }

    /// A label-only forget event explains only a default-organization row:
    /// the same spelling registered later in another organization is
    /// `dangling`, never pointable.
    #[test]
    fn a_label_only_event_explains_only_a_default_organization_row() {
        let conn = ledgered();
        const T1: &str = "2026-01-02T00:00:00+00:00";
        const T2: &str = "2026-01-03T00:00:00+00:00";
        let forget = forgotten(&conn, T1, "shared-1");
        forgotten(&conn, T1, "elsewhere-1");
        conn.execute_batch(&format!(
            "INSERT INTO agents (label, org_id, created_at) VALUES ('shared-1', 'default', '{T2}'),
                                                                  ('elsewhere-1', 'org-b', '{T2}');"
        ))
        .unwrap();
        let r = forget_reuse(&conn, true).unwrap();
        assert_eq!((r.count, r.forget_events.clone()), (1, vec![forget.clone()]), "{r:?}");
        assert_eq!(r.names, [format!("shared-1 (forget event {forget})")]);
        assert_eq!((r.dangling.count, r.dangling.names.clone()), (1, vec!["elsewhere-1".to_string()]));
        let report = identity_preflight(&conn, &ConfiguredLabels::default(), false).unwrap();
        assert_eq!(report.blocking, ["dangling"]);
        assert_eq!(report.allowed_remaining["forget_reuse"], 1);

        // Slice I9: a row of another organization that has its id was given
        // it at birth, and the same label there is another agent's: the
        // default organization's forget is nothing to it.
        conn.execute_batch("ALTER TABLE agents ADD COLUMN agent_id TEXT;").unwrap();
        assert_eq!(forget_reuse(&conn, true).unwrap(), r, "no row has its id yet");
        conn.execute_batch("UPDATE agents SET agent_id = 'id-' || label;").unwrap();
        let with_ids = forget_reuse(&conn, true).unwrap();
        assert_eq!((with_ids.count, with_ids.dangling.count), (1, 0), "{with_ids:?}");
        assert_eq!(with_ids.forget_events, [forget]);
    }

    /// `#3431` Part B regression: once non-default organizations record their
    /// own labels in `event_log` (with `org_id`), an earlier registration or
    /// forget in `org-b` must NOT flag a later `default` agent with the same
    /// label as a reuse candidate, while `org-b`'s own forget-and-reuse stays
    /// isolated to `org-b`.
    #[test]
    fn org_b_events_do_not_flag_default_same_name_agent_as_reuse_candidate() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label TEXT NOT NULL, org_id TEXT NOT NULL, created_at TEXT NOT NULL);
             CREATE TABLE event_log (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 ulid TEXT NOT NULL,
                 channel TEXT NOT NULL,
                 payload TEXT NOT NULL,
                 created_at TEXT NOT NULL,
                 org_id TEXT NOT NULL
             );",
        )
        .unwrap();
        const T0: &str = "2026-01-01T00:00:00+00:00";
        const T1: &str = "2026-01-02T00:00:00+00:00";
        const T2: &str = "2026-01-03T00:00:00+00:00";
        // org-b registers `shared-x` at T0, forgets it at T1, and re-registers at T2.
        conn.execute(
            "INSERT INTO event_log (ulid, channel, payload, created_at, org_id) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                "01BREG00000000000000000001",
                "agent.agent.registered",
                r#"{"label":"shared-x"}"#,
                T0,
                "org-b"
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO event_log (ulid, channel, payload, created_at, org_id) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                "01BFORGET00000000000000002",
                "agent.lifecycle",
                r#"{"kind":"lifecycle.forgotten","agent":"shared-x"}"#,
                T1,
                "org-b"
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO event_log (ulid, channel, payload, created_at, org_id) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                "01BREG00000000000000000003",
                "agent.agent.registered",
                r#"{"label":"shared-x"}"#,
                T2,
                "org-b"
            ],
        )
        .unwrap();
        // default registers its first-ever `shared-x` at T2 (must NOT be flagged by org-b's history).
        conn.execute(
            "INSERT INTO event_log (ulid, channel, payload, created_at, org_id) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                "01DREG00000000000000000004",
                "agent.agent.registered",
                r#"{"label":"shared-x"}"#,
                T2,
                "default"
            ],
        )
        .unwrap();
        conn.execute_batch(&format!(
            "INSERT INTO agents (label, org_id, created_at) VALUES
                 ('shared-x', 'default', '{T2}'),
                 ('shared-x', 'org-b',   '{T2}');"
        ))
        .unwrap();

        let candidates = forget_reuse_candidates(&conn).unwrap();
        assert_eq!(candidates.len(), 1, "only org-b's reused row is a candidate: {candidates:?}");
        assert_eq!(candidates[0].rowid, 2, "default's row (rowid 1) must not be flagged: {candidates:?}");
        assert_eq!(candidates[0].label, "shared-x");
    }

    #[test]
    fn the_budget_lists_each_blocking_class_and_never_sums_them() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label PRIMARY KEY, org_id TEXT NOT NULL, created_at TEXT);
             CREATE TABLE tasks (claimed_by, org_id TEXT NOT NULL);
             INSERT INTO agents VALUES ('builder-1', 'default', 't'), ('Builder-1', 'default', 't'),
                                       ('odd.one', 'default', 't');
             INSERT INTO tasks VALUES ('operator', 'default'), ('BUILDER-1', 'default');",
        )
        .unwrap();
        let people = ConfiguredLabels { people: vec!["operator".into()], authority: vec!["operator".into()] };
        let r = identity_preflight(&conn, &people, false).unwrap();
        assert_eq!(r.blocking, ["case_collisions", "nonconforming", "ambiguous"]);
        assert_eq!(
            r.allowed_remaining,
            BTreeMap::from([("forget_reuse", 0), ("operator_seat", 0), ("person_identity", 1)])
        );
        for (class, count) in
            [("case_collisions", 1), ("nonconforming", 1), ("ambiguous", 1), ("dangling", 0)]
        {
            assert_eq!(r.classes[class].count, count, "{class}");
        }
        // Only no_membership_yet left: ready, with the remainder reported.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label PRIMARY KEY, org_id TEXT NOT NULL, created_at TEXT);
             CREATE TABLE tasks (claimed_by, org_id TEXT NOT NULL);
             INSERT INTO agents VALUES ('builder-1', 'default', 't');
             INSERT INTO tasks VALUES ('operator', 'default'), ('builder-1', 'default');",
        )
        .unwrap();
        let r = identity_preflight(&conn, &people, false).unwrap();
        assert!(r.ready && r.blocking.is_empty(), "{r:?}");
        assert_eq!(r.allowed_remaining["person_identity"], 1);
        assert!(r.classes.values().all(|c| !c.reason.is_empty()));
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
