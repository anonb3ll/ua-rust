//! Reference ids: the id column beside each label that carries a credential,
//! ownership, work or authority (`docs/identity-migration.md`, slice I5, the
//! expand step after I4's principal ids).
//!
//! [`ref_part`] builds one part per table family, as
//! [`crate::org::tenant_part`] does for `org_id`. For every reference it
//! lists, the part adds a nullable id column, an index led by the row's
//! organization, and four triggers:
//!
//! - `<table>_<id>_fill` (`AFTER INSERT`): a row written without its id gets
//!   the id its label resolves to, in the row's own organization, in the same
//!   statement. This is the dual-write: every insert path (every tool, the
//!   CLI, the server, the importer) writes the id without a new label lookup
//!   of its own, as I4's timeline triggers do for `principal_names`.
//! - `<table>_<id>_follow` (`AFTER UPDATE OF <label>`): when a writer changes
//!   the label (a wake row moving to another node) and leaves the id alone,
//!   the id follows the new label.
//! - `<table>_<id>_org_parent` and `<table>_<id>_org_parent_update`
//!   (`BEFORE INSERT` / `BEFORE UPDATE OF <id>`): an id must name a live
//!   principal of the row's own organization. The refusal reads the same
//!   for another organization's principal and for none at all.
//!
//! Resolution is the design's (§2, *Resolution*): an exact case-insensitive
//! match on I4's org-local name index, inside one organization only, never
//! hub-wide. A label with no principal, or whose principal has no id yet (a
//! legacy row before the backfill, I6), resolves to `NULL`: no id is ever
//! fabricated. Existing rows are not touched (the backfill is I6), and no
//! read switches to the ids here (I7).
//!
//! A reference is one argument, `"<table>.<label>><id>@<resolver>"`:
//!
//! | Resolver | The id names | Organization |
//! |---|---|---|
//! | `agent` | `agents.agent_id` | the row's `org_id` |
//! | `node` | `nodes.node_id` | the row's `org_id` |
//! | `grant_agent` | `agents.agent_id` | its OAuth grant's (`oauth_grants.org_id` by `family_id`), for a table with no `org_id` of its own |
//! | `principal` | a `(<x>_kind, <x>_id)` pair (`principal_kind` / `principal_id`, `requested_by_kind` / `requested_by_id`): an agent today; `node` is accepted; `user` is refused until people exist (`#2791`, M1) | the row's `org_id` |
//! | `org_agent` | `agents.agent_id` | the row's own `id`, for `orgs` itself |
//!
//! An `agent` or `node` reference may carry a guard, `@agent?<column>=<value>`:
//! the label names a principal only on rows whose `<column>` holds `<value>`
//! (`skill_assignments.target` names an agent only when `target_type` is
//! `agent`). On any other row the id stays `NULL`, and an id is refused.
//!
//! An argument `"org:<table>"` first gives a table its `org_id` and the
//! generated `<table>_org_exists` / `<table>_org_immutable` triggers, exactly
//! as `tenant_part` does (`oauth_grants`, whose grant carries the
//! organization). The checksum covers every argument, so a released part
//! never takes another reference: a new one is a new part.

use anyhow::{Context, bail};
use rusqlite::{Connection, OptionalExtension};

use crate::schema::Procedure;

/// The name of [`CREDENTIALS_PART`].
pub const CREDENTIALS_PART_NAME: &str = "identity.v1.tools.credentials";

/// The credentials and sessions family (slice I5a): agent tokens, agent
/// sessions, node session credentials, handoff notes, wake rows and offers,
/// lifecycle rows, profile bindings and the three OAuth tables, plus
/// `oauth_grants.org_id`. OAuth tokens and codes carry no organization of
/// their own; they resolve through their grant.
pub const CREDENTIALS_REFS: &[&str] = &[
    "org:oauth_grants",
    "agent_tokens.agent_label>agent_id@agent",
    "agent_sessions.agent>agent_id@agent",
    "session_credentials.agent_label>agent_id@agent",
    "session_credentials.node>node_id@node",
    "session_handoff_notes.agent>agent_id@agent",
    "session_wake.node>node_id@node",
    "session_wake_offers.node>node_id@node",
    "agent_lifecycle.agent>agent_id@agent",
    "session_profiles.identity>principal_id@principal",
    "oauth_grants.subject>subject_id@agent",
    "oauth_codes.subject>subject_id@grant_agent",
    "oauth_tokens.subject>subject_id@grant_agent",
];

/// `identity.v1.tools.credentials`. Registered by `ua-tools` after
/// `identity.v1.principals`, whose id columns it resolves to.
pub const CREDENTIALS_PART: Procedure = ref_part(CREDENTIALS_PART_NAME, CREDENTIALS_REFS);

/// The name of [`WORK_PART`].
pub const WORK_PART_NAME: &str = "identity.v1.tools.work";

/// The work family (slice I5b): node owners, the node queue (dispatch items,
/// claim operations, acceptance runs, commands and their notices), dispatch
/// runs and receipts, task claims and runs, hold members, delegations,
/// approvals, harness configuration, and the owners of routines, workflow
/// runs and plan steps, plus skill assignments to an agent. An approval's
/// requester and resolver are often people, so they are `(kind, id)` pairs
/// as profile bindings are. The tables another crate owns are that crate's
/// parts: `memory` (`identity.v1.memory`, `ua-memory`), `deliverable_releases`
/// (`identity.v1.deliverables`, `ua-deliverables`) and `orgs`
/// ([`ORGS_PART`]).
pub const WORK_REFS: &[&str] = &[
    "nodes.agent>agent_id@agent",
    "node_dispatch.node>node_id@node",
    "node_dispatch.agent>agent_id@agent",
    "node_claim_ops.node>node_id@node",
    "node_claim_ops.identity>agent_id@agent",
    "node_acceptance.node>node_id@node",
    "node_acceptance.agent>agent_id@agent",
    "node_command.owner_agent>owner_agent_id@agent",
    "node_command_notice.owner_agent>owner_agent_id@agent",
    "dispatch_runs.agent_label>agent_id@agent",
    "dispatch_receipts.agent_label>agent_id@agent",
    "tasks.claimed_by>claimed_by_id@agent",
    "tasks.current_run_agent>current_run_agent_id@agent",
    "task_hold_members.cancelled_run_agent>cancelled_run_agent_id@agent",
    "delegations.from_agent>from_agent_id@agent",
    "delegations.to_agent>to_agent_id@agent",
    "approvals.requested_by>requested_by_id@principal",
    "approvals.resolved_by>resolved_by_id@principal",
    "harness_config_proposals.node>node_id@node",
    "harness_config_proposals.agent>agent_id@agent",
    "harness_config_drift.node>node_id@node",
    "harness_config_report_window.node>node_id@node",
    "routines.owner>owner_id@agent",
    "workflow_runs.owner>owner_id@agent",
    "plan_steps.owner>owner_id@agent",
    "skill_assignments.target>target_id@agent?target_type=agent",
];

/// `identity.v1.tools.work`. Registered by `ua-tools` right after
/// [`CREDENTIALS_PART`].
pub const WORK_PART: Procedure = ref_part(WORK_PART_NAME, WORK_REFS);

/// The name of [`ORGS_PART`].
pub const ORGS_PART_NAME: &str = "identity.v1.orgs";

/// The organization's memory consolidator (slice I5b). `orgs` is this
/// crate's table, and the agent it names belongs to the organization the
/// row is.
pub const ORGS_REFS: &[&str] = &["orgs.memory_consolidator_label>memory_consolidator_id@org_agent"];

/// `identity.v1.orgs`. Registered by `ua-tools` after the work, memory and
/// deliverable parts.
pub const ORGS_PART: Procedure = ref_part(ORGS_PART_NAME, ORGS_REFS);

/// A reference-id part named `name` over `refs` (see the module comment for
/// the argument form). Version 1. Needs `identity.v1.principals` applied
/// first.
pub const fn ref_part(name: &'static str, refs: &'static [&'static str]) -> Procedure {
    Procedure { name, version: 1, standalone: false, run: refs_run, args: refs }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resolver {
    Agent,
    Node,
    GrantAgent,
    Principal,
    OrgAgent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Ref {
    table: String,
    label: String,
    id: String,
    resolver: Resolver,
    /// `(column, value)`: the label names a principal only on rows whose
    /// `column` holds `value`.
    guard: Option<(String, String)>,
}

impl Ref {
    /// The kind column of a `principal` pair: `<x>_kind` beside `<x>_id`.
    fn kind(&self) -> String {
        format!("{}_kind", self.id.strip_suffix("_id").unwrap_or(&self.id))
    }

    /// The row's organization, as a trigger reads it: its `org_id`, or for
    /// `orgs` itself its own `id`.
    fn org(&self) -> &'static str {
        if self.resolver == Resolver::OrgAgent { "NEW.id" } else { "NEW.org_id" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Spec {
    Org(String),
    Ref(Ref),
}

fn is_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
        && !s.starts_with("sqlite_")
}

fn parse(arg: &str) -> anyhow::Result<Spec> {
    if let Some(table) = arg.strip_prefix("org:") {
        if !is_identifier(table) {
            bail!("{arg:?}: {table:?} is not a plain table name");
        }
        return Ok(Spec::Org(table.to_string()));
    }
    let bad = || anyhow::anyhow!("{arg:?} is not <table>.<label>><id>@<resolver>[?<column>=<value>]");
    let (columns, resolver) = arg.split_once('@').ok_or_else(bad)?;
    let (table, columns) = columns.split_once('.').ok_or_else(bad)?;
    let (label, id) = columns.split_once('>').ok_or_else(bad)?;
    let (resolver, guard) = match resolver.split_once('?') {
        Some((resolver, guard)) => (resolver, Some(guard.split_once('=').ok_or_else(bad)?)),
        None => (resolver, None),
    };
    let resolver = match resolver {
        "agent" => Resolver::Agent,
        "node" => Resolver::Node,
        "grant_agent" => Resolver::GrantAgent,
        "principal" => Resolver::Principal,
        "org_agent" => Resolver::OrgAgent,
        other => bail!("{arg:?}: unknown resolver {other:?}"),
    };
    for name in [table, label, id].into_iter().chain(guard.into_iter().flat_map(|(c, v)| [c, v])) {
        if !is_identifier(name) {
            bail!("{arg:?}: {name:?} is not a plain identifier");
        }
    }
    if guard.is_some() && !matches!(resolver, Resolver::Agent | Resolver::Node) {
        bail!("{arg:?}: only an agent or node reference takes a guard");
    }
    if resolver == Resolver::Principal && !(id.len() > 3 && id.ends_with("_id")) {
        bail!("{arg:?}: a principal reference is a (<x>_kind, <x>_id) pair");
    }
    Ok(Spec::Ref(Ref {
        table: table.into(),
        label: label.into(),
        id: id.into(),
        resolver,
        guard: guard.map(|(c, v)| (c.to_string(), v.to_string())),
    }))
}

/// The columns the part over `refs` adds, as `(table, column)`: each id
/// column, and a `principal` pair's kind column before its id. Readers that
/// return whole rows use it to keep a reply's shape until a reader keys on
/// the ids (slice I7). Arguments that do not parse are skipped (the part
/// itself refuses them).
pub fn reference_columns(refs: &[&str]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for arg in refs {
        if let Ok(Spec::Ref(r)) = parse(arg) {
            if r.resolver == Resolver::Principal {
                out.push((r.table.clone(), r.kind()));
            }
            out.push((r.table, r.id));
        }
    }
    out
}

fn table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |_| Ok(true))
        .optional()
        .map(|o| o.unwrap_or(false))
}

fn has_column(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2", [table, column], |_| Ok(true))
        .optional()
        .map(|o| o.unwrap_or(false))
}

/// The value a reference's label resolves to, from inside a trigger on its
/// table: a scalar subquery (a row value for `principal`), `NULL` when
/// nothing of the row's organization holds the label, its holder has no id
/// yet, or the row's guard excludes it.
fn resolve(r: &Ref) -> String {
    let (label, org) = (&r.label, r.org());
    let value = match r.resolver {
        Resolver::Agent | Resolver::OrgAgent => format!(
            "(SELECT p.agent_id FROM agents p WHERE p.org_id = {org} AND p.label = NEW.{label} COLLATE NOCASE)"
        ),
        Resolver::Node => format!(
            "(SELECT p.node_id FROM nodes p WHERE p.org_id = {org} AND p.node = NEW.{label} COLLATE NOCASE)"
        ),
        Resolver::GrantAgent => format!(
            "(SELECT p.agent_id FROM oauth_grants g JOIN agents p ON p.org_id = g.org_id \
             AND p.label = NEW.{label} COLLATE NOCASE WHERE g.family_id = NEW.family_id)"
        ),
        Resolver::Principal => format!(
            "(SELECT 'agent', p.agent_id FROM agents p WHERE p.org_id = {org} \
             AND p.label = NEW.{label} COLLATE NOCASE AND p.agent_id IS NOT NULL)"
        ),
    };
    match &r.guard {
        Some((column, v)) => format!("CASE WHEN NEW.{column} = '{v}' THEN {value} END"),
        None => value,
    }
}

/// The condition under which a row's id is refused: set, and naming no live
/// principal of the row's organization (or set on a row its guard excludes).
fn orphan(r: &Ref) -> String {
    let (id, org) = (&r.id, r.org());
    let refused = match r.resolver {
        Resolver::Agent | Resolver::OrgAgent => format!(
            "NEW.{id} IS NOT NULL AND NOT EXISTS \
             (SELECT 1 FROM agents p WHERE p.agent_id = NEW.{id} AND p.org_id = {org})"
        ),
        Resolver::Node => format!(
            "NEW.{id} IS NOT NULL AND NOT EXISTS \
             (SELECT 1 FROM nodes p WHERE p.node_id = NEW.{id} AND p.org_id = {org})"
        ),
        Resolver::GrantAgent => format!(
            "NEW.{id} IS NOT NULL AND NOT EXISTS (SELECT 1 FROM oauth_grants g JOIN agents p \
             ON p.org_id = g.org_id AND p.agent_id = NEW.{id} WHERE g.family_id = NEW.family_id)"
        ),
        // A kind without an id, or an id without a kind, is refused too. A
        // `user` id names nothing until people exist (M1 replaces this
        // trigger with one that reads `org_memberships`).
        Resolver::Principal => {
            let kind = r.kind();
            format!(
                "(NEW.{kind} IS NULL) IS NOT (NEW.{id} IS NULL) \
             OR (NEW.{id} IS NOT NULL AND NOT ( \
                 (NEW.{kind} = 'agent' AND EXISTS \
                     (SELECT 1 FROM agents p WHERE p.agent_id = NEW.{id} AND p.org_id = {org})) \
              OR (NEW.{kind} = 'node' AND EXISTS \
                     (SELECT 1 FROM nodes p WHERE p.node_id = NEW.{id} AND p.org_id = {org}))))"
            )
        }
    };
    match &r.guard {
        // An id on a row the guard excludes names nothing.
        Some((column, v)) => format!("NEW.{id} IS NOT NULL AND (NEW.{column} IS NOT '{v}' OR ({refused}))"),
        None => refused,
    }
}

/// The DDL for one reference on this database.
fn ref_sql(conn: &Connection, r: &Ref) -> anyhow::Result<Vec<String>> {
    let Ref { table, label, id, resolver, guard } = r;
    if !table_exists(conn, table)? {
        bail!("{table} does not exist; apply its family's parts first");
    }
    if !has_column(conn, table, label)? {
        bail!("{table} has no column {label}");
    }
    if let Some((column, _)) = guard
        && !has_column(conn, table, column)?
    {
        bail!("{table} has no column {column} for the guard");
    }
    let by_grant = *resolver == Resolver::GrantAgent;
    let own_org = *resolver == Resolver::OrgAgent;
    if by_grant {
        if !has_column(conn, table, "family_id")? {
            bail!("{table} has no family_id to reach its OAuth grant");
        }
        if !has_column(conn, "oauth_grants", "org_id")? {
            bail!("oauth_grants has no org_id; list \"org:oauth_grants\" before {table}'s reference");
        }
    } else if own_org {
        if table != "orgs" {
            bail!("{table}: an org_agent reference is on orgs itself");
        }
    } else if !has_column(conn, table, "org_id")? {
        bail!("{table} has no org_id; apply its organization part first");
    }

    let mut out = Vec::new();
    let principal = *resolver == Resolver::Principal;
    let kind = r.kind();
    if principal && !has_column(conn, table, &kind)? {
        out.push(format!(
            "ALTER TABLE {table} ADD COLUMN {kind} TEXT \
             CHECK ({kind} IN ('agent','node','user'));"
        ));
    }
    if !has_column(conn, table, id)? {
        out.push(format!("ALTER TABLE {table} ADD COLUMN {id} TEXT;"));
    }
    let key = if principal { format!("{kind}, {id}") } else { id.clone() };
    if by_grant || own_org {
        out.push(format!("CREATE INDEX idx_{table}_{id} ON {table} ({id});"));
    } else {
        out.push(format!("CREATE INDEX idx_{table}_org_{id} ON {table} (org_id, {key});"));
    }

    let value = resolve(r);
    let (set, unset, same) = if principal {
        (
            format!("({kind}, {id}) = {value}"),
            format!("NEW.{id} IS NULL AND NEW.{kind} IS NULL"),
            format!("NEW.{id} IS OLD.{id} AND NEW.{kind} IS OLD.{kind}"),
        )
    } else {
        (format!("{id} = {value}"), format!("NEW.{id} IS NULL"), format!("NEW.{id} IS OLD.{id}"))
    };
    let (fill_when, follow_of, follow_when) = match guard {
        Some((column, v)) => (
            format!("{unset} AND NEW.{label} IS NOT NULL AND NEW.{column} = '{v}'"),
            format!("{label}, {column}"),
            format!("(NEW.{label} IS NOT OLD.{label} OR NEW.{column} IS NOT OLD.{column}) AND {same}"),
        ),
        None => (
            format!("{unset} AND NEW.{label} IS NOT NULL"),
            label.clone(),
            format!("NEW.{label} IS NOT OLD.{label} AND {same}"),
        ),
    };
    out.push(format!(
        "CREATE TRIGGER {table}_{id}_fill AFTER INSERT ON {table} \
         WHEN {fill_when} \
         BEGIN UPDATE {table} SET {set} WHERE rowid = NEW.rowid; END;"
    ));
    out.push(format!(
        "CREATE TRIGGER {table}_{id}_follow AFTER UPDATE OF {follow_of} ON {table} \
         WHEN {follow_when} \
         BEGIN UPDATE {table} SET {set} WHERE rowid = NEW.rowid; END;"
    ));

    let what = match resolver {
        Resolver::Node => "node",
        Resolver::Principal => "principal",
        _ => "agent",
    };
    let refused = orphan(r);
    let watched = key;
    out.push(format!(
        "CREATE TRIGGER {table}_{id}_org_parent BEFORE INSERT ON {table} WHEN {refused} \
         BEGIN SELECT RAISE(ABORT, '{table}.{id} names no {what} of this organization'); END;"
    ));
    out.push(format!(
        "CREATE TRIGGER {table}_{id}_org_parent_update BEFORE UPDATE OF {watched} ON {table} WHEN {refused} \
         BEGIN SELECT RAISE(ABORT, '{table}.{id} names no {what} of this organization'); END;"
    ));
    Ok(out)
}

fn refs_run(conn: &Connection, refs: &'static [&'static str]) -> anyhow::Result<String> {
    if refs.is_empty() {
        bail!("a reference-id part must list at least one reference");
    }
    let specs = refs.iter().map(|a| parse(a)).collect::<anyhow::Result<Vec<_>>>()?;
    if !table_exists(conn, "orgs")? {
        bail!("orgs does not exist; apply organization.v1.store first");
    }
    for (table, column) in [("agents", "agent_id"), ("nodes", "node_id")] {
        if !table_exists(conn, table)? || !has_column(conn, table, column)? {
            bail!("{table}.{column} does not exist; apply {} first", crate::principals::PRINCIPALS_PART_NAME);
        }
    }
    let mut all = Vec::new();
    for spec in &specs {
        let (what, stmts) = match spec {
            Spec::Org(table) => (table.clone(), crate::org::tenant_sql(conn, table)?),
            Spec::Ref(r) => (format!("{}.{}", r.table, r.id), ref_sql(conn, r)?),
        };
        for stmt in stmts {
            conn.execute_batch(&stmt).with_context(|| format!("{what}: {stmt}"))?;
            all.push(stmt);
        }
    }
    Ok(all.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFS: &[&str] = &[
        "org:grants",
        "tokens.agent_label>agent_id@agent",
        "wakes.node>node_id@node",
        "profiles.identity>principal_id@principal",
        "grants.subject>subject_id@agent",
    ];
    const PART: Procedure = ref_part("test.refs", REFS);

    fn db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                  created_at TEXT NOT NULL);
             CREATE TABLE nodes (node TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                 registered_at TEXT NOT NULL);
             CREATE TABLE tokens (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                  agent_label TEXT NOT NULL);
             CREATE TABLE wakes (session_id TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', node TEXT);
             CREATE TABLE profiles (org_id TEXT NOT NULL DEFAULT 'default', identity TEXT NOT NULL,
                                    session_key TEXT NOT NULL, PRIMARY KEY (identity, session_key));
             CREATE TABLE grants (family_id TEXT PRIMARY KEY, subject TEXT NOT NULL);",
        )
        .unwrap();
        crate::schema::apply(
            &mut conn,
            &[
                crate::Part::from(crate::ledger::SCHEMA),
                crate::Part::from(crate::ledger::META_SCHEMA),
                crate::Part::from(crate::org::STORE_PART),
                crate::Part::from(crate::principals::STORE_PART),
                crate::Part::from(crate::principals::PRINCIPALS_PART),
            ],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
                 VALUES ('org-b', 'org-b', 'B', 'active', '[]', '2026-01-01T00:00:00+00:00');
             INSERT INTO agents (label, created_at, agent_id) VALUES ('alpha-1', '2026-01-01T00:00:00+00:00', 'aaaaaaaa-0000-7000-8000-000000000001');
             INSERT INTO agents (label, org_id, created_at, agent_id)
                 VALUES ('beta-1', 'org-b', '2026-01-01T00:00:00+00:00', 'bbbbbbbb-0000-7000-8000-000000000002');
             INSERT INTO agents (label, created_at) VALUES ('legacy-1', '2026-01-01T00:00:00+00:00');
             INSERT INTO nodes (node, registered_at, node_id)
                 VALUES ('node-1', '2026-01-01T00:00:00+00:00', 'cccccccc-0000-7000-8000-000000000003');",
        )
        .unwrap();
        conn
    }

    const A: &str = "aaaaaaaa-0000-7000-8000-000000000001";
    const B: &str = "bbbbbbbb-0000-7000-8000-000000000002";
    const N: &str = "cccccccc-0000-7000-8000-000000000003";

    fn one(conn: &Connection, sql: &str) -> Option<String> {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn arguments_parse_or_are_refused() {
        for arg in REFS.iter().chain(CREDENTIALS_REFS).chain(WORK_REFS).chain(ORGS_REFS).chain(GUARDED_REFS) {
            parse(arg).unwrap();
        }
        for bad in [
            "tokens.agent_label@agent",
            "tokens.agent_label>agent_id@nobody",
            "Tokens.agent_label>agent_id@agent",
            "tokens.agent_label>agent id@agent",
            "profiles.identity>who@principal",
            "profiles.identity>_id@principal",
            "tokens.agent_label>agent_id@agent?kind",
            "tokens.agent_label>agent_id@agent?kind=Agent",
            "profiles.identity>principal_id@principal?kind=agent",
            "org:sqlite_master",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_new_row_gets_the_id_its_label_resolves_to_in_its_own_organization() {
        let mut conn = db();
        crate::schema::apply(&mut conn, &[PART]).unwrap();
        conn.execute_batch(
            "INSERT INTO tokens (agent_label) VALUES ('ALPHA-1');
             INSERT INTO tokens (agent_label) VALUES ('beta-1');
             INSERT INTO tokens (org_id, agent_label) VALUES ('org-b', 'beta-1');
             INSERT INTO tokens (agent_label) VALUES ('legacy-1');
             INSERT INTO tokens (agent_label) VALUES ('nobody-1');",
        )
        .unwrap();
        let ids: Vec<Option<String>> = conn
            .prepare("SELECT agent_id FROM tokens ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            ids,
            [Some(A.to_string()), None, Some(B.to_string()), None, None],
            "case-insensitive in the row's organization; another organization's label, a legacy row \
             without an id and a missing label all stay NULL"
        );
    }

    #[test]
    fn an_id_follows_its_label_and_must_name_this_organizations_principal() {
        let mut conn = db();
        crate::schema::apply(&mut conn, &[PART]).unwrap();
        conn.execute("INSERT INTO wakes (session_id, node) VALUES ('s1', NULL)", []).unwrap();
        assert_eq!(one(&conn, "SELECT node_id FROM wakes"), None);
        conn.execute("UPDATE wakes SET node = 'node-1'", []).unwrap();
        assert_eq!(one(&conn, "SELECT node_id FROM wakes").as_deref(), Some(N));
        conn.execute("UPDATE wakes SET node = 'node-gone'", []).unwrap();
        assert_eq!(one(&conn, "SELECT node_id FROM wakes"), None);

        // Another organization's id and an id of nothing read the same.
        let foreign =
            conn.execute(&format!("INSERT INTO tokens (agent_label, agent_id) VALUES ('x', '{B}')"), []);
        let nothing = conn.execute(
            "INSERT INTO tokens (agent_label, agent_id) VALUES ('x', 'dddddddd-0000-7000-8000-000000000004')",
            [],
        );
        let (foreign, nothing) = (foreign.unwrap_err().to_string(), nothing.unwrap_err().to_string());
        assert_eq!(foreign, nothing);
        assert!(foreign.contains("names no agent of this organization"), "{foreign}");
        conn.execute("INSERT INTO tokens (agent_label) VALUES ('alpha-1')", []).unwrap();
        let e = conn.execute(&format!("UPDATE tokens SET agent_id = '{B}'"), []).unwrap_err().to_string();
        assert_eq!(e, foreign);
    }

    #[test]
    fn a_profile_binding_names_an_agent_by_kind_and_id_or_nothing() {
        let mut conn = db();
        crate::schema::apply(&mut conn, &[PART]).unwrap();
        conn.execute_batch(
            "INSERT INTO profiles (identity, session_key) VALUES ('alpha-1', 'k');
             INSERT INTO profiles (identity, session_key) VALUES ('legacy-1', 'k');
             INSERT INTO profiles (identity, session_key) VALUES ('operator', 'k');",
        )
        .unwrap();
        let rows: Vec<(Option<String>, Option<String>)> = conn
            .prepare("SELECT principal_kind, principal_id FROM profiles ORDER BY rowid")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, [(Some("agent".into()), Some(A.into())), (None, None), (None, None)]);
        for sql in [
            "INSERT INTO profiles (identity, session_key, principal_kind) VALUES ('y', 'k', 'agent')",
            "INSERT INTO profiles (identity, session_key, principal_kind, principal_id) VALUES ('y', 'k', 'user', 'u')",
            "INSERT INTO profiles (identity, session_key, principal_kind, principal_id) VALUES ('y', 'k', 'robot', 'u')",
            &format!(
                "INSERT INTO profiles (identity, session_key, principal_kind, principal_id) VALUES ('y', 'k', 'agent', '{B}')"
            ),
        ] {
            assert!(conn.execute(sql, []).is_err(), "{sql}");
        }
        conn.execute(
            &format!(
                "INSERT INTO profiles (identity, session_key, principal_kind, principal_id) VALUES ('y', 'k', 'node', '{N}')"
            ),
            [],
        )
        .unwrap();
    }

    #[test]
    fn the_org_argument_gives_a_table_its_tenant_triggers_and_existing_rows_stay_unresolved() {
        let mut conn = db();
        conn.execute_batch(
            "INSERT INTO grants (family_id, subject) VALUES ('f1', 'alpha-1');
             INSERT INTO tokens (agent_label) VALUES ('alpha-1');",
        )
        .unwrap();
        crate::schema::apply(&mut conn, &[PART]).unwrap();
        assert_eq!(one(&conn, "SELECT org_id FROM grants").as_deref(), Some("default"));
        assert_eq!(one(&conn, "SELECT subject_id FROM grants"), None, "no backfill (I6)");
        assert_eq!(one(&conn, "SELECT agent_id FROM tokens"), None, "no backfill (I6)");
        assert!(
            conn.execute("INSERT INTO grants (family_id, org_id, subject) VALUES ('f2', 'nowhere', 'a')", [])
                .is_err()
        );
        assert!(conn.execute("UPDATE grants SET org_id = 'org-b'", []).is_err());
        conn.execute("INSERT INTO grants (family_id, subject) VALUES ('f3', 'alpha-1')", []).unwrap();
        assert_eq!(one(&conn, "SELECT subject_id FROM grants WHERE family_id = 'f3'").as_deref(), Some(A));
    }

    #[test]
    fn the_part_needs_the_principal_ids_first() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE agents (label TEXT PRIMARY KEY);").unwrap();
        crate::schema::apply(
            &mut conn,
            &[
                crate::Part::from(crate::ledger::SCHEMA),
                crate::Part::from(crate::ledger::META_SCHEMA),
                crate::Part::from(crate::org::STORE_PART),
            ],
        )
        .unwrap();
        let e = crate::schema::apply(&mut conn, &[PART]).unwrap_err().to_string();
        assert!(e.contains("identity.v1.principals"), "{e}");
    }

    /// Named `(kind, id)` pairs, a guarded reference and `orgs`' own
    /// organization (slice I5b's forms).
    const GUARDED_REFS: &[&str] = &[
        "asks.requested_by>requested_by_id@principal",
        "assignments.target>target_id@agent?target_type=agent",
        "orgs.consolidator>consolidator_id@org_agent",
    ];
    const GUARDED: Procedure = ref_part("test.guarded", GUARDED_REFS);

    fn guarded_db() -> Connection {
        let mut conn = db();
        conn.execute_batch(
            "CREATE TABLE asks (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', requested_by TEXT);
             CREATE TABLE assignments (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                       target_type TEXT NOT NULL, target TEXT NOT NULL);
             ALTER TABLE orgs ADD COLUMN consolidator TEXT;",
        )
        .unwrap();
        crate::schema::apply(&mut conn, &[GUARDED]).unwrap();
        conn
    }

    #[test]
    fn a_named_pair_takes_its_own_kind_column() {
        let conn = guarded_db();
        conn.execute_batch(
            "INSERT INTO asks (requested_by) VALUES ('alpha-1');
             INSERT INTO asks (requested_by) VALUES ('operator');
             INSERT INTO asks (requested_by) VALUES (NULL);",
        )
        .unwrap();
        let rows: Vec<(Option<String>, Option<String>)> = conn
            .prepare("SELECT requested_by_kind, requested_by_id FROM asks ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, [(Some("agent".into()), Some(A.into())), (None, None), (None, None)]);
        // Resolving later (a resolver set by UPDATE) follows the label.
        conn.execute("UPDATE asks SET requested_by = 'alpha-1' WHERE id = 2", []).unwrap();
        assert_eq!(one(&conn, "SELECT requested_by_id FROM asks WHERE id = 2").as_deref(), Some(A));
        for sql in [
            "UPDATE asks SET requested_by_kind = 'agent', requested_by_id = NULL WHERE id = 3".to_string(),
            format!("UPDATE asks SET requested_by_kind = 'agent', requested_by_id = '{B}' WHERE id = 3"),
            "UPDATE asks SET requested_by_kind = 'user', requested_by_id = 'u' WHERE id = 3".to_string(),
        ] {
            let e = conn.execute(&sql, []).unwrap_err().to_string();
            assert!(e.contains("asks.requested_by_id names no principal of this organization"), "{sql}: {e}");
        }
        assert_eq!(
            reference_columns(GUARDED_REFS)[..2],
            [("asks".to_string(), "requested_by_kind".to_string()), ("asks".into(), "requested_by_id".into())]
        );
    }

    #[test]
    fn a_guarded_reference_names_a_principal_only_where_its_guard_holds() {
        let conn = guarded_db();
        conn.execute_batch(
            "INSERT INTO assignments (target_type, target) VALUES ('agent', 'alpha-1');
             INSERT INTO assignments (target_type, target) VALUES ('profile', 'alpha-1');",
        )
        .unwrap();
        assert_eq!(one(&conn, "SELECT target_id FROM assignments WHERE id = 1").as_deref(), Some(A));
        assert_eq!(one(&conn, "SELECT target_id FROM assignments WHERE id = 2"), None);
        // The guard column moving clears or fills the id.
        conn.execute("UPDATE assignments SET target_type = 'profile' WHERE id = 1", []).unwrap();
        assert_eq!(one(&conn, "SELECT target_id FROM assignments WHERE id = 1"), None);
        conn.execute("UPDATE assignments SET target_type = 'agent' WHERE id = 2", []).unwrap();
        assert_eq!(one(&conn, "SELECT target_id FROM assignments WHERE id = 2").as_deref(), Some(A));
        // An id on a row the guard excludes is refused as an orphan is.
        let e = conn
            .execute(
                &format!("INSERT INTO assignments (target_type, target, target_id) VALUES ('profile', 'p', '{A}')"),
                [],
            )
            .unwrap_err()
            .to_string();
        assert!(e.contains("assignments.target_id names no agent of this organization"), "{e}");
    }

    #[test]
    fn an_org_agent_reference_resolves_in_the_organization_the_row_is() {
        let conn = guarded_db();
        conn.execute_batch(
            "UPDATE orgs SET consolidator = 'beta-1' WHERE id = 'org-b';
             UPDATE orgs SET consolidator = 'beta-1' WHERE id = 'default';",
        )
        .unwrap();
        assert_eq!(one(&conn, "SELECT consolidator_id FROM orgs WHERE id = 'org-b'").as_deref(), Some(B));
        assert_eq!(one(&conn, "SELECT consolidator_id FROM orgs WHERE id = 'default'"), None);
        let e = conn
            .execute(&format!("UPDATE orgs SET consolidator_id = '{B}' WHERE id = 'default'"), [])
            .unwrap_err()
            .to_string();
        assert!(e.contains("orgs.consolidator_id names no agent of this organization"), "{e}");
        conn.execute(
            "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at, consolidator)
                 VALUES ('org-c', 'org-c', 'C', 'active', '[]', '2026-01-01T00:00:00+00:00', 'alpha-1')",
            [],
        )
        .unwrap();
        assert_eq!(one(&conn, "SELECT consolidator_id FROM orgs WHERE id = 'org-c'"), None, "alpha-1 is default's");
    }
}
