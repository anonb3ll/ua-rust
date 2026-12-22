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
//! - `<table>_<id>_follow` (`AFTER UPDATE OF <label>`, and of `family_id`
//!   for a code or token): when a writer changes the label (a wake row
//!   moving to another node) or moves a code or token to another grant, and
//!   leaves the id alone, the id follows.
//! - `<table>_<id>_org_parent` and `<table>_<id>_org_parent_update`
//!   (`BEFORE INSERT` / `BEFORE UPDATE OF` the id and of whatever names the
//!   row's organization: `org_id`, or `family_id` for a code or token): a
//!   set id must be the one its label resolves to in the row's organization.
//!   That refuses another organization's id, an id nothing holds and a
//!   same-organization id that disagrees with the label, with one message
//!   that names none of them.
//! - For a code or token, `oauth_grants_<table>_<id>_rehome` and
//!   `_rehome_update` on the grant: a grant written over an existing one
//!   (`INSERT OR REPLACE`, or a delete and a new insert) or re-keyed must not
//!   leave its bound rows naming an agent outside its organization.
//!
//! The builder refuses a table whose `org_id` is not immutable (no
//! `<table>_org_immutable`) and a `WITHOUT ROWID` table: the check trusts
//! the column that carries the organization, and the triggers address their
//! row by rowid. `orgs`, whose organization is its own `id`, had nothing
//! keeping that fixed (only `orgs_no_delete`, which a REPLACE's delete does
//! not fire while `recursive_triggers` is off), so an `org_agent` reference
//! makes it so: `orgs_id_immutable` refuses changing an organization's `id`,
//! `orgs_no_rowid_update` its rowid, and `orgs_replace_refused` /
//! `orgs_replace_refused_update` any insert colliding with an existing
//! organization's `id`, `slug` or rowid and any `slug` update colliding
//! with another's: each is a write an `INSERT OR REPLACE` or
//! `UPDATE OR REPLACE` would resolve by deleting that organization's row.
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
//! | `principal` | a `(<x>_kind, <x>_id)` pair (`principal_kind` / `principal_id`, `requested_by_kind` / `requested_by_id`): an agent or a node; a `user` only on the pairs [`PEOPLE_PART`] lists, once it has applied (M1) | the row's `org_id` |
//! | `principal_agent` | the same `(<x>_kind, <x>_id)` pair, but `node` is never accepted, and `user` only where [`PEOPLE_PART`] lists the pair (see below) | the row's `org_id` |
//! | `org_agent` | `agents.agent_id` | the row's own `id`, for `orgs` itself, which the part makes fixed (see below) |
//!
//! Two modifiers:
//!
//! - A guard, `@agent?<column>=<value>` (agent and node references): the
//!   label names a principal only on rows whose `<column>` holds `<value>`
//!   (`skill_assignments.target` names an agent only when `target_type` is
//!   `agent`). On any other row the id resolves to `NULL`, so a set id is
//!   refused there, and the follow trigger also watches `<column>`. The
//!   value is written into the trigger as a SQL string literal, so **guard
//!   columns and values are identifiers, never free text**: `[a-z0-9_]`, no
//!   quote. `parse` refuses anything else, and the builder checks it again
//!   where it writes the literal.
//! - Writer-passed, `@agent:passed` or `@principal:passed`: the part adds the
//!   column, its index and the agreement check, but no fill or follow
//!   trigger, so the id stays `NULL` unless the writer passes it. For a
//!   reference whose label a person can hold (an approval's requester and
//!   resolver, a release's requester and approver): a person who heartbeats
//!   has an `agents` row, so resolving the label would record that person's
//!   act against an agent; and for one whose label a caller may claim (a
//!   note's author, a delegation's sender). The kind and id come from the
//!   authenticated credential, never from a request argument; the trigger
//!   checks that the pair agrees with the label (`docs/identity-migration.md`,
//!   open question 14). It also watches the label, so relabelling a row
//!   whose id is set is refused unless the id moves with it.
//!
//! `principal_agent` is writer-passed only (`@principal_agent:passed`). It is
//! for an authority input a node never holds: a role grant, a seat, a service
//! identity and who added a grant (slice I5d). One label can name an agent
//! and a node of the same organization (`principal_names` is unique per
//! kind), so the `principal` check would accept `('node', <node_id>)` on such
//! a row, and once a grant is keyed by `(org_id, principal_kind,
//! principal_id)` (I8d) that node would hold the agent's role. The pair keeps
//! its shape and its kind column still admits `node` and `user`, so I8d keys
//! every pair the same way; only the check is narrower. Until M1 the pair
//! names an agent only (`docs/identity-migration.md`, open question 14);
//! [`PEOPLE_PART`] (M1) replaces the checks of a role grant's two pairs, as it
//! does `principal`'s, so they also accept a member of the row's
//! organization. A seat and a service identity stay an agent's.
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
    // Dual-write, never `:passed` (slice I7a, architecture read on #213).
    // `sessions::bind`'s INSERT names no pair: the AFTER INSERT fill trigger
    // writes it from `identity`, and `resolve_profile_for` and
    // `profile_reset` find a bound caller's row by that pair. A
    // "consistency" edit to `:passed` would leave every new binding's pair
    // `NULL`, so `profile_activate` would stop resolving and `profile_reset`
    // would stop clearing for a caller with a principal id: both fail open
    // to the default profile.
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
/// requester and resolver are often people, so they are `(kind, id)` pairs,
/// and writer-passed: no writer supplies a verified kind yet, so they stay
/// `NULL` (open question 14). The tables another crate owns are that crate's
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
    "delegations.from_agent>from_agent_id@agent:passed",
    "delegations.to_agent>to_agent_id@agent",
    "approvals.requested_by>requested_by_id@principal:passed",
    "approvals.resolved_by>resolved_by_id@principal:passed",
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

/// The name of [`MESSAGING_PART`].
pub const MESSAGING_PART_NAME: &str = "identity.v1.tools.messaging";

/// The messaging family (slice I5c): message recipients and senders, relay
/// drafts, the notification outbox and pending notifications, Zulip sends and
/// fetch cursors (retired, `RETIRED_TABLES`), and the vault ingest ledger.
/// `zulip_fetch_cursors` and
/// `vault_ingest_ledger` held no `org_id`; every Zulip and vault tool is
/// refused outside the default organization, so each of their rows is the
/// default organization's, and the part gives them `org_id` with its tenant
/// triggers. A message's recipient is the destination the caller chose, so
/// it is label-resolved. Every other column says who acted (a sender, a
/// requester, the label a notification is attributed to, the agent a send,
/// cursor or ingest mark is made as), so it is a writer-passed `(kind, id)`
/// pair: filling it from a caller-supplied label would forge the actor (open
/// question 14). `relay_messages.target` is a GitHub issue, not a principal.
pub const MESSAGING_REFS: &[&str] = &[
    "org:zulip_fetch_cursors",
    "org:vault_ingest_ledger",
    "message_index.recipient>recipient_id@agent",
    "message_index.sender>sender_id@principal:passed",
    "relay_messages.requested_by>requested_by_id@principal:passed",
    "notify_outbox.agent>agent_id@principal:passed",
    "pending_notifications.agent>agent_id@principal:passed",
    "zulip_sends.agent_label>agent_id@principal:passed",
    "zulip_fetch_cursors.agent_label>agent_id@principal:passed",
    "vault_ingest_ledger.agent>agent_id@principal:passed",
];

/// Tables a released reference part names whose own part is retired, each
/// with that part ([`crate::schema::Part::retired_with`]). The Zulip bridge
/// is gone, so a new database has neither table, but [`MESSAGING_REFS`] and
/// [`PEOPLE_REFS`] are released (their checksums cover every argument) and
/// keep naming them. An argument on one of these tables is skipped when the
/// database never recorded the table's part; on a database that did, it
/// applies exactly as released, and a missing table is still refused.
const RETIRED_TABLES: &[(&str, &str)] = &[("zulip_sends", "zulip.v1"), ("zulip_fetch_cursors", "zulip.v1")];

/// Whether `table` is retired and this database never had it.
fn never_had(conn: &Connection, table: &str) -> anyhow::Result<bool> {
    let Some((_, part)) = RETIRED_TABLES.iter().find(|(t, _)| *t == table) else { return Ok(false) };
    if table_exists(conn, table)? {
        return Ok(false);
    }
    Ok(!(table_exists(conn, "schema_parts")? && crate::schema::recorded(conn, part)?))
}

/// `identity.v1.tools.messaging`. Registered by `ua-tools` after the I5b
/// parts.
pub const MESSAGING_PART: Procedure = ref_part(MESSAGING_PART_NAME, MESSAGING_REFS);

/// The name of [`REGISTRY_PART`].
pub const REGISTRY_PART_NAME: &str = "identity.v1.org.registry";

/// The organization registry (slice I5d): the principal a role grant, a seat
/// or a service identity names, and the actor who added a role grant. Each is
/// an authority input, and a person who heartbeats has an `agents` row, so
/// the label-resolving `principal` resolver would record a person's role
/// against an agent (`docs/identity-migration.md`, I5a's note on authority
/// tables). Under the open question 14 ruling every one is a writer-passed
/// `(kind, id)` pair: the kind comes from a verified source, never from a
/// request argument, and stays `NULL` until a writer passes it (I7a). Until
/// M1 each names an agent only (`principal_agent`): no registry row names a
/// node, and a `('node', …)` pair on a label an agent and a node share would
/// give the node the agent's grant once I8d keys grants by the pair. The
/// three tables already carry an immutable `org_id`
/// (`organization.v1.registry.tenant`, through `tenant_part`), so the part
/// needs no `org:` argument. Their `(org_id, label)` keys stay until I8d
/// rebuilds them around `(org_id, principal_kind, principal_id)`.
pub const REGISTRY_REFS: &[&str] = &[
    "org_role_grants.label>principal_id@principal_agent:passed",
    "org_role_grants.added_by>added_by_id@principal_agent:passed",
    "org_seats.label>principal_id@principal_agent:passed",
    "org_service_identities.label>principal_id@principal_agent:passed",
];

/// `identity.v1.org.registry`. Registered by `ua-tools` after
/// [`MESSAGING_PART`].
pub const REGISTRY_PART: Procedure = ref_part(REGISTRY_PART_NAME, REGISTRY_REFS);

/// The name of [`PEOPLE_PART`].
pub const PEOPLE_PART_NAME: &str = "identity.v1.people";

/// The `(kind, id)` pairs a person can be named by once people exist (slice
/// M1 of `docs/identity-migration.md`): every `principal` pair of the I5
/// parts, and the two `principal_agent` pairs of a role grant (a role is a
/// person's or an agent's). Each is `user:` followed by the reference exactly
/// as its I5 part listed it. A seat and a service identity are an agent's
/// only, so `org_seats` and `org_service_identities` keep their agent-only
/// check and are not listed. `deliverable_releases` is `ua-deliverables`'
/// table, listed here as `org_role_grants` (`ua-org`'s) is in
/// [`REGISTRY_REFS`]: this part is registered by `ua-tools` alone, after
/// every part that created these checks.
pub const PEOPLE_REFS: &[&str] = &[
    "user:session_profiles.identity>principal_id@principal",
    "user:approvals.requested_by>requested_by_id@principal:passed",
    "user:approvals.resolved_by>resolved_by_id@principal:passed",
    "user:message_index.sender>sender_id@principal:passed",
    "user:relay_messages.requested_by>requested_by_id@principal:passed",
    "user:notify_outbox.agent>agent_id@principal:passed",
    "user:pending_notifications.agent>agent_id@principal:passed",
    "user:zulip_sends.agent_label>agent_id@principal:passed",
    "user:zulip_fetch_cursors.agent_label>agent_id@principal:passed",
    "user:vault_ingest_ledger.agent>agent_id@principal:passed",
    "user:org_role_grants.label>principal_id@principal_agent:passed",
    "user:org_role_grants.added_by>added_by_id@principal_agent:passed",
    "user:deliverable_releases.requester>requester_id@principal:passed",
    "user:deliverable_releases.approver>approver_id@principal:passed",
];

/// `identity.v1.people` (slice M1): replaces the two agreement checks
/// (`<table>_<id>_org_parent`, `_org_parent_update`) of each pair in
/// [`PEOPLE_REFS`] with checks that also accept `('user', <users.id>)` when
/// that user's membership in the row's organization is named by the row's
/// label. Everything else the I5 checks refuse is still refused, alike and
/// with the same message: a half pair, another organization's id, an id
/// nothing holds, and (for `principal_agent`) any node. No fill or follow
/// trigger changes: a label-resolved pair (`session_profiles`) is still
/// filled as `('agent', id)` from its label, and a `user` pair is only ever
/// one a writer passes (none does before M2). Nothing is backfilled.
///
/// The arguments carry the `user:` prefix so they do not parse as reference
/// arguments: this is not a reference part ([`reference_parts`] skips it),
/// and it adds no column. Needs `organization.v2.people` (`org_memberships`)
/// and every listed reference's part applied first.
pub const PEOPLE_PART: Procedure =
    Procedure { name: PEOPLE_PART_NAME, version: 1, standalone: false, run: people_run, args: PEOPLE_REFS };

/// The reference a [`PEOPLE_REFS`] argument names, refused unless it is a
/// `(kind, id)` pair.
pub(crate) fn people_ref(arg: &str) -> anyhow::Result<Ref> {
    let Some(reference) = arg.strip_prefix("user:") else {
        bail!("{arg:?} is not user:<reference>");
    };
    match parse(reference)? {
        Spec::Ref(r) if r.resolver.is_pair() => Ok(r),
        _ => bail!("{arg:?}: only a (<x>_kind, <x>_id) pair can name a user"),
    }
}

fn people_run(conn: &Connection, args: &'static [&'static str]) -> anyhow::Result<String> {
    if args.is_empty() {
        bail!("the people part must list at least one pair");
    }
    if !table_exists(conn, "org_memberships")? {
        bail!("org_memberships does not exist; apply organization.v2.people first");
    }
    let mut refs = Vec::with_capacity(args.len());
    for arg in args {
        let r = people_ref(arg)?;
        if !never_had(conn, &r.table)? {
            refs.push(r);
        }
    }
    // Everything is checked before anything is dropped.
    for r in &refs {
        let t = &r.table;
        if !table_exists(conn, t)? {
            bail!("{t} does not exist; apply its family's parts first");
        }
        for column in [&r.label, &r.kind(), &r.id] {
            if !has_column(conn, t, column)? {
                bail!("{t}.{column} does not exist; apply its reference part (I5) first");
            }
        }
        for suffix in ["org_parent", "org_parent_update"] {
            let name = format!("{t}_{}_{suffix}", r.id);
            if !trigger_exists(conn, &name)? {
                bail!("{name} does not exist; apply {t}'s reference part (I5) first");
            }
        }
    }
    let mut all = Vec::new();
    for r in &refs {
        let [insert, update] = parent_triggers(r, true);
        for stmt in [
            format!("DROP TRIGGER {}_{}_org_parent;", r.table, r.id),
            insert,
            format!("DROP TRIGGER {}_{}_org_parent_update;", r.table, r.id),
            update,
        ] {
            conn.execute_batch(&stmt).with_context(|| format!("{}.{}: {stmt}", r.table, r.id))?;
            all.push(stmt);
        }
    }
    Ok(all.join("\n"))
}

/// A reference-id part named `name` over `refs` (see the module comment for
/// the argument form). Version 1. Needs `identity.v1.principals` applied
/// first.
pub const fn ref_part(name: &'static str, refs: &'static [&'static str]) -> Procedure {
    Procedure { name, version: 1, standalone: false, run: refs_run, args: refs }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resolver {
    Agent,
    Node,
    GrantAgent,
    Principal,
    /// A `principal` pair whose check accepts only `agent` (until M1).
    PrincipalAgent,
    OrgAgent,
}

impl Resolver {
    /// A `(<x>_kind, <x>_id)` pair rather than a bare id.
    fn is_pair(self) -> bool {
        matches!(self, Resolver::Principal | Resolver::PrincipalAgent)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ref {
    pub(crate) table: String,
    pub(crate) label: String,
    pub(crate) id: String,
    pub(crate) resolver: Resolver,
    /// `(column, value)`: the label names a principal only on rows whose
    /// `column` holds `value`.
    pub(crate) guard: Option<(String, String)>,
    /// Writer-passed: checked, never filled or followed.
    pub(crate) passed: bool,
}

impl Ref {
    /// The kind column of a `principal` pair: `<x>_kind` beside `<x>_id`.
    pub(crate) fn kind(&self) -> String {
        format!("{}_kind", self.id.strip_suffix("_id").unwrap_or(&self.id))
    }

    /// The row's organization, as a trigger reads it: its `org_id`, or for
    /// `orgs` itself its own `id`.
    fn org(&self) -> &'static str {
        if self.resolver == Resolver::OrgAgent { "NEW.id" } else { "NEW.org_id" }
    }

    /// The organization the label resolves in, for the row `row` (`NEW` in a
    /// trigger on the table, or the table's own name in a statement over it):
    /// its `org_id`; for `orgs`, its own `id`; for a code or token, its
    /// grant's `org_id`.
    pub(crate) fn org_of(&self, row: &str) -> String {
        match self.resolver {
            Resolver::OrgAgent => format!("{row}.id"),
            Resolver::GrantAgent => {
                format!("(SELECT g.org_id FROM oauth_grants g WHERE g.family_id = {row}.family_id)")
            }
            _ => format!("{row}.org_id"),
        }
    }

    /// The principal kind the label names in `principal_names`: `node` for a
    /// node reference, `agent` for every other (a label-resolved `principal`
    /// pair names an agent until people exist, M1).
    pub(crate) fn principal_kind(&self) -> &'static str {
        if self.resolver == Resolver::Node { "node" } else { "agent" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Spec {
    Org(String),
    Ref(Ref),
}

pub(crate) fn is_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
        && !s.starts_with("sqlite_")
}

pub(crate) fn parse(arg: &str) -> anyhow::Result<Spec> {
    if let Some(table) = arg.strip_prefix("org:") {
        if !is_identifier(table) {
            bail!("{arg:?}: {table:?} is not a plain table name");
        }
        return Ok(Spec::Org(table.to_string()));
    }
    let bad =
        || anyhow::anyhow!("{arg:?} is not <table>.<label>><id>@<resolver>[:passed][?<column>=<value>]");
    let (columns, resolver) = arg.split_once('@').ok_or_else(bad)?;
    let (table, columns) = columns.split_once('.').ok_or_else(bad)?;
    let (label, id) = columns.split_once('>').ok_or_else(bad)?;
    let (resolver, guard) = match resolver.split_once('?') {
        Some((resolver, guard)) => (resolver, Some(guard.split_once('=').ok_or_else(bad)?)),
        None => (resolver, None),
    };
    let (resolver, passed) = match resolver.split_once(':') {
        Some((resolver, "passed")) => (resolver, true),
        Some(_) => return Err(bad()),
        None => (resolver, false),
    };
    let resolver = match resolver {
        "agent" => Resolver::Agent,
        "node" => Resolver::Node,
        "grant_agent" => Resolver::GrantAgent,
        "principal" => Resolver::Principal,
        "principal_agent" => Resolver::PrincipalAgent,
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
    if guard.is_some() && passed {
        bail!("{arg:?}: a writer-passed reference takes no guard");
    }
    if passed && !matches!(resolver, Resolver::Agent | Resolver::Principal | Resolver::PrincipalAgent) {
        bail!("{arg:?}: only an agent or principal reference is writer-passed");
    }
    if resolver == Resolver::PrincipalAgent && !passed {
        bail!("{arg:?}: a principal_agent reference is writer-passed");
    }
    if resolver.is_pair() && !(id.len() > 3 && id.ends_with("_id")) {
        bail!("{arg:?}: a principal reference is a (<x>_kind, <x>_id) pair");
    }
    Ok(Spec::Ref(Ref {
        table: table.into(),
        label: label.into(),
        id: id.into(),
        resolver,
        guard: guard.map(|(c, v)| (c.to_string(), v.to_string())),
        passed,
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
            if r.resolver.is_pair() {
                out.push((r.table.clone(), r.kind()));
            }
            out.push((r.table, r.id));
        }
    }
    out
}

/// The reference-id parts among `parts`, in registration order: each
/// procedure that is not standalone (I6's backfill, which reads the reference
/// parts, is) and whose every argument has [`ref_part`]'s form. Tests derive their
/// reference lists from the registered parts with it, so a new reference part
/// cannot be left out of them.
pub fn reference_parts(parts: &[crate::Part]) -> Vec<Procedure> {
    parts
        .iter()
        .filter_map(|p| match p.kind {
            crate::schema::PartKind::Procedure(proc)
                if !proc.standalone
                    && !proc.args.is_empty()
                    && proc.args.iter().all(|a| parse(a).is_ok()) =>
            {
                Some(proc)
            }
            _ => None,
        })
        .collect()
}

pub(crate) fn table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |_| Ok(true))
        .optional()
        .map(|o| o.unwrap_or(false))
}

pub(crate) fn has_column(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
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
        Resolver::Principal | Resolver::PrincipalAgent => format!(
            "(SELECT 'agent', p.agent_id FROM agents p WHERE p.org_id = {org} \
             AND p.label = NEW.{label} COLLATE NOCASE AND p.agent_id IS NOT NULL)"
        ),
    };
    match &r.guard {
        Some((column, v)) => format!("CASE WHEN NEW.{column} = '{v}' THEN {value} END"),
        None => value,
    }
}

/// SQL written for a trigger's `NEW` row, re-targeted at the row `row` of a
/// statement over the table (`UPDATE <table> ... WHERE`): every `NEW.`
/// qualifier becomes `<row>.`. The text keeps naming `NEW.<column>` so it
/// reads, and is counted by the label-key ratchet, as the column-to-column
/// comparison it is.
pub(crate) fn on_row(sql: &str, row: &str) -> String {
    sql.replace("NEW.", &format!("{row}."))
}

/// [`resolve`] for the row `row` of a statement over the reference's table
/// (the backfill, slice I6), so the backfill resolves exactly as the
/// dual-write does.
pub(crate) fn resolve_on(r: &Ref, row: &str) -> String {
    on_row(&resolve(r), row)
}

/// The condition under which a row's id is refused: set, and not the id its
/// label resolves to in the row's organization (for codes and tokens, the
/// grant's; for `orgs`, the row itself; on a row its guard excludes,
/// nothing). Agreement with the label is stricter than "some principal of
/// this organization": it refuses another organization's id, an id nothing
/// holds, and a same-organization id that disagrees with the label (once I7a
/// binds by id, such a row would act as one principal while every label read
/// says another). Every legitimate id writer agrees by construction: the
/// fill and follow triggers, I6, which resolves by label, and a writer that
/// passes a verified kind.
///
/// With `users` (a pair [`PEOPLE_PART`] rewrites), a `('user', id)` pair is
/// also accepted when `id` is the user whose membership in the row's
/// organization carries the label as its name (`org_memberships`, M1).
fn mismatch(r: &Ref, users: bool) -> String {
    let (id, label, org) = (&r.id, &r.label, r.org());
    match r.resolver {
        Resolver::Agent | Resolver::Node | Resolver::GrantAgent | Resolver::OrgAgent => {
            format!("NEW.{id} IS NOT NULL AND NEW.{id} IS NOT {}", resolve(r))
        }
        // A kind without an id, or an id without a kind, is refused too. A
        // `user` id names nothing until people exist: [`PEOPLE_PART`] (M1)
        // replaces this trigger with one that also reads `org_memberships`,
        // on the pairs it lists. `principal_agent` accepts no `node` either.
        Resolver::Principal | Resolver::PrincipalAgent => {
            let kind = r.kind();
            let agent = format!(
                "(NEW.{kind} = 'agent' AND NEW.{id} IS (SELECT p.agent_id FROM agents p \
                     WHERE p.org_id = {org} AND p.label = NEW.{label} COLLATE NOCASE))"
            );
            let accepted = if r.resolver == Resolver::Principal {
                format!(
                    "{agent} \
              OR (NEW.{kind} = 'node' AND NEW.{id} IS (SELECT p.node_id FROM nodes p \
                     WHERE p.org_id = {org} AND p.node = NEW.{label} COLLATE NOCASE))"
                )
            } else {
                agent
            };
            let accepted = if users {
                format!(
                    "{accepted} \
              OR (NEW.{kind} = 'user' AND NEW.{id} IS (SELECT m.user_id FROM org_memberships m \
                     WHERE m.org_id = {org} AND m.name = NEW.{label} COLLATE NOCASE))"
                )
            } else {
                accepted
            };
            format!(
                "(NEW.{kind} IS NULL) IS NOT (NEW.{id} IS NULL) \
             OR (NEW.{id} IS NOT NULL AND NOT ( {accepted}))"
            )
        }
    }
}

fn without_rowid(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT wr FROM pragma_table_list WHERE name = ?1", [table], |r| r.get::<_, i64>(0))
        .optional()
        .map(|o| o == Some(1))
}

fn trigger_exists(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = ?1", [name], |_| Ok(true))
        .optional()
        .map(|o| o.unwrap_or(false))
}

/// The DDL for one reference on this database.
fn ref_sql(conn: &Connection, r: &Ref) -> anyhow::Result<Vec<String>> {
    let Ref { table, label, id, resolver, guard, passed } = r;
    if !table_exists(conn, table)? {
        bail!("{table} does not exist; apply its family's parts first");
    }
    if !has_column(conn, table, label)? {
        bail!("{table} has no column {label}");
    }
    // The fill and follow triggers address their row by rowid.
    if without_rowid(conn, table)? {
        bail!("{table} is a WITHOUT ROWID table; a reference id needs a rowid");
    }
    if let Some((column, value)) = guard {
        // Written into the triggers as a SQL string literal: identifiers
        // only, checked here as well as in `parse`.
        if !is_identifier(column) || !is_identifier(value) {
            bail!("{table}: a guard's column and value must be plain identifiers");
        }
        if !has_column(conn, table, column)? {
            bail!("{table} has no column {column} for the guard");
        }
    }
    let by_grant = *resolver == Resolver::GrantAgent;
    let own_org = *resolver == Resolver::OrgAgent;
    if own_org {
        // The row is the organization; the part fixes its `id` below.
        if table != "orgs" || !has_column(conn, table, "id")? {
            bail!("{table}: an org_agent reference is on orgs itself");
        }
    } else if by_grant {
        if !has_column(conn, table, "family_id")? {
            bail!("{table} has no family_id to reach its OAuth grant");
        }
        if !has_column(conn, "oauth_grants", "org_id")? {
            bail!("oauth_grants has no org_id; list \"org:oauth_grants\" before {table}'s reference");
        }
    } else if !has_column(conn, table, "org_id")? {
        bail!("{table} has no org_id; apply its organization part first");
    } else if !trigger_exists(conn, &format!("{table}_org_immutable"))? {
        // The id is checked against the row's organization, so that column
        // must not move under it (it is also watched below).
        bail!("{table}.org_id is not immutable; apply its organization part first");
    }

    let mut out = Vec::new();
    let principal = resolver.is_pair();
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
    // The dual-write. A writer-passed reference has none: its id is the
    // writer's, checked below.
    if !passed {
        let fill_when = match guard {
            Some((column, v)) => format!("{unset} AND NEW.{label} IS NOT NULL AND NEW.{column} = '{v}'"),
            None => format!("{unset} AND NEW.{label} IS NOT NULL"),
        };
        out.push(format!(
            "CREATE TRIGGER {table}_{id}_fill AFTER INSERT ON {table} \
             WHEN {fill_when} \
             BEGIN UPDATE {table} SET {set} WHERE rowid = NEW.rowid; END;"
        ));
        // A code or token also follows its grant: moving it to another grant
        // resolves its subject again there. A guarded reference follows its
        // guard column as it follows its label.
        let also = match (by_grant, guard) {
            (true, _) => Some("family_id".to_string()),
            (false, Some((column, _))) => Some(column.clone()),
            _ => None,
        };
        let (follows, moved) = match also {
            Some(c) => (
                format!("{label}, {c}"),
                format!("(NEW.{label} IS NOT OLD.{label} OR NEW.{c} IS NOT OLD.{c})"),
            ),
            None => (label.clone(), format!("NEW.{label} IS NOT OLD.{label}")),
        };
        out.push(format!(
            "CREATE TRIGGER {table}_{id}_follow AFTER UPDATE OF {follows} ON {table} \
             WHEN {moved} AND {same} \
             BEGIN UPDATE {table} SET {set} WHERE rowid = NEW.rowid; END;"
        ));
    }

    out.extend(parent_triggers(r, false));
    if by_grant {
        // The grant side of the same rule. A grant written over an existing
        // one (`INSERT OR REPLACE`, or a delete and a new insert of its
        // `family_id`) must not put its bound codes or tokens in an
        // organization whose agent their id is not, and a grant's
        // `family_id` does not change under bound rows. A BEFORE trigger
        // fires before conflict resolution, so this also refuses REPLACE.
        let stray = format!(
            "SELECT 1 FROM {table} t WHERE t.family_id = NEW.family_id AND t.{id} IS NOT NULL \
             AND t.{id} IS NOT (SELECT p.agent_id FROM agents p WHERE p.org_id = NEW.org_id \
             AND p.label = t.{label} COLLATE NOCASE)"
        );
        let grant_message =
            format!("oauth_grants: {table} rows of this grant name an agent outside its organization");
        out.push(format!(
            "CREATE TRIGGER oauth_grants_{table}_{id}_rehome BEFORE INSERT ON oauth_grants \
             WHEN EXISTS ({stray}) BEGIN SELECT RAISE(ABORT, '{grant_message}'); END;"
        ));
        out.push(format!(
            "CREATE TRIGGER oauth_grants_{table}_{id}_rehome_update BEFORE UPDATE OF family_id, org_id ON oauth_grants \
             WHEN (NEW.family_id IS NOT OLD.family_id AND EXISTS \
                 (SELECT 1 FROM {table} t WHERE t.family_id = OLD.family_id AND t.{id} IS NOT NULL)) \
             OR EXISTS ({stray}) BEGIN SELECT RAISE(ABORT, '{grant_message}'); END;"
        ));
    }
    if own_org {
        // The organization the check reads is the row's own `id`, so it must
        // not move, and no organization row may be deleted to make room: not
        // by `UPDATE` of its id or rowid, and not by a REPLACE that resolves
        // a collision on id, slug or rowid by deleting the existing row
        // (`orgs_no_delete` does not fire on a REPLACE's delete).
        for (name, sql) in [
            (
                "orgs_id_immutable",
                "CREATE TRIGGER orgs_id_immutable BEFORE UPDATE OF id ON orgs WHEN NEW.id IS NOT OLD.id \
                 BEGIN SELECT RAISE(ABORT, 'an organization''s id cannot change'); END;",
            ),
            (
                "orgs_no_rowid_update",
                "CREATE TRIGGER orgs_no_rowid_update BEFORE UPDATE ON orgs WHEN NEW.rowid IS NOT OLD.rowid \
                 BEGIN SELECT RAISE(ABORT, 'an organization''s rowid cannot change'); END;",
            ),
            (
                "orgs_replace_refused",
                "CREATE TRIGGER orgs_replace_refused BEFORE INSERT ON orgs \
                 WHEN EXISTS (SELECT 1 FROM orgs o WHERE o.id = NEW.id OR o.slug = NEW.slug OR o.rowid = NEW.rowid) \
                 BEGIN SELECT RAISE(ABORT, 'an organization already holds this id or slug'); END;",
            ),
            (
                "orgs_replace_refused_update",
                "CREATE TRIGGER orgs_replace_refused_update BEFORE UPDATE OF slug ON orgs \
                 WHEN EXISTS (SELECT 1 FROM orgs o WHERE o.slug = NEW.slug AND o.rowid IS NOT OLD.rowid) \
                 BEGIN SELECT RAISE(ABORT, 'an organization already holds this id or slug'); END;",
            ),
        ] {
            if !trigger_exists(conn, name)? {
                out.push(sql.to_string());
            }
        }
    }
    Ok(out)
}

/// The two agreement checks of one reference, `<table>_<id>_org_parent` and
/// `<table>_<id>_org_parent_update` (see [`mismatch`] for `users`).
fn parent_triggers(r: &Ref, users: bool) -> [String; 2] {
    let Ref { table, label, id, resolver, passed, .. } = r;
    let kind = r.kind();
    let what = match resolver {
        Resolver::Node => "node",
        Resolver::Principal | Resolver::PrincipalAgent => "principal",
        _ => "agent",
    };
    let refused = mismatch(r, users);
    // Every column the check reads from the row: the id, and whatever names
    // its organization (the row's `org_id`, or a code's or token's grant).
    let watched = match resolver {
        Resolver::Principal | Resolver::PrincipalAgent => format!("{kind}, {id}, org_id"),
        Resolver::GrantAgent => format!("{id}, family_id"),
        // `orgs.id` cannot change (`orgs_id_immutable`, in `ref_sql`).
        Resolver::OrgAgent => id.clone(),
        _ => format!("{id}, org_id"),
    };
    // A writer-passed id has no follow trigger, so a relabel would leave it
    // naming the old principal: the check watches the label as well.
    let watched = if *passed { format!("{watched}, {label}") } else { watched };
    let message = format!("{table}.{id} is not the {what} its {label} names in this organization");
    [
        format!(
            "CREATE TRIGGER {table}_{id}_org_parent BEFORE INSERT ON {table} WHEN {refused} \
             BEGIN SELECT RAISE(ABORT, '{message}'); END;"
        ),
        format!(
            "CREATE TRIGGER {table}_{id}_org_parent_update BEFORE UPDATE OF {watched} ON {table} WHEN {refused} \
             BEGIN SELECT RAISE(ABORT, '{message}'); END;"
        ),
    ]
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
        let (Spec::Org(table) | Spec::Ref(Ref { table, .. })) = spec;
        if never_had(conn, table)? {
            continue;
        }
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
             CREATE TABLE grants (family_id TEXT PRIMARY KEY, subject TEXT NOT NULL);
             CREATE TRIGGER tokens_org_immutable BEFORE UPDATE OF org_id ON tokens
                 BEGIN SELECT RAISE(ABORT, 'immutable'); END;
             CREATE TRIGGER wakes_org_immutable BEFORE UPDATE OF org_id ON wakes
                 BEGIN SELECT RAISE(ABORT, 'immutable'); END;
             CREATE TRIGGER profiles_org_immutable BEFORE UPDATE OF org_id ON profiles
                 BEGIN SELECT RAISE(ABORT, 'immutable'); END;",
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
        for arg in REFS
            .iter()
            .chain(CREDENTIALS_REFS)
            .chain(WORK_REFS)
            .chain(ORGS_REFS)
            .chain(MESSAGING_REFS)
            .chain(REGISTRY_REFS)
            .chain(GUARDED_REFS)
        {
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
            "tokens.agent_label>agent_id@agent:filled",
            "wakes.node>node_id@node:passed",
            "tokens.agent_label>agent_id@agent:passed?kind=agent",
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
    fn an_id_follows_its_label_and_another_organizations_or_no_ones_id_reads_the_same() {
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
        assert!(foreign.contains("is not the agent its agent_label names in this organization"), "{foreign}");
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
                "INSERT INTO profiles (identity, session_key, principal_kind, principal_id) VALUES ('node-1', 'k', 'node', '{N}')"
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
    fn a_set_id_must_agree_with_its_label_in_its_organization() {
        let mut conn = db();
        conn.execute(
            "INSERT INTO agents (label, created_at, agent_id) \
             VALUES ('lead-1', '2026-01-01T00:00:00+00:00', 'eeeeeeee-0000-7000-8000-000000000005')",
            [],
        )
        .unwrap();
        crate::schema::apply(&mut conn, &[PART]).unwrap();
        let lead = "eeeeeeee-0000-7000-8000-000000000005";
        // Another agent of the same organization, written beside alpha-1's label.
        let e = conn
            .execute(&format!("INSERT INTO tokens (agent_label, agent_id) VALUES ('alpha-1', '{lead}')"), [])
            .unwrap_err()
            .to_string();
        assert!(e.contains("is not the agent its agent_label names in this organization"), "{e}");
        conn.execute(&format!("INSERT INTO tokens (agent_label, agent_id) VALUES ('alpha-1', '{A}')"), [])
            .unwrap();
        assert!(conn.execute(&format!("UPDATE tokens SET agent_id = '{lead}'"), []).is_err());
        // Changing the label and keeping the old id is refused; changing the label alone follows.
        assert!(
            conn.execute(&format!("UPDATE tokens SET agent_label = 'lead-1', agent_id = '{A}'"), []).is_err()
        );
        conn.execute("UPDATE tokens SET agent_label = 'lead-1'", []).unwrap();
        assert_eq!(one(&conn, "SELECT agent_id FROM tokens").as_deref(), Some(lead));
        // A profile binding of a node agrees with the node its identity names.
        assert!(
            conn.execute(
                &format!(
                    "INSERT INTO profiles (identity, session_key, principal_kind, principal_id) \
                     VALUES ('alpha-1', 'k', 'node', '{N}')"
                ),
                [],
            )
            .is_err()
        );
    }

    #[test]
    fn a_row_with_an_id_cannot_move_to_another_organization() {
        let mut conn = db();
        conn.execute_batch("DROP TRIGGER tokens_org_immutable;").unwrap();
        // Without the organization's immutability the part is refused outright.
        let e = crate::schema::apply(&mut conn, &[PART]).unwrap_err().to_string();
        assert!(e.contains("tokens.org_id is not immutable"), "{e}");

        // With it, the id check also watches org_id: dropping the tenant
        // trigger afterwards still leaves a bound row unable to move.
        let mut conn = db();
        crate::schema::apply(&mut conn, &[PART]).unwrap();
        conn.execute("INSERT INTO tokens (agent_label) VALUES ('alpha-1')", []).unwrap();
        conn.execute_batch("DROP TRIGGER tokens_org_immutable;").unwrap();
        let e = conn.execute("UPDATE tokens SET org_id = 'org-b'", []).unwrap_err().to_string();
        assert!(e.contains("is not the agent its agent_label names"), "{e}");
    }

    #[test]
    fn a_without_rowid_table_is_refused() {
        const NARROW: Procedure = ref_part("test.narrow", &["narrow.agent_label>agent_id@agent"]);
        let mut conn = db();
        conn.execute_batch(
            "CREATE TABLE narrow (k TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                  agent_label TEXT) WITHOUT ROWID;
             CREATE TRIGGER narrow_org_immutable BEFORE UPDATE OF org_id ON narrow
                 BEGIN SELECT RAISE(ABORT, 'immutable'); END;",
        )
        .unwrap();
        let e = crate::schema::apply(&mut conn, &[NARROW]).unwrap_err().to_string();
        assert!(e.contains("WITHOUT ROWID"), "{e}");
        assert!(!has_column(&conn, "narrow", "agent_id").unwrap(), "nothing is left behind");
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
        "passed.who>who_id@principal:passed",
        "passed.approver>approver_id@agent:passed",
    ];
    const GUARDED: Procedure = ref_part("test.guarded", GUARDED_REFS);

    fn guarded_db() -> Connection {
        let mut conn = db();
        conn.execute_batch(
            "CREATE TABLE asks (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', requested_by TEXT);
             CREATE TABLE assignments (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                       target_type TEXT NOT NULL, target TEXT NOT NULL);
             CREATE TABLE passed (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                  who TEXT, approver TEXT);
             CREATE TRIGGER asks_org_immutable BEFORE UPDATE OF org_id ON asks
                 BEGIN SELECT RAISE(ABORT, 'immutable'); END;
             CREATE TRIGGER assignments_org_immutable BEFORE UPDATE OF org_id ON assignments
                 BEGIN SELECT RAISE(ABORT, 'immutable'); END;
             CREATE TRIGGER passed_org_immutable BEFORE UPDATE OF org_id ON passed
                 BEGIN SELECT RAISE(ABORT, 'immutable'); END;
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
            assert!(
                e.contains(
                    "asks.requested_by_id is not the principal its requested_by names in this organization"
                ),
                "{sql}: {e}"
            );
        }
        assert_eq!(
            reference_columns(GUARDED_REFS)[..2],
            [
                ("asks".to_string(), "requested_by_kind".to_string()),
                ("asks".into(), "requested_by_id".into())
            ]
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
                &format!(
                    "INSERT INTO assignments (target_type, target, target_id) VALUES ('profile', 'p', '{A}')"
                ),
                [],
            )
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("assignments.target_id is not the agent its target names in this organization"),
            "{e}"
        );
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
        assert!(
            e.contains("orgs.consolidator_id is not the agent its consolidator names in this organization"),
            "{e}"
        );
        conn.execute(
            "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at, consolidator)
                 VALUES ('org-c', 'org-c', 'C', 'active', '[]', '2026-01-01T00:00:00+00:00', 'alpha-1')",
            [],
        )
        .unwrap();
        assert_eq!(
            one(&conn, "SELECT consolidator_id FROM orgs WHERE id = 'org-c'"),
            None,
            "alpha-1 is default's"
        );
        // Nothing moves or deletes an organization row: each write below is
        // refused and every organization keeps its id, rowid and slug.
        let snapshot = |conn: &Connection| -> Vec<(i64, String, String)> {
            conn.prepare("SELECT rowid, id, slug FROM orgs ORDER BY rowid")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let before = snapshot(&conn);
        let rowid_of = |id: &str| -> i64 {
            conn.query_row("SELECT rowid FROM orgs WHERE id = ?1", [id], |r| r.get(0)).unwrap()
        };
        let (b_rowid, c_rowid) = (rowid_of("org-b"), rowid_of("org-c"));
        let refused = |sql: &str, why: &str| {
            let e = conn.execute(sql, []).unwrap_err().to_string();
            assert!(e.contains(why), "{sql}: {e}");
        };
        let row = |verb: &str, rowid: &str, id: &str, slug: &str| {
            format!(
                "{verb} INTO orgs ({}id, slug, display_name, status, allowed_profiles, created_at)
                 VALUES ({rowid}'{id}', '{slug}', 'Y', 'active', '[]', '2026-01-01T00:00:00+00:00')",
                if rowid.is_empty() { "" } else { "rowid, " }
            )
        };
        let id_fixed = "an organization's id cannot change";
        let held = "an organization already holds this id or slug";
        // A rename, with or without a consolidator id (the NULL-consolidator
        // rename used to strand every tenant row of the organization).
        refused("UPDATE orgs SET id = 'org-z' WHERE id = 'org-c'", id_fixed);
        refused("UPDATE orgs SET id = 'org-z' WHERE id = 'org-b'", id_fixed);
        refused("UPDATE OR REPLACE orgs SET id = 'org-b' WHERE id = 'org-c'", id_fixed);
        // A rowid change onto another organization's rowid.
        refused(
            &format!("UPDATE OR REPLACE orgs SET rowid = {b_rowid} WHERE id = 'org-c'"),
            "an organization's rowid cannot change",
        );
        // An insert colliding on id, on slug or on rowid.
        refused(&row("INSERT OR REPLACE", "", "org-c", "org-new"), held);
        refused(&row("INSERT OR REPLACE", "", "org-new", "org-b"), held);
        refused(&row("INSERT OR REPLACE", &format!("{c_rowid}, "), "org-new", "org-new"), held);
        // A slug update colliding with another organization's slug.
        refused("UPDATE OR REPLACE orgs SET slug = 'org-b' WHERE id = 'org-c'", held);
        assert_eq!(snapshot(&conn), before);
        let b_agents: i64 =
            conn.query_row("SELECT COUNT(*) FROM agents WHERE org_id = 'org-b'", [], |r| r.get(0)).unwrap();
        assert_eq!(b_agents, 1, "org-b's agents still name a live organization");
        // What still works: the one UPDATE the tree makes on `orgs`, and a
        // new organization, whose consolidator id is checked on insert.
        conn.execute("UPDATE orgs SET allow_remote_embedder = 1 WHERE id = 'org-b'", []).unwrap();
        conn.execute(&row("INSERT", "", "org-d", "org-d"), []).unwrap();
        refused(
            &format!(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at, consolidator,
                     consolidator_id)
                 VALUES ('org-e', 'org-e', 'E', 'active', '[]', '2026-01-01T00:00:00+00:00', 'beta-1', '{B}')"
            ),
            "orgs.consolidator_id is not the agent",
        );
    }

    #[test]
    fn a_writer_passed_id_must_move_with_its_label() {
        let conn = guarded_db();
        conn.execute(
            &format!("INSERT INTO passed (who, who_kind, who_id, approver, approver_id) VALUES ('alpha-1', 'agent', '{A}', 'alpha-1', '{A}')"),
            [],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO agents (label, created_at, agent_id) VALUES ('alpha-2', '2026-01-01T00:00:00+00:00', 'aaaaaaaa-0000-7000-8000-00000000000a');",
        )
        .unwrap();
        // Another agent of the organization, another organization's agent and
        // a person's label: each relabel alone is refused.
        for label in ["alpha-2", "beta-1", "operator"] {
            for (col, id) in [("who", "who_id"), ("approver", "approver_id")] {
                let e = conn
                    .execute(&format!("UPDATE passed SET {col} = '{label}' WHERE id = 1"), [])
                    .unwrap_err()
                    .to_string();
                assert!(e.contains(&format!("passed.{id} is not the")), "{col} -> {label}: {e}");
            }
        }
        // The label and the id moving together, agreeing, is accepted; so is
        // clearing the id with a relabel to a person.
        conn.execute(
            "UPDATE passed SET who = 'alpha-2', who_id = 'aaaaaaaa-0000-7000-8000-00000000000a' WHERE id = 1",
            [],
        )
        .unwrap();
        conn.execute("UPDATE passed SET approver = 'operator', approver_id = NULL WHERE id = 1", []).unwrap();
        // A row whose id was never set relabels freely (an approval being
        // resolved sets `resolved_by` while its pair is NULL).
        conn.execute("INSERT INTO passed (who) VALUES ('alpha-1')", []).unwrap();
        conn.execute("UPDATE passed SET who = 'operator' WHERE id = 2", []).unwrap();
    }

    #[test]
    fn a_guard_value_must_be_an_identifier_where_the_builder_writes_it() {
        let conn = guarded_db();
        for (column, value) in
            [("target_type", "agent' OR '1'='1"), ("target_type", "Agent"), ("x y", "agent")]
        {
            let r = Ref {
                table: "assignments".into(),
                label: "target".into(),
                id: "other_id".into(),
                resolver: Resolver::Agent,
                guard: Some((column.into(), value.into())),
                passed: false,
            };
            let e = ref_sql(&conn, &r).unwrap_err().to_string();
            assert!(e.contains("must be plain identifiers"), "{column} {value}: {e}");
        }
    }

    #[test]
    fn a_writer_passed_reference_is_checked_and_never_filled() {
        let conn = guarded_db();
        assert!(
            !conn
                .prepare("SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'passed_%_fill'")
                .unwrap()
                .exists([])
                .unwrap()
        );
        conn.execute("INSERT INTO passed (who, approver) VALUES ('alpha-1', 'alpha-1')", []).unwrap();
        assert_eq!(one(&conn, "SELECT who_id FROM passed"), None, "never inferred from the label");
        assert_eq!(one(&conn, "SELECT approver_id FROM passed"), None);
        // A writer that passes the verified kind and id is accepted when they
        // agree with the label, and refused otherwise.
        conn.execute(
            &format!(
                "INSERT INTO passed (who, who_kind, who_id, approver, approver_id)
                 VALUES ('alpha-1', 'agent', '{A}', 'alpha-1', '{A}')"
            ),
            [],
        )
        .unwrap();
        for sql in [
            format!("INSERT INTO passed (who, who_kind, who_id) VALUES ('alpha-1', 'agent', '{B}')"),
            format!("INSERT INTO passed (who, who_kind, who_id) VALUES ('legacy-1', 'agent', '{A}')"),
            format!("INSERT INTO passed (approver, approver_id) VALUES ('beta-1', '{B}')"),
            format!("UPDATE passed SET approver_id = '{B}' WHERE id = 1"),
        ] {
            assert!(conn.execute(&sql, []).is_err(), "{sql}");
        }
    }

    #[test]
    fn every_registry_reference_is_a_writer_passed_pair() {
        // Slice I5d: an authority input a person can hold is never resolved
        // from its label (open question 14).
        for arg in REGISTRY_REFS {
            let Spec::Ref(r) = parse(arg).unwrap() else { panic!("{arg}: no org: argument in I5d") };
            assert!(r.passed && r.resolver == Resolver::PrincipalAgent && r.guard.is_none(), "{arg}");
        }
        assert_eq!(
            reference_columns(REGISTRY_REFS),
            [
                ("org_role_grants", "principal_kind"),
                ("org_role_grants", "principal_id"),
                ("org_role_grants", "added_by_kind"),
                ("org_role_grants", "added_by_id"),
                ("org_seats", "principal_kind"),
                ("org_seats", "principal_id"),
                ("org_service_identities", "principal_kind"),
                ("org_service_identities", "principal_id"),
            ]
            .map(|(t, c)| (t.to_string(), c.to_string()))
        );
    }

    /// The registry tables as `organization.registry.v1` creates them (the
    /// parts of `ua-org`, which this crate cannot name), with the tenant
    /// triggers `organization.v1.registry.tenant` generates.
    fn registry_db() -> Connection {
        const TENANT: Procedure = crate::org::tenant_part(
            "test.registry.tenant",
            &["org_role_grants", "org_seats", "org_service_identities"],
        );
        let mut conn = db();
        conn.execute_batch(
            "CREATE TABLE org_role_grants (org_id TEXT NOT NULL REFERENCES orgs(id),
                 label TEXT NOT NULL COLLATE NOCASE, role TEXT NOT NULL, added_by TEXT NOT NULL,
                 added_at TEXT NOT NULL, PRIMARY KEY (org_id, label));
             CREATE TABLE org_seats (org_id TEXT NOT NULL, label TEXT NOT NULL COLLATE NOCASE,
                 office_id TEXT NOT NULL, profile TEXT NOT NULL, agent_kind TEXT NOT NULL,
                 created_at TEXT NOT NULL, PRIMARY KEY (org_id, label));
             CREATE TABLE org_service_identities (org_id TEXT NOT NULL REFERENCES orgs(id),
                 label TEXT NOT NULL COLLATE NOCASE, PRIMARY KEY (org_id, label));",
        )
        .unwrap();
        crate::schema::apply(&mut conn, &[TENANT]).unwrap();
        conn
    }

    #[test]
    fn the_registry_part_records_no_id_from_a_label_and_checks_a_passed_one() {
        let mut conn = registry_db();
        crate::schema::apply(&mut conn, &[REGISTRY_PART]).unwrap();
        for (table, id) in [
            ("org_role_grants", "principal_id"),
            ("org_role_grants", "added_by_id"),
            ("org_seats", "principal_id"),
            ("org_service_identities", "principal_id"),
        ] {
            assert!(!trigger_exists(&conn, &format!("{table}_{id}_fill")).unwrap(), "{table}.{id}");
            assert!(!trigger_exists(&conn, &format!("{table}_{id}_follow")).unwrap(), "{table}.{id}");
            assert!(trigger_exists(&conn, &format!("{table}_{id}_org_parent")).unwrap(), "{table}.{id}");
            assert!(!without_rowid(&conn, table).unwrap(), "{table}");
        }
        // alpha-1 holds an agents row (a person who heartbeats has one too):
        // nothing is inferred from the label.
        conn.execute_batch(
            "INSERT INTO org_role_grants (org_id, label, role, added_by, added_at)
                 VALUES ('default', 'alpha-1', 'member', 'alpha-1', 'now');
             INSERT INTO org_seats (org_id, label, office_id, profile, agent_kind, created_at)
                 VALUES ('default', 'alpha-1', 'o', 'developer', 'local', 'now');
             INSERT INTO org_service_identities (org_id, label) VALUES ('default', 'alpha-1');",
        )
        .unwrap();
        for sql in [
            "SELECT principal_id FROM org_role_grants",
            "SELECT added_by_id FROM org_role_grants",
            "SELECT principal_id FROM org_seats",
            "SELECT principal_id FROM org_service_identities",
        ] {
            assert_eq!(one(&conn, sql), None, "{sql}");
        }
        // A passed pair that agrees is accepted; another organization's id, an
        // id nobody holds and a half pair are refused alike.
        conn.execute(
            &format!(
                "INSERT INTO org_service_identities (org_id, label, principal_kind, principal_id)
                 VALUES ('org-b', 'beta-1', 'agent', '{B}')"
            ),
            [],
        )
        .unwrap();
        let why =
            "org_service_identities.principal_id is not the principal its label names in this organization";
        for sql in [
            format!(
                "INSERT INTO org_service_identities (org_id, label, principal_kind, principal_id) VALUES ('default', 'x', 'agent', '{B}')"
            ),
            "INSERT INTO org_service_identities (org_id, label, principal_kind, principal_id) \
             VALUES ('default', 'y', 'agent', 'dddddddd-0000-7000-8000-000000000004')"
                .to_string(),
            "INSERT INTO org_service_identities (org_id, label, principal_kind) VALUES ('default', 'z', 'agent')"
                .to_string(),
            format!("UPDATE org_service_identities SET principal_kind = 'agent', principal_id = '{B}' WHERE org_id = 'default'"),
        ] {
            let e = conn.execute(&sql, []).unwrap_err().to_string();
            assert!(e.contains(why), "{sql}: {e}");
        }
    }

    /// S1 of the I5d review: one label can name an agent and a node of the same
    /// organization. `principal` accepts the node's pair there; `principal_agent`
    /// refuses it, and a `user` pair, and accepts only the agent's.
    #[test]
    fn a_principal_agent_pair_names_an_agent_only() {
        const TWIN: &str = "eeeeeeee-0000-7000-8000-000000000005";
        const PAIRS: Procedure = ref_part(
            "test.twin",
            &["twins.wide>wide_id@principal:passed", "twins.narrow>narrow_id@principal_agent:passed"],
        );
        for bad in ["twins.narrow>narrow_id@principal_agent", "twins.narrow>narrow@principal_agent:passed"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let mut conn = db();
        conn.execute_batch(&format!(
            "INSERT INTO nodes (node, registered_at, node_id) VALUES ('alpha-1', '2026-01-01T00:00:00+00:00', '{TWIN}');
             CREATE TABLE twins (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                 wide TEXT, narrow TEXT);
             CREATE TRIGGER twins_org_immutable BEFORE UPDATE OF org_id ON twins
                 BEGIN SELECT RAISE(ABORT, 'immutable'); END;"
        ))
        .unwrap();
        crate::schema::apply(&mut conn, &[PAIRS]).unwrap();
        // The control: the same node pair on the same label is a `principal`'s.
        conn.execute(
            &format!("INSERT INTO twins (wide, wide_kind, wide_id) VALUES ('alpha-1', 'node', '{TWIN}')"),
            [],
        )
        .unwrap();
        let why = "twins.narrow_id is not the principal its narrow names in this organization";
        for (kind, id) in [("node", TWIN), ("user", "u-1"), ("agent", TWIN), ("node", A)] {
            let e = conn
                .execute(
                    &format!("INSERT INTO twins (narrow, narrow_kind, narrow_id) VALUES ('alpha-1', '{kind}', '{id}')"),
                    [],
                )
                .unwrap_err()
                .to_string();
            assert!(e.contains(why), "{kind} {id}: {e}");
        }
        conn.execute(
            &format!("INSERT INTO twins (narrow, narrow_kind, narrow_id) VALUES ('alpha-1', 'agent', '{A}')"),
            [],
        )
        .unwrap();
        for (kind, id) in [("node", TWIN), ("user", "u-1")] {
            let e = conn
                .execute(
                    &format!("UPDATE twins SET narrow_kind = '{kind}', narrow_id = '{id}' WHERE id = 2"),
                    [],
                )
                .unwrap_err()
                .to_string();
            assert!(e.contains(why), "update to {kind}: {e}");
        }
        assert_eq!(
            one(&conn, "SELECT narrow_kind || ':' || narrow_id FROM twins WHERE id = 2"),
            Some(format!("agent:{A}"))
        );
        // Every registry reference is this form: a node pair on a label that
        // also names an agent is refused on each, and the agent's accepted.
        let mut conn = registry_db();
        conn.execute_batch(&format!(
            "INSERT INTO nodes (node, registered_at, node_id) VALUES ('alpha-1', '2026-01-01T00:00:00+00:00', '{TWIN}');"
        ))
        .unwrap();
        crate::schema::apply(&mut conn, &[REGISTRY_PART]).unwrap();
        let row = |table: &str, kind: &str, id: &str, by: (&str, &str)| {
            match table {
            "org_role_grants" => format!(
                "INSERT INTO org_role_grants (org_id, label, role, added_by, added_at, principal_kind, principal_id, added_by_kind, added_by_id)
                 VALUES ('default', 'alpha-1', 'org_admin', 'alpha-1', 'now', {kind}, {id}, {}, {})",
                by.0, by.1
            ),
            "org_seats" => format!(
                "INSERT INTO org_seats (org_id, label, office_id, profile, agent_kind, created_at, principal_kind, principal_id)
                 VALUES ('default', 'alpha-1', 'o', 'developer', 'local', 'now', {kind}, {id})"
            ),
            _ => format!(
                "INSERT INTO org_service_identities (org_id, label, principal_kind, principal_id) VALUES ('default', 'alpha-1', {kind}, {id})"
            ),
        }
        };
        let (agent, node, user) = (format!("'{A}'"), format!("'{TWIN}'"), "'u-1'".to_string());
        for table in ["org_role_grants", "org_seats", "org_service_identities"] {
            for (kind, id, by, column) in [
                ("'node'", &node, ("NULL", "NULL"), "principal_id"),
                ("'user'", &user, ("NULL", "NULL"), "principal_id"),
                ("NULL", &"NULL".to_string(), ("'node'", node.as_str()), "added_by_id"),
                ("NULL", &"NULL".to_string(), ("'user'", user.as_str()), "added_by_id"),
            ] {
                if column == "added_by_id" && table != "org_role_grants" {
                    continue;
                }
                let e = conn.execute(&row(table, kind, id, by), []).unwrap_err().to_string();
                assert!(
                    e.contains(&format!("{table}.{column} is not the principal")),
                    "{table} {kind} {by:?}: {e}"
                );
            }
            conn.execute(&row(table, "'agent'", &agent, ("'agent'", agent.as_str())), []).unwrap();
        }
    }

    /// Slice M1: every argument of [`PEOPLE_PART`] is `user:` and a pair one
    /// of this crate's I5 parts listed, word for word (the two
    /// `deliverable_releases` pairs are `ua-deliverables`' and are checked
    /// in `ua-tools`, `people_schema.rs`); no seat or service identity.
    #[test]
    fn the_people_arguments_are_released_pairs_a_person_can_hold() {
        let released: Vec<&str> = CREDENTIALS_REFS
            .iter()
            .chain(WORK_REFS)
            .chain(MESSAGING_REFS)
            .chain(REGISTRY_REFS)
            .copied()
            .collect();
        for arg in PEOPLE_REFS {
            let r = people_ref(arg).unwrap();
            let plain = arg.strip_prefix("user:").unwrap();
            assert!(parse(arg).is_err(), "{arg}: not a reference argument, so not a reference part");
            if r.table != "deliverable_releases" {
                assert!(released.contains(&plain), "{arg} is not a released I5 reference");
            }
            assert!(!["org_seats", "org_service_identities"].contains(&r.table.as_str()), "{arg}");
        }
        for bad in [
            "session_profiles.identity>principal_id@principal",
            "user:tokens.agent_label>agent_id@agent",
            "user:wakes.node>node_id@node",
            "user:nobody",
        ] {
            assert!(people_ref(bad).is_err(), "{bad}");
        }
        let part = crate::Part::from(PEOPLE_PART);
        assert!(reference_parts(&[part]).is_empty(), "the people part adds no reference");
    }

    /// Slice M1: a listed pair also accepts `('user', id)` when `id` is the
    /// user whose membership in the row's organization carries the label;
    /// nothing else the I5 check refused is accepted, and a pair the part
    /// does not list still refuses every `user`.
    #[test]
    fn the_people_part_lets_a_listed_pair_name_a_member_of_the_rows_organization() {
        const TWIN: &str = "eeeeeeee-0000-7000-8000-000000000005";
        const PAIRS: Procedure = ref_part(
            "test.twin",
            &[
                "twins.wide>wide_id@principal:passed",
                "twins.narrow>narrow_id@principal_agent:passed",
                "twins.seat>seat_id@principal_agent:passed",
            ],
        );
        const PEOPLE: Procedure = Procedure {
            name: "test.people",
            version: 1,
            standalone: false,
            run: people_run,
            args: &[
                "user:twins.wide>wide_id@principal:passed",
                "user:twins.narrow>narrow_id@principal_agent:passed",
            ],
        };
        let mut conn = db();
        conn.execute_batch(&format!(
            "INSERT INTO nodes (node, registered_at, node_id) VALUES ('alpha-1', '2026-01-01T00:00:00+00:00', '{TWIN}');
             CREATE TABLE twins (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default',
                                 wide TEXT, narrow TEXT, seat TEXT);
             CREATE TRIGGER twins_org_immutable BEFORE UPDATE OF org_id ON twins
                 BEGIN SELECT RAISE(ABORT, 'immutable'); END;"
        ))
        .unwrap();
        crate::schema::apply(&mut conn, &[PAIRS]).unwrap();
        let e = crate::schema::apply(&mut conn, &[PEOPLE]).unwrap_err().to_string();
        assert!(e.contains("org_memberships does not exist"), "{e}");
        conn.execute_batch(
            "CREATE TABLE org_memberships (org_id TEXT NOT NULL, user_id TEXT NOT NULL, name TEXT NOT NULL,
                                           PRIMARY KEY (org_id, user_id));
             INSERT INTO org_memberships VALUES ('default', 'u-1', 'alpha-1'), ('org-b', 'u-2', 'alpha-1'),
                                                ('default', 'u-3', 'gamma-1');",
        )
        .unwrap();
        crate::schema::apply(&mut conn, &[PEOPLE]).unwrap();
        let insert = |column: &str, label: &str, kind: &str, id: &str| {
            conn.execute(
                &format!(
                    "INSERT INTO twins ({column}, {column}_kind, {column}_id) VALUES ('{label}', {kind}, {id})"
                ),
                [],
            )
        };
        for column in ["wide", "narrow"] {
            let why =
                format!("twins.{column}_id is not the principal its {column} names in this organization");
            // The member of the row's organization, matched case-insensitively.
            insert(column, "ALPHA-1", "'user'", "'u-1'").unwrap();
            // The agent is still accepted.
            insert(column, "alpha-1", "'agent'", &format!("'{A}'")).unwrap();
            // Another organization's member of the same name, a member whose
            // name is another label, nobody, and a half pair: refused alike.
            for (label, kind, id) in [
                ("alpha-1", "'user'", "'u-2'"),
                ("alpha-1", "'user'", "'u-3'"),
                ("alpha-1", "'user'", "'u-9'"),
                ("alpha-1", "'user'", "NULL"),
                ("alpha-1", "NULL", "'u-1'"),
            ] {
                let e = insert(column, label, kind, id).unwrap_err().to_string();
                assert!(e.contains(&why), "{column} {label} {kind} {id}: {e}");
            }
            // The update check is replaced too, and still watches the label.
            let e = conn
                .execute(&format!("UPDATE twins SET {column}_id = 'u-2' WHERE {column}_kind = 'user'"), [])
                .unwrap_err()
                .to_string();
            assert!(e.contains(&why), "{e}");
            let e = conn
                .execute(&format!("UPDATE twins SET {column} = 'gamma-1' WHERE {column}_kind = 'user'"), [])
                .unwrap_err()
                .to_string();
            assert!(e.contains(&why), "a relabel without the id: {e}");
        }
        // `principal` still accepts the node; `principal_agent` still refuses it.
        insert("wide", "alpha-1", "'node'", &format!("'{TWIN}'")).unwrap();
        assert!(insert("narrow", "alpha-1", "'node'", &format!("'{TWIN}'")).is_err());
        // A pair the part does not list keeps its agent-only check.
        let e = insert("seat", "alpha-1", "'user'", "'u-1'").unwrap_err().to_string();
        assert!(e.contains("twins.seat_id is not the principal"), "{e}");
        insert("seat", "alpha-1", "'agent'", &format!("'{A}'")).unwrap();
        // Re-applying the recorded part changes nothing.
        assert!(crate::schema::apply(&mut conn, &[PAIRS, PEOPLE]).unwrap().is_empty());
    }

    #[test]
    fn the_people_part_needs_each_pairs_reference_part_first() {
        const PEOPLE: Procedure = Procedure {
            name: "test.people",
            version: 1,
            standalone: false,
            run: people_run,
            args: &["user:twins.wide>wide_id@principal:passed"],
        };
        let mut conn = db();
        conn.execute_batch(
            "CREATE TABLE org_memberships (org_id TEXT, user_id TEXT, name TEXT);
             CREATE TABLE twins (id INTEGER PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default', wide TEXT,
                                 wide_kind TEXT, wide_id TEXT);",
        )
        .unwrap();
        let e = crate::schema::apply(&mut conn, &[PEOPLE]).unwrap_err().to_string();
        assert!(e.contains("twins_wide_id_org_parent does not exist"), "{e}");
        assert_eq!(
            one(&conn, "SELECT group_concat(name) FROM schema_parts WHERE name = 'test.people'"),
            None
        );
    }

    #[test]
    fn reference_parts_are_found_by_their_arguments() {
        const TENANT: Procedure = crate::org::tenant_part("test.tenant", &["org_seats"]);
        let parts = [
            crate::Part::from(crate::ledger::SCHEMA),
            crate::Part::from(TENANT),
            crate::Part::from(CREDENTIALS_PART),
            crate::Part::from(REGISTRY_PART),
        ];
        let names: Vec<&str> = reference_parts(&parts).iter().map(|p| p.name).collect();
        assert_eq!(names, [CREDENTIALS_PART_NAME, REGISTRY_PART_NAME]);
    }

    /// Hub #2850 (1): a code or token's follow trigger also watches its
    /// `family_id`, so an unbound row moved onto a grant whose organization
    /// holds its subject is bound there, and moved off it is unbound.
    #[test]
    fn a_grant_agent_id_follows_a_move_to_another_grant() {
        const GRANTS: Procedure =
            ref_part("test.grants", &["org:oauth_grants", "codes.subject>subject_id@grant_agent"]);
        let mut conn = db();
        conn.execute_batch(
            "CREATE TABLE oauth_grants (family_id TEXT PRIMARY KEY, subject TEXT NOT NULL);
             CREATE TABLE codes (code TEXT PRIMARY KEY, family_id TEXT NOT NULL, subject TEXT NOT NULL);",
        )
        .unwrap();
        crate::schema::apply(&mut conn, &[GRANTS]).unwrap();
        conn.execute_batch(
            "INSERT INTO oauth_grants (family_id, org_id, subject) VALUES ('g-a', 'default', 'alpha-1');
             INSERT INTO oauth_grants (family_id, org_id, subject) VALUES ('g-a2', 'default', 'alpha-1');
             INSERT INTO oauth_grants (family_id, org_id, subject) VALUES ('g-b', 'org-b', 'beta-1');
             INSERT INTO codes (code, family_id, subject) VALUES ('c1', 'g-gone', 'alpha-1');
             INSERT INTO codes (code, family_id, subject) VALUES ('c2', 'g-b', 'alpha-1');",
        )
        .unwrap();
        let id = |code: &str| one(&conn, &format!("SELECT subject_id FROM codes WHERE code = '{code}'"));
        assert_eq!((id("c1"), id("c2")), (None, None), "no grant, and a grant of another organization");
        conn.execute("UPDATE codes SET family_id = 'g-a' WHERE code = 'c1'", []).unwrap();
        conn.execute("UPDATE codes SET family_id = 'g-a2' WHERE code = 'c2'", []).unwrap();
        assert_eq!((id("c1").as_deref(), id("c2").as_deref()), (Some(A), Some(A)), "bound by the move");
        conn.execute("UPDATE codes SET family_id = 'g-a2' WHERE code = 'c1'", []).unwrap();
        assert_eq!(id("c1").as_deref(), Some(A), "same organization: still bound");
        // A bound row moved to org-b's grant, where alpha-1 names nobody, is
        // refused while it keeps its id; clearing the id in the move is not.
        let e = conn.execute("UPDATE codes SET family_id = 'g-b' WHERE code = 'c1'", []).unwrap_err();
        assert!(e.to_string().contains("codes.subject_id is not the agent"), "{e}");
        conn.execute("UPDATE codes SET family_id = 'g-b', subject_id = NULL WHERE code = 'c1'", []).unwrap();
        assert_eq!(id("c1"), None);
    }

    #[test]
    fn the_resolver_reads_i4s_org_local_name_index() {
        let conn = guarded_db();
        for (sql, index) in [
            (
                "SELECT p.agent_id FROM agents p WHERE p.org_id = ?1 AND p.label = ?2 COLLATE NOCASE",
                "agents_org_label_nocase",
            ),
            (
                "SELECT p.node_id FROM nodes p WHERE p.org_id = ?1 AND p.node = ?2 COLLATE NOCASE",
                "nodes_org_node_nocase",
            ),
        ] {
            let plan: Vec<String> = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map(["default", "x"], |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert!(plan.iter().any(|d| d.contains(&format!("USING INDEX {index}"))), "{plan:?}");
            assert!(!plan.iter().any(|d| d.starts_with("SCAN")), "{plan:?}");
        }
        // The same, as the fill trigger runs it (a correlated subquery).
        conn.execute_batch("CREATE TEMP TABLE probe (org_id TEXT, label TEXT);").unwrap();
        let r = Ref {
            table: "probe".into(),
            label: "label".into(),
            id: "agent_id".into(),
            resolver: Resolver::Agent,
            guard: None,
            passed: false,
        };
        let sql = format!("EXPLAIN QUERY PLAN SELECT {} FROM probe", resolve(&r).replace("NEW.", "probe."));
        let plan: Vec<String> = conn
            .prepare(&sql)
            .unwrap()
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(plan.iter().any(|d| d.contains("USING INDEX agents_org_label_nocase")), "{plan:?}");
    }
}
