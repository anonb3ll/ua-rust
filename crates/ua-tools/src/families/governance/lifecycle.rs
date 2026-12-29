//! Agent lifecycle: pause, resume, terminate, retire and unretire an agent.
//!
//! An agent is `active`, `paused`, `terminated` or `retired`. The current
//! state is one row in `agent_lifecycle` (an agent with no row is `active`);
//! every change also appends an `agent.lifecycle` ledger event
//! (`kind: lifecycle.changed`) in the same write transaction.
//!
//! What a state does:
//!
//! - **Claims.** A paused, terminated or retired agent takes no work: the one
//!   claim gate ([`super::claim_block`]) refuses its `task_claim` (renewals
//!   too), `task_update` into `doing`, dispatch runs bound to it and its
//!   nodes' enqueues and claims, with the reason code `agent_<state>`.
//! - **Work in flight.** Pause, terminate and retire request a stop on what
//!   the hub can reach and report each as a `stops` row with an honest
//!   `control`: live dispatch runs go through the `dispatch_cancel` path
//!   (`confirmed` or `requested`), claimed node items are flagged for the
//!   node (`requested`), and a self-picked-up `doing` claim has no process
//!   the hub controls (`unsupported`). Pause leaves queued node items queued:
//!   `node_claim` refuses the paused owner, so they wait for the resume.
//!   Terminate and retire also cancel queued node items.
//! - **Terminate** also releases the agent's `doing` claims (back to `open`)
//!   in the state change's transaction, so another agent can take the work.
//! - **Retire** is the decommission marker. It is refused while the agent
//!   holds `doing` claims, and in the same transaction it revokes the
//!   agent's managed tokens (`agent_tokens`), OAuth sign-ins and node
//!   session credentials. The HTTP
//!   adapter refuses a retired identity's static token too ([`is_retired`]).
//!   `agent_resume` cannot undo it; only `agent_unretire` can, and that
//!   re-issues nothing.
//!
//! Authority: a lifecycle operator (or a human identity) may change any
//! agent. An agent may pause or terminate itself, and resume only from a
//! stop it imposed on itself. A stop an operator imposes is recorded in
//! `imposed_by` and survives the agent's own later transitions (an operator
//! pause followed by a self-terminate is still the operator's stop); only an
//! operator transition back to `active` clears it. Retire and unretire are
//! operator actions only, for an agent's own label too.
//!
//! **Forget** (`agent_forget`, lifecycle operators only) deletes a retired
//! agent's row, its lifecycle row, its profile bindings and its seats, so the label can
//! be registered again; its sessions, notes and revoked tokens stay as
//! history in its organization. It first revokes, again, every managed
//! token, OAuth sign-in and session credential issued for the label since
//! the retire, so a credential minted after the retire never comes back to
//! life with the label. It is refused while the agent still owns a node in
//! service (`agent_owns_nodes`; retire the nodes first), since a node is
//! keyed by its owner's label and would pass to whoever registers it next.
//! In the default organization it is refused for a label hub configuration
//! names ([`agents::Reserved`]: a static token, `[profiles]`,
//! `agent_scopes`, `agent_workspaces`, `oauth_identities` and the rest):
//! the retired lifecycle row is the only thing that keeps a
//! static configuration token, which cannot be revoked, from
//! authenticating, so such a label is forgotten only after the operator
//! removes it from configuration. Refusing was chosen over a tombstone
//! that [`is_retired`] would honour: a tombstone keeps the label unusable
//! forever, which is what forget exists to undo, and it would need a second
//! store that every credential path must remember to read.
//!
//! Ids (slice I7b of `docs/identity-migration.md`): an action names its agent
//! by label, the lookup key, and resolves the agent's id once; every row it
//! reads or writes after that is found by the id (the lifecycle row, tokens,
//! OAuth sign-ins, session credentials, claims, node items, runs, owned
//! nodes, profile bindings), so a rename does not hide the agent's rows from
//! it and a row bound to another agent's id is never touched, even under the
//! same label. The label reaches only rows whose id is `NULL`. A lifecycle
//! row a rename left under an earlier name is moved to the current one
//! before the write ([`ua_store::principal_ids::lifecycle_follow_rename`]).
//! A row of the label with no id (one I6's birth propagation left unbound)
//! is bound to the agent's id by the next lifecycle write; until then it
//! reads under the label only and does not follow a rename.
//! Forget deletes the agent row by its id, which closes its name interval.
//! The claim gate ([`stopped`]) and the HTTP adapter ([`is_retired`]) read
//! the state the same way (slice I7c): the label finds its holder, and the
//! row bound to the holder's id is its state, so a stop written before a
//! rename by SQL still holds under the new name.
//!
//! Organizations: a lifecycle row is in its agent's organization, and every
//! action works in the caller's organization. The stops an action requests
//! (doing claims, node items, dispatch runs) and the doing-claim refusal of
//! a retire read that organization only. A label is a name local to its
//! organization (slice I9 of `docs/identity-migration.md`): a stop, a retire
//! or a forget of `agent-1` in one never touches, and never reads, the
//! `agent-1` of another, and a change to a label only another organization
//! holds is a change to a label nobody here holds.
//!
//! Hub recovery: a default-organization lifecycle operator can retire and
//! forget another organization's agent with `any_org=true`, naming it by
//! `(org_id, agent_id)`. A label is refused as the target
//! (`ambiguous_target`): once names are local, "which organization's
//! `agent-1`" has no answer. The action runs in the agent's own organization
//! through the same code, and the answer for another organization's agent is
//! only `{agent_id, org_id, changed, retired or forgotten, hub_recovery}`. It
//! also reaches a row another organization keeps for a label hub
//! configuration has since reserved; that row's own credentials are refused
//! meanwhile, and it holds nothing up in the default organization. Same-org
//! lifecycle events write to the agent's own organization ledger with the
//! caller's real actor and originator. Cross-org hub recovery writes the target
//! `agent.lifecycle` event to the target organization's own ledger with
//! `"system"` in `originator`, `agent_lifecycle.actor`, and `imposed_by` (and
//! redacted `reason`/`owner`, with no default-org operator text, and `"system"`
//! on side-effect cancellations/revocations), and emits a matching
//! `agent.governance.hub_recovery` audit event in the default organization
//! carrying the actor, target `org_id` and `agent_id`, verb, and target
//! `event_ulid` with no target-organization content.

use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_store::{EventInput, WriteTx, ledger, org::OrgWrite};

use super::{clean_reason, now, verified_actor};
use crate::families::agents;
use crate::families::dispatch;
use crate::families::{node_queue, tokens};
use crate::hub::Hub;
use crate::registry::ToolCtx;
use ua_core::names::{self, NameKind};
use ua_org::authz::{Authority, Authz, OrgRole, require_org_operator};

pub const CHANNEL: &str = "agent.lifecycle";
pub const HUB_RECOVERY_CHANNEL: &str = "agent.governance.hub_recovery";
const MAX_OWNER: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    Pause,
    Resume,
    Terminate,
    Retire,
    Unretire,
    Forget,
}

impl Verb {
    fn as_str(self) -> &'static str {
        match self {
            Verb::Pause => "pause",
            Verb::Resume => "resume",
            Verb::Terminate => "terminate",
            Verb::Retire => "retire",
            Verb::Unretire => "unretire",
            Verb::Forget => "forget",
        }
    }

    fn target(self) -> &'static str {
        match self {
            Verb::Pause => "paused",
            Verb::Resume | Verb::Unretire => "active",
            Verb::Terminate => "terminated",
            Verb::Retire | Verb::Forget => "retired",
        }
    }

    fn operator_only(self) -> bool {
        matches!(self, Verb::Retire | Verb::Unretire | Verb::Forget)
    }

    fn reason_required(self) -> bool {
        matches!(self, Verb::Pause | Verb::Terminate | Verb::Retire | Verb::Forget)
    }
}

/// One `agent_lifecycle` row.
#[derive(Debug, Clone)]
struct Row {
    agent: String,
    state: String,
    previous: Option<String>,
    reason: Option<String>,
    actor: String,
    /// The operator whose stop is in force, if one is: set when an operator
    /// stops the agent, kept through the agent's own transitions, cleared
    /// only when an operator returns it to `active`.
    imposed_by: Option<String>,
    owner: Option<String>,
    since: String,
    /// The agent's id (`agent_lifecycle.agent_id`, slice I5a's dual-write),
    /// `NULL` on a legacy row, or one written for a label no agent held.
    agent_id: Option<String>,
}

const COLUMNS: &str = "agent, state, previous, reason, actor, imposed_by, owner, since, agent_id";

fn row_from(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        agent: r.get(0)?,
        state: r.get(1)?,
        previous: r.get(2)?,
        reason: r.get(3)?,
        actor: r.get(4)?,
        imposed_by: r.get(5)?,
        owner: r.get(6)?,
        since: r.get(7)?,
        agent_id: r.get(8)?,
    })
}

/// The lifecycle row of the agent `agent` names in organization `org`, for
/// the claim gate and the HTTP adapter (slice I7c). Every read is `org`'s own
/// (slice I9): another organization's stop of the same label is another
/// agent's.
///
/// - The agent's id is `id` when the caller read it from the row that names
///   the agent (a claim's `claimed_by_id`, a node's `agent_id`), else the id
///   of the agent row of `org` holding the label (`agents::holder_id`,
///   matched without regard to case): the label is the lookup key, resolved once.
/// - With an id, the row read is the one bound to it, whatever label it was
///   written under, else a row of the label whose id is `NULL`
///   (`agent_id = ?2 OR (agent_id IS NULL AND agent = ?1)`): a stop written
///   before a rename by SQL still holds under the new name, and a row bound
///   to another id (a renamed agent's, left under its earlier name) is never
///   the state of the agent that holds that name now.
/// - With no id (no agent row holds the label, or its row has none: a label
///   a rename left behind, a configuration token's label before its agent
///   row exists), the label is the only key, so any row under it is read,
///   as before: a stop recorded under a name is still honoured for a
///   credential or a row that names the agent by that name only. This fails
///   closed; it reads no id from a label (open question 15).
/// - The label half matches without regard to case, as the agent-row
///   lookup does: `agent_lifecycle.agent` is declared `COLLATE NOCASE` (its
///   key), and SQLite compares `agent = ?1` under the column's collation, so
///   a case variant of a stopped label is never read as `active`. One
///   row of an organization holds a label whatever its case (the key), so
///   there is no exact match to put first.
fn load(c: &Connection, org: &str, agent: &str, id: Option<&str>) -> UaResult<Option<Row>> {
    let id = match id {
        Some(id) => Some(id.to_string()),
        None => target_id(c, org, agent)?,
    };
    Ok(c.query_row(
        &format!(
            "SELECT {COLUMNS} FROM agent_lifecycle \
             WHERE org_id = ?3 AND (agent_id = ?2 OR (agent = ?1 AND (agent_id IS NULL OR ?2 IS NULL))) \
             ORDER BY agent_id IS NOT ?2, agent_id IS NULL LIMIT 1"
        ),
        params![agent, id, org],
        row_from,
    )
    .optional()?)
}

/// The lifecycle row in organization `org` of the agent `agent` names, `id`
/// being that agent's id when it has one ([`target_id`]): the row bound to
/// the id, whatever label it was written under, else a row of the label
/// whose id is `NULL` (a legacy row, or one written before the label had an
/// agent). A row bound to another id is never this agent's, even under its
/// label: it is a renamed agent's, and no id is ever read from a label
/// (`docs/identity-migration.md`, open question 15).
fn load_in(c: &Connection, org: &str, agent: &str, id: Option<&str>) -> UaResult<Option<Row>> {
    Ok(c.query_row(
        &format!(
            "SELECT {COLUMNS} FROM agent_lifecycle WHERE org_id = ?1 \
             AND (agent_id = ?3 OR (agent_id IS NULL AND agent = ?2)) ORDER BY agent_id IS NULL LIMIT 1"
        ),
        params![org, agent, id],
        row_from,
    )
    .optional()?)
}

/// The id of the agent `label` names in organization `org` (the agent row
/// holding it there), or `None` when no agent row of `org` holds it or the
/// row has no id. The label is the lookup key; every lifecycle read and
/// write after it keys on the id (slice I7b).
fn target_id(c: &Connection, org: &str, label: &str) -> UaResult<Option<String>> {
    agents::holder_id(c, org, label)
}

fn state_json(agent: &str, row: Option<&Row>) -> Value {
    match row {
        None => json!({
            "agent": agent, "state": "active", "previous": null, "reason": null, "actor": null,
            "imposed_by": null, "since": null, "owner_of_record": null, "owner_source": null,
        }),
        Some(r) => json!({
            "agent": r.agent,
            "state": r.state,
            "previous": r.previous,
            "reason": r.reason,
            "actor": r.actor,
            "imposed_by": r.imposed_by,
            "since": r.since,
            "owner_of_record": r.owner,
            "owner_source": r.owner.as_ref().map(|_| "explicit"),
        }),
    }
}

/// A stopped agent's state, as the claim gate reports it.
pub(crate) struct Stopped {
    state: String,
    reason: Option<String>,
    actor: String,
}

impl Stopped {
    pub fn code(&self) -> &'static str {
        match self.state.as_str() {
            "paused" => "agent_paused",
            "terminated" => "agent_terminated",
            _ => "agent_retired",
        }
    }

    pub fn refusal(&self, agent: &str) -> String {
        let why = self.reason.as_deref().map(|r| format!(": {r}")).unwrap_or_default();
        if self.state == "retired" {
            format!(
                "agent {agent:?} is retired (by {}){why}. A retired identity takes no work; an operator must \
                 unretire it explicitly (coordination_manage agent_unretire)",
                self.actor
            )
        } else {
            format!(
                "agent {agent:?} is {} (by {}){why}. A {} agent takes no work until it is resumed \
                 (coordination_manage agent_resume)",
                self.state, self.actor, self.state
            )
        }
    }
}

/// Lifecycle state of `agent` in organization `org`, if a lifecycle row exists
/// (`"active"`, `"paused"`, `"terminated"`, or `"retired"`). Reads by the
/// label's holder id when present, else an unbound row for the label, scoped
/// strictly to `org` so another organization's agent reads as `None`.
pub(crate) fn state_in(c: &Connection, org: &str, agent: &str) -> UaResult<Option<String>> {
    let id = target_id(c, org, agent)?;
    Ok(load_in(c, org, agent, id.as_deref())?.map(|r| r.state))
}

/// The state of `agent`, an agent of organization `org`, when it is paused,
/// terminated or retired, else `None`: read by `id` when the caller has the
/// agent's id from the row naming it, else by the id of the label's holder
/// (matched without regard to case), [`load`].
pub(crate) fn stopped(c: &Connection, org: &str, agent: &str, id: Option<&str>) -> UaResult<Option<Stopped>> {
    Ok(load(c, org, agent.trim(), id)?.filter(|r| r.state != "active").map(|r| Stopped {
        state: r.state,
        reason: r.reason,
        actor: r.imposed_by.unwrap_or(r.actor),
    }))
}

/// Whether `label` is a retired identity of organization `org`, read by its
/// holder's id as [`stopped`] is. The HTTP adapter refuses such a bearer
/// whatever credential it presents.
pub fn is_retired(c: &Connection, org: &str, label: &str) -> UaResult<bool> {
    Ok(load(c, org, label.trim(), None)?.is_some_and(|r| r.state == "retired"))
}

// --- arguments ------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StateArgs {
    /// Agent label.
    pub agent: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StatesArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeArgs {
    /// Agent label.
    pub agent: String,
    /// Why (required to pause or terminate), at most 500 characters.
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetireArgs {
    /// Agent label, in the caller's organization. Required, except under hub
    /// recovery, which names no label.
    pub agent: Option<String>,
    /// Why (required), at most 500 characters.
    pub reason: Option<String>,
    /// Owner of record: an identity label, at most 120 characters.
    pub owner: Option<String>,
    /// Hub recovery: retire the agent `agent_id` of organization `org_id`,
    /// there. Both are required; a label is refused (`ambiguous_target`). The
    /// default organization's lifecycle operators only.
    pub any_org: Option<bool>,
    /// Hub recovery only: the agent's organization.
    pub org_id: Option<String>,
    /// Hub recovery only: the agent's id.
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForgetArgs {
    /// Agent label of a retired agent, in the caller's organization.
    /// Required, except under hub recovery, which names no label.
    pub agent: Option<String>,
    /// Why (required), at most 500 characters.
    pub reason: Option<String>,
    /// Hub recovery: forget the retired agent `agent_id` of organization
    /// `org_id`, there. Both are required; a label is refused
    /// (`ambiguous_target`). The default organization's lifecycle operators
    /// only.
    pub any_org: Option<bool>,
    /// Hub recovery only: the agent's organization.
    pub org_id: Option<String>,
    /// Hub recovery only: the agent's id.
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RenameArgs {
    /// Current label of the agent to rename.
    pub agent: String,
    /// New label for the agent (valid §3 agent label, unused).
    pub new_label: String,
    /// Why the agent is being renamed (optional, at most 500 characters).
    pub reason: Option<String>,
}

// --- reads ----------------------------------------------------------------------

/// `coordination_manage(action="agent_state")`. Another organization's
/// agent reads as one with no lifecycle record, exactly as an unknown label.
pub(crate) async fn agent_state(ctx: ToolCtx, a: StateArgs) -> UaResult<Value> {
    let label = names::legacy_name_ok(NameKind::Agent, "agent", &a.agent)?;
    let org = ctx.caller.org_id.clone();
    ctx.hub
        .db()
        .read_async(move |c| {
            let id = target_id(c, &org, &label)?;
            let row = load_in(c, &org, &label, id.as_deref())?.map(|r| current_name(c, r)).transpose()?;
            Ok(state_json(&label, row.as_ref()))
        })
        .await
}

/// `row` under the label its agent holds now, when it is bound to an agent
/// id and a rename left it under an earlier one (a read does not move it;
/// the next lifecycle write does, [`ua_store::principal_ids::lifecycle_follow_rename`]).
fn current_name(c: &Connection, mut row: Row) -> UaResult<Row> {
    if let Some(id) = &row.agent_id
        && let Some(agent) = ua_store::principal_ids::agent_by_id(c, id)?
    {
        row.agent = agent.label;
    }
    Ok(row)
}

/// `coordination_manage(action="agent_states")`: the caller's organization's
/// agents and lifecycle rows only.
pub(crate) async fn agent_states(ctx: ToolCtx, _a: StatesArgs) -> UaResult<Value> {
    let operators = ctx.hub.cfg().lifecycle_operators().to_vec();
    let org = ctx.caller.org_id.clone();
    ctx.hub
        .db()
        .read_async(move |c| {
            let mut stmt = c.prepare(&format!(
                "SELECT {COLUMNS} FROM agent_lifecycle WHERE org_id = ?1 ORDER BY agent"
            ))?;
            let changed: Vec<Row> = stmt.query_map([&org], row_from)?.collect::<Result<_, _>>()?;
            let held: Vec<(String, Option<String>)> = c
                .prepare("SELECT label, agent_id FROM agents WHERE org_id = ?1")?
                .query_map([&org], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?;
            // A row bound to an agent id reads under the name that agent
            // holds now (a rename by SQL leaves the row's own label behind
            // until the next lifecycle write moves it).
            let mut changed = changed;
            for r in &mut changed {
                if let Some(id) = &r.agent_id
                    && let Some((label, _)) = held.iter().find(|(_, held_id)| held_id.as_ref() == Some(id))
                {
                    r.agent = label.clone();
                }
            }
            changed.sort_by_key(|r| r.agent.to_ascii_lowercase());
            let mut labels: Vec<String> = held.into_iter().map(|(label, _)| label).collect();
            labels.extend(changed.iter().map(|r| r.agent.clone()));
            labels.sort_by_key(|l| l.to_ascii_lowercase());
            labels.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
            let registered: Vec<Value> = labels
                .iter()
                .map(|l| state_json(l, changed.iter().find(|r| r.agent.eq_ignore_ascii_case(l))))
                .collect();
            Ok(json!({
                "agents": changed.iter().map(|r| state_json(&r.agent, Some(r))).collect::<Vec<_>>(),
                "registered": registered,
                "operators": operators,
            }))
        })
        .await
}

// --- the transition -------------------------------------------------------------

fn authorize(
    who: &str,
    maintainer: bool,
    org_owner: bool,
    label: &str,
    verb: Verb,
    current: Option<&Row>,
) -> UaResult<()> {
    if verb.operator_only() && !maintainer {
        return Err(UaError::denied(
            "not_lifecycle_operator",
            format!(
                "{who:?} may not {} {label:?}: retirement is a lifecycle operator action (lifecycle_operators), \
                 for an agent's own label too",
                verb.as_str()
            ),
        ));
    }
    if maintainer {
        return Ok(());
    }
    if org_owner && matches!(verb, Verb::Pause | Verb::Resume | Verb::Terminate) {
        if verb == Verb::Resume
            && let Some(r) = current
            && r.state != "active"
            && r.imposed_by.as_deref() == Some("system")
        {
            return Err(UaError::denied(
                "resume_needs_operator",
                format!(
                    "{label:?} was stopped by hub recovery (\"system\"); only a hub lifecycle operator may resume it"
                ),
            ));
        }
        return Ok(());
    }
    if !who.eq_ignore_ascii_case(label) {
        return Err(UaError::denied(
            "not_own_agent",
            format!(
                "{who:?} may not {} {label:?}: changing another agent's lifecycle is a lifecycle operator action",
                verb.as_str()
            ),
        ));
    }
    // An operator's stop is lifted by an operator only, whatever the agent
    // did to itself since (a self-terminate does not make the stop its own).
    if verb == Verb::Resume
        && let Some(r) = current
        && r.state != "active"
    {
        let by =
            r.imposed_by.as_deref().or((!r.actor.eq_ignore_ascii_case(label)).then_some(r.actor.as_str()));
        if let Some(by) = by {
            return Err(UaError::denied(
                "resume_needs_operator",
                format!("{label:?} was stopped by {by:?}; only a lifecycle operator may resume it"),
            ));
        }
    }
    Ok(())
}

fn check_transition(label: &str, verb: Verb, state: &str) -> UaResult<()> {
    if state == "retired" && matches!(verb, Verb::Pause | Verb::Resume | Verb::Terminate) {
        return Err(UaError::conflict_code(
            "agent_retired",
            format!(
                "{label:?} is retired; {} cannot change a retired agent. An operator must unretire it \
                 explicitly (coordination_manage agent_unretire)",
                verb.as_str()
            ),
        ));
    }
    if verb == Verb::Unretire && !matches!(state, "retired" | "active") {
        return Err(UaError::invalid(format!("{label:?} is not retired (it is {state}); use agent_resume")));
    }
    if state == "terminated" && verb == Verb::Pause {
        return Err(UaError::invalid(format!("{label:?} is terminated; resume it before pausing")));
    }
    Ok(())
}

/// `agent`'s `doing` claims in organization `org` (the agent's), with that
/// organization beside each. A task of another organization whose claimant
/// text matches the label is never the agent's: the claim gate reads the
/// claimant's own organization, so it is left alone.
///
/// Every lifecycle query below keys on the agent's id `id` when it has one
/// (slice I7b): a row bound to the id is the agent's whatever label it
/// recorded (a rename leaves the old one), a row bound to another id is not,
/// even under the agent's label, and the label reaches only rows whose id is
/// `NULL` (legacy rows, rows written before the label had an agent). No id
/// is read from a label (`docs/identity-migration.md`, open question 15).
fn doing_claims(c: &Connection, org: &str, agent: &str, id: Option<&str>) -> UaResult<Vec<(i64, String)>> {
    let mut stmt = c.prepare(
        "SELECT id, org_id FROM tasks WHERE org_id = ?2 \
         AND (claimed_by_id = ?3 OR (claimed_by_id IS NULL AND claimed_by = ?1 COLLATE NOCASE)) \
         AND status = 'doing' ORDER BY id",
    )?;
    let ids =
        stmt.query_map(params![agent, org, id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    Ok(ids)
}

/// Revoke all live MCP `2026-07-28` context handles in `org` bound to this
/// agent's immutable `agent_id` (via the shared `principal_digest`).
/// Callers authenticated without a registered `agent_id` (`principal_digest IS NULL`)
/// cannot be matched here and revoke via `session_end`, `restore --revoke-sessions`,
/// or idle/hard expiry.
fn revoke_context_handles(tx: &mut WriteTx<'_>, org: &str, id: Option<&str>, at: &str) -> UaResult<u64> {
    let Some(agent_id) = id else {
        return Ok(0);
    };
    let digest = ua_store::mcp_handles::principal_digest(ua_core::PrincipalKind::Agent, agent_id);
    ua_store::mcp_handles::revoke_by_principal(tx, org, &digest, at)
}

/// Revoke `agent`'s managed tokens, OAuth sign-ins, session credentials, and
/// MCP `2026-07-28` context handles in its organization `org`, by its id `id`
/// (see [`doing_claims`]). Returns what was revoked.
///
/// A credential bound to another agent's id is never revoked here, even when
/// it recorded this agent's label (a renamed agent's token keeps the label it
/// was issued for). OAuth grants are selected in `org` by
/// `oauth_grants.org_id` (slice I5a gave grants an organization): a retire
/// in another organization, hub recovery's included, never reaches the
/// default organization's sign-ins for the same label text.
fn revoke_credentials(
    tx: &mut WriteTx<'_>,
    org: &str,
    agent: &str,
    id: Option<&str>,
    who: &str,
    at: &str,
    why: &str,
) -> UaResult<Value> {
    let token_ids: Vec<i64> = tx
        .prepare(
            "SELECT id FROM agent_tokens WHERE org_id = ?2 \
             AND (agent_id = ?3 OR (agent_id IS NULL AND agent_label = ?1 COLLATE NOCASE)) \
             AND status = 'active' ORDER BY id",
        )?
        .query_map(params![agent, org, id], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for token in &token_ids {
        tx.execute(
            "UPDATE agent_tokens SET status = 'revoked', revoked_at = ?2 \
             WHERE id = ?1 AND org_id = ?3 AND status = 'active'",
            params![token, at, org],
        )?;
    }
    let families: Vec<String> = tx
        .prepare(
            "SELECT family_id FROM oauth_grants WHERE org_id = ?2 \
             AND (subject_id = ?3 OR (subject_id IS NULL AND subject = ?1 COLLATE NOCASE)) \
             AND revoked_at IS NULL ORDER BY family_id",
        )?
        .query_map(params![agent, org, id], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let mut oauth_tokens = 0;
    for f in &families {
        oauth_tokens += tokens::revoke_family(tx, f, why)?;
    }
    let session_credentials = crate::families::node_queue::revoke_for_agent(tx, org, agent, id, why, who)?;
    let context_handles = revoke_context_handles(tx, org, id, at)?;
    if !token_ids.is_empty() {
        agents::emit_for_org(
            tx,
            org,
            "agent.token.revoked",
            json!({
                "agent": agent, "token_ids": token_ids, "reason": why,
                "revoked_at": at,
            }),
            who,
            None,
        )?;
    }
    if !families.is_empty() {
        agents::emit_for_org(
            tx,
            org,
            "agent.oauth.sessions_revoked",
            json!({
                "identity": agent,
                "revoked_sessions": families.len(),
                "revoked_tokens": oauth_tokens,
                "reason": why,
            }),
            who,
            None,
        )?;
    }
    Ok(json!({
        "agent_tokens": token_ids,
        "oauth_sessions": families,
        "session_credentials": session_credentials,
        "mcp_context_handles": context_handles,
    }))
}

/// Return `agent`'s `doing` claims to `open` (terminate).
fn release_claims(
    tx: &mut WriteTx<'_>,
    org: &str,
    agent: &str,
    agent_id: Option<&str>,
    who: &str,
    reason: &str,
) -> UaResult<Vec<Value>> {
    let mut out = Vec::new();
    for (id, org) in doing_claims(tx, org, agent, agent_id)? {
        let prev: Option<String> = tx.query_row(
            "SELECT updated_at FROM tasks WHERE org_id = ?1 AND id = ?2",
            params![org, id],
            |r| r.get(0),
        )?;
        let n = tx.execute(
            "UPDATE tasks SET status = 'open', claimed_by = NULL, claimed_at = NULL, lock_expires_at = NULL, \
             next_owner = NULL, ownership_generation = ownership_generation + 1, updated_at = ?3 \
             WHERE id = ?1 AND org_id = ?4 \
             AND (claimed_by_id = ?5 OR (claimed_by_id IS NULL AND claimed_by = ?2 COLLATE NOCASE)) \
             AND status = 'doing'",
            params![id, agent, crate::families::tasks::next_revision(prev.as_deref()), org, agent_id],
        )?;
        if n == 1 {
            use crate::families::tasks::{emit, ledger_text};
            emit(
                tx,
                &org,
                "agent.task.claim_released",
                json!({
                    "task_id": id,
                    "claimant": ledger_text(&org, agent),
                    "expired": false,
                    "status_after": "open",
                    "reason": ledger_text(&org, &format!("agent terminated: {reason}")),
                    "authority": "agent_lifecycle",
                }),
                who,
            )?;
        }
        out.push(json!({
            "path": "claim",
            "ref": format!("task:{id}"),
            "control": if n == 1 { "released" } else { "unchanged" },
            "detail": if n == 1 { "returned to open" } else { "task moved on before release" },
        }));
    }
    Ok(out)
}

/// Cancel `agent`'s node items in organization `org` (the agent's): claimed
/// ones always (the node stops them on its next heartbeat), queued ones too
/// when `queued` is set. Another organization's item for the same label
/// text is never the agent's and is left alone.
///
/// The stop list (the answer and `lifecycle.stops_requested`) keeps the
/// item and run ids of a non-default organization on purpose: they are
/// hub-generated ids that the operator needs to follow the stop.
/// Nothing else of such a row is copied: the details are fixed texts and
/// reason codes from the cancel path, never its node name, prompt or reason.
fn stop_node_items(
    tx: &mut WriteTx<'_>,
    org: &str,
    agent: &str,
    agent_id: Option<&str>,
    who: &str,
    queued: bool,
) -> UaResult<Vec<Value>> {
    let filter = if queued {
        "org_id = ?2 AND (agent_id = ?3 OR (agent_id IS NULL AND agent = ?1 COLLATE NOCASE)) \
         AND status IN ('queued','claimed') AND run_id IS NULL ORDER BY created_at"
    } else {
        "org_id = ?2 AND (agent_id = ?3 OR (agent_id IS NULL AND agent = ?1 COLLATE NOCASE)) \
         AND status = 'claimed' AND run_id IS NULL ORDER BY created_at"
    };
    let mut out = Vec::new();
    for item in node_queue::items_where(tx, filter, params![agent, org, agent_id])? {
        let res = node_queue::cancel_item(tx, &item.org_id, &item.id, who, "agent lifecycle stop")?;
        out.push(json!({
            "path": "node",
            "ref": item.id,
            "task_id": item.task_id,
            "control": if res["changed"] == json!(true) { "requested" } else { "unchanged" },
            "detail": if item.status == "queued" { "will not start" } else { "relayed on the node's next heartbeat" },
        }));
    }
    Ok(out)
}

/// `agent`'s live runs in organization `org` (the agent's), each with that
/// organization, like the task claims above.
fn live_runs(
    c: &Connection,
    org: &str,
    agent: &str,
    id: Option<&str>,
) -> UaResult<Vec<(String, i64, String)>> {
    let mut stmt = c.prepare(
        "SELECT run_id, task_id, org_id FROM dispatch_runs WHERE org_id = ?2 \
         AND (agent_id = ?3 OR (agent_id IS NULL AND agent_label = ?1 COLLATE NOCASE)) \
         AND state IN ('claimed','launched','running') AND termination_outcome IS NULL ORDER BY created_at",
    )?;
    let rows = stmt
        .query_map(params![agent, org, id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Cancel each run `(run_id, task_id, org)` through the `dispatch_cancel`
/// path, in the run's organization, reporting what happened.
pub(crate) async fn stop_runs(
    hub: &Hub,
    who: &str,
    runs: Vec<(String, i64, String)>,
    reason: &str,
) -> Vec<Value> {
    let mut out = Vec::new();
    for (run_id, task_id, org) in runs {
        let res = dispatch::cancel_run(hub, org, who.to_string(), run_id.clone(), reason.to_string()).await;
        let (control, detail) = match res {
            Ok(v) if v["ok"] == json!(false) => ("unchanged", v["reason"].as_str().unwrap_or("").to_string()),
            Ok(v) if v["cessation"] == json!("confirmed") => {
                ("confirmed", "the run's process was stopped".into())
            }
            Ok(v) => ("requested", format!("termination {}", v["termination"].as_str().unwrap_or("unknown"))),
            Err(e) => ("failed", e.to_string()),
        };
        out.push(json!({ "path": "dispatch", "ref": run_id, "task_id": task_id, "control": control, "detail": detail }));
    }
    out
}

struct Changed {
    state: Value,
    changed: bool,
    stops: Vec<Value>,
    runs: Vec<(String, i64, String)>,
    revoked: Option<Value>,
    /// The organization the change was made in (the agent's).
    org: String,
    /// The label the agent holds there.
    label: String,
}

/// The agent a lifecycle action names.
#[derive(Debug, Clone)]
enum Target {
    /// A label of the caller's own organization.
    Label(String),
    /// Hub recovery: an agent id of a named organization.
    Id { org: String, agent_id: String },
}

/// Whether an action asked for hub recovery (`any_org`): the caller must be a
/// lifecycle operator of the default organization, the hub-level authority
/// (checked over [`ua_core::DEFAULT_ORG`], which no other organization's
/// caller holds).
fn hub_recovery(ctx: &ToolCtx, any_org: Option<bool>, verb: Verb) -> UaResult<bool> {
    if any_org != Some(true) {
        return Ok(false);
    }
    if !Authz::new(ctx.hub.cfg()).holds(&ctx.caller, &[Authority::LifecycleOperator], ua_core::DEFAULT_ORG) {
        return Err(UaError::denied(
            "not_lifecycle_operator",
            format!(
                "hub recovery (agent_{} with any_org) is for the default organization's lifecycle operators only",
                verb.as_str()
            ),
        ));
    }
    Ok(true)
}

/// The target of a retire or a forget. Hub recovery takes `(org_id, id)` and
/// refuses a label; any other action takes a label of the caller's own
/// organization and refuses the ids, so an id is never silently ignored.
/// Shared with the node actions, `what` being `agent` or `node`.
pub(crate) fn recovery_target(
    what: &str,
    hub: bool,
    name: Option<&str>,
    org_id: Option<&str>,
    id: Option<&str>,
) -> UaResult<Option<(String, String)>> {
    let given = |v: Option<&str>| v.map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
    let (name, org_id, id) = (given(name), given(org_id), given(id));
    if !hub {
        if org_id.is_some() || id.is_some() {
            return Err(UaError::invalid(format!(
                "org_id and {what}_id are for hub recovery (any_org=true); name the {what} of your own \
                 organization with {what}"
            )));
        }
        return Ok(None);
    }
    if name.is_some() {
        return Err(UaError::conflict_code(
            "ambiguous_target",
            format!(
                "hub recovery names its target by org_id and {what}_id: a {what} name is local to one \
                 organization, so it does not say which {what} is meant. Nothing was changed"
            ),
        ));
    }
    match (org_id, id) {
        (Some(org), Some(id)) => Ok(Some((org, id))),
        _ => Err(UaError::invalid(format!("hub recovery (any_org=true) needs org_id and {what}_id"))),
    }
}

/// A hub-recovery refusal about another organization's agent or node, in
/// place of the action's own `e`: that one is written for the organization's
/// own operators and names the target, its claims or its nodes, which the hub
/// operator, who gave only `(org_id, id)`, is not shown. The code and reason
/// code stay. The text is fixed here, so a refusal added to an action later
/// carries nothing across either. A denial is the organization's own state
/// (suspended, unknown) and names only the id the operator gave.
pub(crate) fn recovery_refusal(what: &str, org: &str, id: &str, verb: &str, e: UaError) -> UaError {
    let text = |code: Option<&str>| {
        let why = match (code, what, verb) {
            (Some("agent_has_doing_claims"), ..) => {
                "it holds doing claims; they are released or cancelled first"
            }
            (Some("agent_not_retired"), ..) => "it is not retired; retire it first",
            (Some("agent_owns_nodes"), ..) => "it still owns nodes in service; retire them first",
            (None, "node", "retire") => "it has queued or claimed work; that is cancelled first",
            (None, "node", "forget") => "it is retired first, with no queued or claimed work left",
            _ => "its state there does not allow it",
        };
        format!("cannot {verb} {what} {id:?} of organization {org:?}: {why}. Nothing was changed")
    };
    match e {
        UaError::ConflictCode { reason_code, .. } => {
            let text = text(Some(&reason_code));
            UaError::conflict_code(reason_code, text)
        }
        UaError::Conflict(_) => UaError::conflict(text(None)),
        UaError::InvalidArgumentCode { reason_code, .. } => {
            let text = text(Some(&reason_code));
            UaError::invalid_code(reason_code, text)
        }
        UaError::InvalidArgument(_) => UaError::invalid(text(None)),
        UaError::NotFound(_) => {
            UaError::not_found(format!("no {what} with id {id:?} in organization {org:?}"))
        }
        other => other,
    }
}

/// The organization and label a change works on: the caller's own and the
/// label it named, or under hub recovery the agent the id names. An id that
/// is not an agent of the named organization answers as a missing one.
fn resolve(
    c: &Connection,
    reserved: &agents::Reserved,
    caller_org: &str,
    target: Target,
) -> UaResult<(String, String)> {
    match target {
        Target::Label(label) if reserved.refuses(caller_org, &label) => Err(agents::label_reserved(&label)),
        Target::Label(label) => Ok((caller_org.to_string(), label)),
        Target::Id { org, agent_id } => match ua_store::principal_ids::agent_by_id(c, &agent_id)? {
            Some(agent) if agent.org_id == org => Ok((org, agent.label)),
            _ => Err(UaError::not_found(format!("no agent with id {agent_id:?} in organization {org:?}"))),
        },
    }
}

/// Redact free-text details from `stops` on cross-org hub recovery so a
/// default-organization operator's text never enters another organization's
/// ledger row.
fn redact_stops(cross_org: bool, stops: &[Value]) -> Value {
    if !cross_org {
        return json!(stops);
    }
    json!(stops
        .iter()
        .map(|s| json!({ "path": s["path"], "ref": s["ref"], "task_id": s["task_id"], "control": s["control"] }))
        .collect::<Vec<_>>())
}

async fn change(
    ctx: ToolCtx,
    target: Target,
    verb: Verb,
    reason: Option<&str>,
    owner: Option<&str>,
) -> UaResult<Value> {
    let hub = matches!(target, Target::Id { .. });
    let reason = clean_reason(
        reason,
        verb.reason_required().then_some(match verb {
            Verb::Pause => "pause an agent",
            Verb::Terminate => "terminate an agent",
            Verb::Forget => "forget an agent",
            _ => "retire an agent",
        }),
    )?;
    let owner = match owner.map(str::trim).filter(|o| !o.is_empty()) {
        None => None,
        Some(_) if verb != Verb::Retire => return Err(UaError::invalid("owner is recorded on retire only")),
        Some(o) if o.chars().count() > MAX_OWNER => {
            return Err(UaError::invalid(format!("owner must be at most {MAX_OWNER} characters")));
        }
        Some(o) => Some(names::legacy_name_ok(NameKind::Agent, "owner", o)?),
    };
    let who = verified_actor(&ctx.caller, "changing an agent's lifecycle")?;
    let caller_org = ctx.caller.org_id.clone();
    let maintainer = Authz::new(ctx.hub.cfg()).holds(
        &ctx.caller,
        &[Authority::Operator, Authority::LifecycleOperator],
        &caller_org,
    );
    let org_owner = ctx.org_operator(&caller_org)?;
    if !maintainer && !org_owner && !ua_org::authz::agent(&ctx.caller) {
        return Err(UaError::denied(
            "agent_identity_required",
            "changing an agent's lifecycle requires its agent identity or a lifecycle operator",
        ));
    }
    let (w2, r2, co) = (who.clone(), reason.clone(), caller_org.clone());
    let recovered = match &target {
        Target::Id { org, agent_id } if *org != caller_org => Some((org.clone(), agent_id.clone())),
        _ => None,
    };
    let cfg = ctx.hub.cfg().clone();
    let caller = ctx.caller.clone();
    let reserved = agents::Reserved::of(ctx.hub.cfg());
    let out = ctx
        .hub
        .db()
        .write_async(move |tx| {
            let (who, reason) = (w2, r2);
            let org_owner = ua_org::authz::holds_org_operator(tx, &cfg, &caller, &co)?;
            if !maintainer && !org_owner && !ua_org::authz::agent(&caller) {
                return Err(UaError::denied(
                    "agent_identity_required",
                    "changing an agent's lifecycle requires its agent identity or a lifecycle operator",
                ));
            }
            let (org, label) = resolve(tx, &reserved, &co, target)?;
            let cross_org = org != co;
            let target_actor = if cross_org { "system" } else { who.as_str() };
            agents::require_org(tx, &org)?;
            // The label finds the agent; everything after keys on its id.
            let id = target_id(tx, &org, &label)?;
            let mut current = load_in(tx, &org, &label, id.as_deref())?;
            let state = current.as_ref().map_or("active", |r| r.state.as_str()).to_string();
            authorize(&who, maintainer, org_owner, &label, verb, current.as_ref())?;
            // A rename left the agent's row under an earlier name: bring it
            // to the current one before anything is keyed by it.
            if let Some(id) = id.as_deref()
                && ua_store::principal_ids::lifecycle_follow_rename(tx, &org, id)? > 0
            {
                current = load_in(tx, &org, &label, Some(id))?;
            }
            if verb == Verb::Forget {
                let (changed, target_event_ulid) = forget(
                    tx,
                    &reserved,
                    &org,
                    &label,
                    id.as_deref(),
                    target_actor,
                    &reason,
                    cross_org,
                    current.as_ref(),
                )?;
                if cross_org
                    && let Some(target_event_ulid) = target_event_ulid.as_deref()
                {
                    ledger::append(
                        tx,
                        EventInput::new(
                            ua_core::DEFAULT_ORG,
                            HUB_RECOVERY_CHANNEL,
                            json!({
                                "kind": "hub_recovery",
                                "verb": verb.as_str(),
                                "actor_label": who,
                                "target_org_id": org,
                                "target_id": id,
                                "target_event_ulid": target_event_ulid,
                            }),
                        )
                        .by(who.clone()),
                    )?;
                }
                return Ok(changed);
            }
            // A lifecycle row for a label held nowhere (a pause or retire
            // before it ever registered) holds a new name.
            agents::require_new_label_clean(tx, &reserved, &org, &label)?;
            check_transition(&label, verb, &state)?;
            let target = verb.target();
            if state == target {
                return Ok(Changed {
                    state: state_json(&label, current.as_ref()),
                    changed: false,
                    stops: Vec::new(),
                    runs: Vec::new(),
                    revoked: None,
                    org,
                    label,
                });
            }
            let at = now();
            let mut revoked = None;
            if verb == Verb::Retire {
                let doing = doing_claims(tx, &org, &label, id.as_deref())?;
                if !doing.is_empty() {
                    let shown: Vec<String> = doing.iter().take(20).map(|(t, _)| format!("#{t}")).collect();
                    return Err(UaError::conflict_code(
                        "agent_has_doing_claims",
                        format!(
                            "cannot retire {label:?}: it holds {} doing claim(s) ({}). Release or cancel them \
                             first (task_update, coordination_manage task_claim_release, or agent_terminate). \
                             Nothing was changed.",
                            doing.len(),
                            shown.join(", ")
                        ),
                    ));
                }
                revoked =
                    Some(revoke_credentials(tx, &org, &label, id.as_deref(), target_actor, &at, "agent_retired")?);
            }
            let stored = current.as_ref().map_or(label.clone(), |r| r.agent.clone());
            // Who imposed the stop in force: an operator's stop is recorded
            // and survives the agent's own transitions; a return to active
            // (which only an operator may make over an operator's stop)
            // clears it. Under cross-org hub recovery, store `"system"` so the
            // default-org operator's label never enters another organization's
            // row (even if that label matches the target agent).
            let imposed_by = if target == "active" {
                None
            } else if cross_org
                || (!maintainer
                    && !hub
                    && current.as_ref().and_then(|r| r.imposed_by.as_deref()) == Some("system"))
            {
                Some("system".to_string())
            } else if (maintainer || org_owner || hub) && !who.eq_ignore_ascii_case(&label) {
                Some(who.clone())
            } else {
                current.as_ref().and_then(|r| r.imposed_by.clone())
            };
            // The key is `(org_id, agent)`: another organization's row for the
            // same label is another agent's, never read or changed here. A
            // row of this organization bound to another agent's
            // id (a renamed agent's, still under this label) is not changed
            // either: only this agent's row, or a row of the label with no
            // id, is updated. A new
            // row gets its id from the label in the insert (the dual-write).
            // A row of the label with no id is bound to this agent's id on
            // the update. I6's birth propagation leaves such a row unbound
            // when it predates the backfill or the label's earlier holder was
            // forgotten before it was written; no other trigger binds it (the
            // fill is on insert, the follow on a rename), and an unbound row
            // would not follow a later rename. The id is the writer-passed one
            // the insert would carry, never read from the stored row's label
            // (open question 15).
            let n = tx.execute(
                "INSERT INTO agent_lifecycle (org_id, agent, state, previous, action, reason, actor, imposed_by, \
                 owner, since) VALUES (?10, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(org_id, agent) DO UPDATE SET state = excluded.state, previous = excluded.previous, \
                 action = excluded.action, reason = excluded.reason, actor = excluded.actor, \
                 imposed_by = excluded.imposed_by, \
                 owner = COALESCE(excluded.owner, agent_lifecycle.owner), since = excluded.since, \
                 agent_id = COALESCE(agent_lifecycle.agent_id, ?11) \
                 WHERE agent_lifecycle.agent_id IS ?11 OR agent_lifecycle.agent_id IS NULL",
                params![
                    stored,
                    target,
                    state,
                    verb.as_str(),
                    (!reason.is_empty()).then_some(&reason),
                    target_actor,
                    imposed_by,
                    owner,
                    at,
                    org,
                    id
                ],
            )?;
            // The label's row here is a renamed agent's.
            if n == 0 {
                return Err(agents::label_taken(&label));
            }
            let mut payload = json!({
                "kind": "lifecycle.changed",
                "agent": stored,
                "state": target,
                "previous": state,
                "action": verb.as_str(),
                "reason": if cross_org || reason.is_empty() { Value::Null } else { json!(reason.as_str()) },
                "imposed_by": imposed_by,
                "at": at,
            });
            if verb == Verb::Retire {
                payload["owner"] = if cross_org { Value::Null } else { json!(owner.as_deref()) };
                payload["revoked"] = revoked.clone().unwrap_or(Value::Null);
            }
            let target_event_ulid = agents::emit_ulid(tx, &org, CHANNEL, payload, target_actor, None)?;
            if cross_org
                && let Some(target_event_ulid) = target_event_ulid.as_deref()
            {
                ledger::append(
                    tx,
                    EventInput::new(
                        ua_core::DEFAULT_ORG,
                        HUB_RECOVERY_CHANNEL,
                        json!({
                            "kind": "hub_recovery",
                            "verb": verb.as_str(),
                            "actor_label": who,
                            "target_org_id": org,
                            "target_id": id,
                            "target_event_ulid": target_event_ulid,
                        }),
                    )
                    .by(who.clone()),
                )?;
            }

            // Stops on what the hub can reach. Runs are cancelled after commit.
            let mut stops = Vec::new();
            let mut runs = Vec::new();
            if target != "active" {
                if matches!(verb, Verb::Pause | Verb::Terminate) {
                    let revoked_handles = revoke_context_handles(tx, &org, id.as_deref(), &at)?;
                    if revoked_handles > 0 {
                        stops.push(json!({
                            "path": "context_handle",
                            "ref": format!("mcp_context_handles:{revoked_handles}"),
                            "control": "confirmed",
                            "detail": "revoked active MCP context handle(s)",
                        }));
                    }
                }
                runs = live_runs(tx, &org, &stored, id.as_deref())?;
                stops.extend(stop_node_items(tx, &org, &stored, id.as_deref(), target_actor, verb != Verb::Pause)?);
                let run_tasks: Vec<i64> = runs.iter().map(|(_, t, _)| *t).collect();
                if verb == Verb::Terminate {
                    stops.extend(release_claims(tx, &org, &stored, id.as_deref(), target_actor, &reason)?);
                } else {
                    for (task, _) in doing_claims(tx, &org, &stored, id.as_deref())? {
                        if !run_tasks.contains(&task) {
                            stops.push(json!({
                                "path": "self-pickup",
                                "ref": format!("task:{task}"),
                                "control": "unsupported",
                                "detail": "no hub-controllable process; new claims and renewals are refused",
                            }));
                        }
                    }
                }
            }
            let row = load_in(tx, &org, &stored, id.as_deref())?;
            let state = state_json(&stored, row.as_ref());
            Ok(Changed { state, changed: true, stops, runs, revoked, org, label })
        })
        .await
        .map_err(|e| match &recovered {
            Some((org, id)) => recovery_refusal("agent", org, id, verb.as_str(), e),
            None => e,
        })?;

    let stop_actor = if out.org == caller_org { who.as_str() } else { "system" };
    let mut stops = out.stops;
    if !out.runs.is_empty() {
        let why = format!("agent {}: {reason}", verb.target());
        stops.extend(stop_runs(&ctx.hub, stop_actor, out.runs, &why).await);
    }
    if out.changed && !stops.is_empty() {
        let org = out.org.clone();
        let cross_org = org != caller_org;
        let (by, payload) = (
            stop_actor.to_string(),
            json!({
                "kind": "lifecycle.stops_requested",
                "agent": out.label,
                "stops": redact_stops(cross_org, &stops),
            }),
        );
        ctx.hub
            .db()
            .write_async(move |tx| agents::emit_for_org(tx, &org, CHANNEL, payload, &by, None))
            .await?;
    }
    // Hub recovery of another organization's agent answers without the
    // agent's own fields (its reasons, actors, owner, stops, credentials).
    if out.org != caller_org {
        let mut answer = json!({
            "agent_id": recovered.map(|(_, id)| id),
            "org_id": out.org,
            "changed": out.changed,
            "hub_recovery": true,
        });
        if verb == Verb::Forget {
            answer["forgotten"] = json!(out.changed);
        } else {
            answer["retired"] = json!(true);
        }
        return Ok(answer);
    }
    let mut result = out.state;
    result["changed"] = json!(out.changed);
    result["stops"] = json!(stops);
    if let Some(r) = out.revoked {
        result["revoked"] = r;
    }
    if hub {
        result["hub_recovery"] = json!(true);
    }
    Ok(result)
}

/// Forget a retired agent of organization `org`: revoke every credential
/// issued for it since the retire, then delete its agent row, its lifecycle
/// row, its profile bindings and its seats there, so its label is free again. Its
/// sessions, handoff notes, wake rows and revoked tokens stay in `org` as
/// history. Refused unless the agent is retired (a retire already refused
/// it while it held doing claims), for a label hub configuration names (see
/// the module docs), and when two agent rows spell the label in different
/// letter cases (`agents.label` is case-sensitive; forget never deletes a
/// row it was not asked about).
///
/// Forget acts on the agent's id `id` (slice I7b): it revokes the
/// credentials bound to the id ([`revoke_credentials`]), deletes the agent
/// row holding the id, which closes its `principal_names` interval (the
/// `agents_name_close` trigger, slice I4), and deletes the lifecycle row,
/// profile bindings and ID-bound seats matching that id (unbound legacy seats
/// with `principal_id IS NULL` stay untouched per slice I7d; unbound
/// lifecycle and profile rows of the label go with them, as before). A later
/// registration of the same label mints a new id, which no row of the
/// forgotten one names.
#[allow(clippy::too_many_arguments)]
fn forget(
    tx: &mut WriteTx<'_>,
    reserved: &agents::Reserved,
    org: &str,
    label: &str,
    id: Option<&str>,
    who: &str,
    reason: &str,
    cross_org: bool,
    current: Option<&Row>,
) -> UaResult<(Changed, Option<String>)> {
    // The refusal protects the default organization's configured
    // credential for the label. Another organization's row for a reserved
    // label (reached only through hub recovery) is a stale squat on it, and
    // forgetting that row is exactly what frees the label for the default
    // organization's credential again.
    if org == ua_core::DEFAULT_ORG && reserved.contains(label) {
        return Err(UaError::conflict_code(
            "agent_label_configured",
            format!(
                "{label:?} is named in hub configuration (a static token, [profiles], agent_scopes, \
                 agent_workspaces, revoked_agents, oauth_identities, human_identities, \
                 lifecycle_operators, Slack identities or a policy role); its retired record is what keeps \
                 a configured credential refused. Remove it from configuration, then forget it. Nothing \
                 was changed"
            ),
        ));
    }
    if current.is_none_or(|r| r.state != "retired") {
        return Err(UaError::conflict_code(
            "agent_not_retired",
            format!(
                "{label:?} is not retired; retire it (coordination_manage agent_retire) before forgetting it"
            ),
        ));
    }
    let stored = current.map_or(label.to_string(), |r| r.agent.clone());
    // A node is keyed by the label that owns it. Forgetting the label while
    // it still owns a node in service would hand that node to whoever
    // registers the label next (in any organization), so the nodes are
    // retired first, deliberately, by an operator.
    let nodes: Vec<String> = tx
        .prepare(
            "SELECT node FROM nodes WHERE org_id = ?1 \
             AND (agent_id = ?3 OR (agent_id IS NULL AND agent = ?2 COLLATE NOCASE)) AND retired_at IS NULL \
             ORDER BY node LIMIT 21",
        )?
        .query_map(params![org, stored, id], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if !nodes.is_empty() {
        let more = if nodes.len() > 20 { " and more" } else { "" };
        let shown = if org == ua_core::DEFAULT_ORG {
            format!(" ({}{more})", nodes.iter().take(20).cloned().collect::<Vec<_>>().join(", "))
        } else {
            String::new()
        };
        return Err(UaError::conflict_code(
            "agent_owns_nodes",
            format!(
                "cannot forget {stored:?}: it still owns {}{} node(s) in service{shown}. Retire them first \
                 (node_retire); forgetting the label would hand them to whoever registers it next. Nothing \
                 was changed",
                nodes.len().min(20),
                if nodes.len() > 20 { "+" } else { "" },
            ),
        ));
    }
    let spellings: Vec<String> = tx
        .prepare("SELECT label FROM agents WHERE org_id = ?1 AND label = ?2 COLLATE NOCASE")?
        .query_map(params![org, stored], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if spellings.len() > 1 {
        return Err(UaError::conflict_code(
            "agent_label_ambiguous",
            format!(
                "{} agent rows spell {stored:?} in different letter cases; forget deletes one exact agent. \
                 Nothing was changed",
                spellings.len()
            ),
        ));
    }
    let at = now();
    let revoked = revoke_credentials(tx, org, &stored, id, who, &at, "agent_forgotten")?;
    // The agent row holding the id; by its exact label only when it has none.
    let agents_deleted = match spellings.first() {
        Some(exact) => tx
            .execute(
                "DELETE FROM agents WHERE org_id = ?1 AND (agent_id = ?3 OR (?3 IS NULL AND label = ?2))",
                params![org, exact, id],
            )
            .map_err(|e| agents::case_variant(e, "agent label", exact))?,
        None => 0,
    };
    tx.execute(
        "DELETE FROM agent_lifecycle WHERE org_id = ?1 AND (agent_id = ?3 OR (agent_id IS NULL AND agent = ?2))",
        params![org, stored, id],
    )?;
    let profiles = tx.execute(
        "DELETE FROM session_profiles WHERE org_id = ?1 \
         AND ((principal_kind = 'agent' AND principal_id = ?3) \
              OR (principal_id IS NULL AND identity = ?2 COLLATE NOCASE))",
        params![org, stored, id],
    )?;
    let seats = match id {
        Some(aid) => tx.delete_agent_seats(org, aid)?,
        None => 0,
    };
    let event_ulid = agents::emit_ulid(
        tx,
        org,
        CHANNEL,
        json!({
            "kind": "lifecycle.forgotten",
            "agent": stored,
            "reason": if cross_org { Value::Null } else { json!(reason) },
            "agent_rows": agents_deleted,
            "profile_bindings": profiles,
            "seats_removed": seats,
            "at": at,
        }),
        who,
        None,
    )?;
    Ok((
        Changed {
            state: json!({ "agent": stored, "state": "forgotten", "forgotten": true }),
            changed: true,
            stops: Vec::new(),
            runs: Vec::new(),
            revoked: Some(revoked),
            org: org.to_string(),
            label: label.to_string(),
        },
        event_ulid,
    ))
}

/// The agent of the caller's own organization `agent` names.
fn own_target(agent: &str) -> UaResult<Target> {
    Ok(Target::Label(names::legacy_name_ok(NameKind::Agent, "agent", agent)?))
}

/// The agent a retire or a forget names: a label of the caller's own
/// organization, or under hub recovery (whose authority is checked first) an
/// id ([`recovery_target`]).
fn operator_target(
    ctx: &ToolCtx,
    agent: Option<&str>,
    any_org: Option<bool>,
    org_id: Option<String>,
    agent_id: Option<String>,
    verb: Verb,
) -> UaResult<Target> {
    let hub = hub_recovery(ctx, any_org, verb)?;
    Ok(match recovery_target("agent", hub, agent, org_id.as_deref(), agent_id.as_deref())? {
        Some((org, agent_id)) => Target::Id { org, agent_id },
        None => own_target(agent.unwrap_or_default())?,
    })
}

/// `coordination_manage(action="agent_pause")`.
pub(crate) async fn agent_pause(ctx: ToolCtx, a: ChangeArgs) -> UaResult<Value> {
    change(ctx, own_target(&a.agent)?, Verb::Pause, a.reason.as_deref(), None).await
}

/// `coordination_manage(action="agent_resume")`.
pub(crate) async fn agent_resume(ctx: ToolCtx, a: ChangeArgs) -> UaResult<Value> {
    change(ctx, own_target(&a.agent)?, Verb::Resume, a.reason.as_deref(), None).await
}

/// `coordination_manage(action="agent_terminate")`.
pub(crate) async fn agent_terminate(ctx: ToolCtx, a: ChangeArgs) -> UaResult<Value> {
    change(ctx, own_target(&a.agent)?, Verb::Terminate, a.reason.as_deref(), None).await
}

/// `coordination_manage(action="agent_retire")`.
pub(crate) async fn agent_retire(ctx: ToolCtx, a: RetireArgs) -> UaResult<Value> {
    let target = operator_target(&ctx, a.agent.as_deref(), a.any_org, a.org_id, a.agent_id, Verb::Retire)?;
    change(ctx, target, Verb::Retire, a.reason.as_deref(), a.owner.as_deref()).await
}

/// `coordination_manage(action="agent_unretire")`.
pub(crate) async fn agent_unretire(ctx: ToolCtx, a: ChangeArgs) -> UaResult<Value> {
    change(ctx, own_target(&a.agent)?, Verb::Unretire, a.reason.as_deref(), None).await
}

/// `coordination_manage(action="agent_forget")`.
pub(crate) async fn agent_forget(ctx: ToolCtx, a: ForgetArgs) -> UaResult<Value> {
    let target = operator_target(&ctx, a.agent.as_deref(), a.any_org, a.org_id, a.agent_id, Verb::Forget)?;
    change(ctx, target, Verb::Forget, a.reason.as_deref(), None).await
}

/// `coordination_manage(action="agent_rename")` (slice I10 of
/// `docs/identity-migration.md`, §10 rows 11 and 18).
///
/// Renames an agent within the caller's organization without changing its
/// immutable `agent_id`, grants, seats, ownership, tokens or ledger
/// attribution. Requires organization admin or owner authority (`org_admin` /
/// `org_owner` membership session, or hub-owner `Authority::Operator` in
/// `'default'`). Closes the old `principal_names` interval and opens the new
/// one via the `agents_name_rename` trigger, moves any bound `agent_lifecycle`
/// row off the old label, and emits an `agent.lifecycle` ledger event naming
/// `agent_id`.
pub(crate) async fn agent_rename(ctx: ToolCtx, a: RenameArgs) -> UaResult<Value> {
    let who = verified_actor(&ctx.caller, "agent_rename")?;
    let old_input = names::legacy_name_ok(NameKind::Agent, "agent", &a.agent)?;
    let new_label = names::clean_name(NameKind::Agent, "new_label", &a.new_label)?;
    let reason = clean_reason(a.reason.as_deref(), None)?;
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let org = caller.org_id.clone();

    ctx.hub
        .db()
        .write_async(move |tx| {
            agents::require_org(tx, &org)?;
            require_org_operator(tx, hub.cfg(), &caller, OrgRole::OrgAdmin, &org)?;
            let reserved = agents::Reserved::of(hub.cfg());
            let Some(agent_id) = agents::holder_id(tx, &org, &old_input)? else {
                return Err(UaError::not_found(format!("no agent {old_input:?} in this organization")));
            };
            let Some(stored) = ua_store::principal_ids::agent_by_id(tx, &agent_id)? else {
                return Err(UaError::not_found(format!("no agent {old_input:?} in this organization")));
            };
            if stored.org_id != org {
                return Err(UaError::not_found(format!("no agent {old_input:?} in this organization")));
            }
            if org == ua_core::DEFAULT_ORG && reserved.contains(&stored.label) {
                return Err(UaError::conflict_code(
                    "agent_label_configured",
                    format!(
                        "{:?} is named in hub configuration and cannot be renamed while configured. \
                         Remove it from configuration first. Nothing was changed",
                        stored.label
                    ),
                ));
            }
            if stored.label == new_label {
                return Ok(json!({
                    "agent_id": agent_id,
                    "old_label": stored.label,
                    "new_label": stored.label,
                    "changed": false,
                }));
            }
            if !stored.label.eq_ignore_ascii_case(&new_label) {
                if org == ua_core::DEFAULT_ORG && reserved.contains(&new_label) {
                    return Err(UaError::conflict_code(
                        "agent_label_configured",
                        format!(
                            "{new_label:?} is reserved by hub configuration and cannot be taken by rename. \
                             Nothing was changed"
                        ),
                    ));
                }
                // A rename always takes a new name, so a token that already
                // holds a reserved one makes no exception here.
                if ua_store::identity::is_reserved_agent_label(&new_label) {
                    return Err(agents::hub_sender_label(&new_label));
                }
                agents::require_label_free(tx, &reserved, &org, &new_label)?;
                if agents::holder_id(tx, &org, &new_label)?.is_some_and(|other| other != agent_id)
                    || load_in(tx, &org, &new_label, None)?.is_some()
                {
                    return Err(agents::label_taken(&new_label));
                }
            }

            let updated = ua_store::principal_ids::rename_agent(tx, &org, &agent_id, &new_label)
                .map_err(|e| agents::case_variant(e, "agent label", &new_label))?;
            if updated == 0 {
                return Err(UaError::not_found(format!("no agent {old_input:?} in this organization")));
            }
            ua_store::principal_ids::lifecycle_follow_rename(tx, &org, &agent_id)?;

            let at = now();
            let event_ulid = agents::emit_ulid(
                tx,
                &org,
                CHANNEL,
                json!({
                    "kind": "lifecycle.renamed",
                    "agent_id": agent_id,
                    "old_label": stored.label,
                    "new_label": new_label,
                    "reason": (!reason.is_empty()).then_some(reason.as_str()),
                    "at": at,
                }),
                &who,
                None,
            )?;

            Ok(json!({
                "agent_id": agent_id,
                "old_label": stored.label,
                "new_label": new_label,
                "changed": true,
                "event_ulid": event_ulid,
            }))
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transitions_refuse_what_the_state_does_not_allow() {
        assert!(check_transition("a", Verb::Resume, "retired").is_err());
        assert!(check_transition("a", Verb::Pause, "terminated").is_err());
        assert!(check_transition("a", Verb::Unretire, "paused").is_err());
        assert!(check_transition("a", Verb::Unretire, "retired").is_ok());
        assert!(check_transition("a", Verb::Resume, "paused").is_ok());
        assert!(check_transition("a", Verb::Retire, "paused").is_ok());
    }

    #[test]
    fn an_agent_resumes_only_from_its_own_stop() {
        let row = |actor: &str, imposed_by: Option<&str>| Row {
            agent: "a".into(),
            state: "terminated".into(),
            previous: Some("paused".into()),
            reason: None,
            actor: actor.into(),
            imposed_by: imposed_by.map(str::to_string),
            owner: None,
            since: String::new(),
            agent_id: None,
        };
        assert!(authorize("a", false, false, "a", Verb::Resume, Some(&row("a", None))).is_ok());
        assert!(authorize("a", false, false, "a", Verb::Resume, Some(&row("operator", None))).is_err());
        // The agent's own last transition does not make an operator's stop its own.
        assert!(authorize("a", false, false, "a", Verb::Resume, Some(&row("a", Some("operator")))).is_err());
        assert!(authorize("op", true, false, "a", Verb::Resume, Some(&row("a", Some("operator")))).is_ok());
        assert!(authorize("a", false, false, "b", Verb::Pause, None).is_err());
        assert!(authorize("a", false, false, "a", Verb::Retire, None).is_err());
        assert!(authorize("op", true, false, "a", Verb::Retire, None).is_ok());
        // Org owner passes Pause/Resume/Terminate for its own org's agents,
        // is refused operator-only verbs and hub-recovery ("system") stops.
        assert!(authorize("owner", false, true, "a", Verb::Pause, None).is_ok());
        assert!(authorize("owner", false, true, "a", Verb::Terminate, None).is_ok());
        assert!(
            authorize("owner", false, true, "a", Verb::Resume, Some(&row("owner", Some("owner")))).is_ok()
        );
        assert!(
            authorize("owner", false, true, "a", Verb::Resume, Some(&row("system", Some("system")))).is_err()
        );
        assert!(authorize("owner", false, true, "a", Verb::Retire, None).is_err());
        assert!(authorize("owner", false, true, "a", Verb::Forget, None).is_err());
    }
}
