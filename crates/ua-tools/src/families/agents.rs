//! Agent registry, sessions and lifecycle capture.
//!
//! Tools: `agent_heartbeat`, `agent_list`, `agent_context`, `session_start`,
//! `session_end`, `session_list`, `lifecycle_record`. The rows live in the
//! shared `agents`, `agent_sessions` and `idempotency_keys` tables
//! (`core_schema.rs`); this family adds no tables of its own.
//!
//! Liveness is derived at read time from timestamps and never stored: an agent
//! is `online`/`idle`/`stale`/`offline` by the age of its `last_seen` (`unknown`
//! when never seen), and a session is `live` while it is open and was seen
//! within [`SESSION_LIVE_MINUTES`]. Open sessions with no heartbeat for
//! [`SESSION_ABANDON_MINUTES`] are reaped to `abandoned` before session reads.
//!
//! Identity: a verified caller (an agent or human with a credential) acts as
//! itself and cannot name another label. An unverified local caller may name
//! the label it acts for and defaults to its configured local label.
//!
//! Organizations (`docs/organization.md`, the agents and sessions family).
//! **Design assumption (the owner may revisit it):** an agent belongs to
//! exactly one organization, the one of the token or grant it authenticates
//! with; its sessions, profile bindings, session credentials, handoff notes
//! and wake rows belong to that organization too. Agent labels stay one
//! hub-wide namespace, compared without regard to case: a label another
//! organization holds is refused ([`label_taken`]), which reveals only that
//! the label is taken. Every read and write here filters `org_id`, and
//! another organization's agent or session answers exactly as a missing one.

use jiff::{SignedDuration, Timestamp};
use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OptionalExtension, Row, params, params_from_iter};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use ua_core::names::{self, NameKind};
use ua_core::time::{format_ts, parse_ts};
use ua_core::{Caller, UaError, UaResult};
use ua_store::{EventInput, Procedure, SchemaPart, WriteTx, ledger};

use crate::families::plans::{ledger_label, ledger_text};
use crate::registry::{Registry, ToolCtx, tool};

/// `organization.v1.tools.agents`: `org_id` on the nine agent and session
/// tables, and their generated `<table>_org_exists` / `<table>_org_immutable`
/// triggers. Every existing row lands in the default organization (before
/// this change no caller outside it could be authenticated, `org_guard`);
/// nothing is moved, rewritten or dropped.
///
/// No key needed a rebuild here (`identity.v2.agents.rebuild` later rebuilt
/// `agents`, `agent_lifecycle` and `session_profiles`): `agents.label` (and `agent_lifecycle.agent`, its
/// case-insensitive twin) is the hub-wide label namespace, a session id is a
/// hub-generated ULID, a token or session-credential digest is a digest of a
/// random secret, a session credential id and a wake offer id are random, a
/// handoff note's key is an AUTOINCREMENT id, `session_wake` is keyed by its
/// session id, and `session_profiles (identity, session_key)` is led by a
/// label.
pub const TENANT_PART: Procedure = ua_store::org::tenant_part(
    "organization.v1.tools.agents",
    &[
        "agents",
        "agent_sessions",
        "agent_tokens",
        "agent_lifecycle",
        "session_profiles",
        "session_credentials",
        "session_handoff_notes",
        "session_wake",
        "session_wake_offers",
    ],
);

/// `agents.v2.org_scope`: indexes led by `org_id` for the per-organization
/// agent, session, token and note queries, and the triggers (on insert and
/// on a changed reference) that keep every reference inside the row's
/// organization: a session's agent and task, a token's, a lifecycle row's
/// and a profile binding's agent, a session credential's agent, node and
/// item, a handoff note's session, and a wake row's and a wake offer's
/// session and node. A reference to no row passes (a profile binding of a
/// human label, a legacy row), as in the earlier families.
///
/// `identity.v2.agents.rebuild` has since taken the agent-label tests out of
/// these triggers: once two organizations hold one label they refuse both.
pub const ORG_SCOPE: SchemaPart = SchemaPart {
    name: "agents.v2.org_scope",
    sql: "
CREATE INDEX IF NOT EXISTS idx_agents_org_seen ON agents(org_id, last_seen);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_org_agent ON agent_sessions(org_id, agent, status);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_org_started ON agent_sessions(org_id, started_at);
CREATE INDEX IF NOT EXISTS idx_agent_tokens_org_label ON agent_tokens(org_id, agent_label, status);
CREATE INDEX IF NOT EXISTS idx_session_credentials_org_agent ON session_credentials(org_id, agent_label);
CREATE INDEX IF NOT EXISTS idx_session_handoff_notes_org_session
    ON session_handoff_notes(org_id, session_id, created_at);

CREATE TRIGGER IF NOT EXISTS agent_sessions_org_parent BEFORE INSERT ON agent_sessions
WHEN EXISTS (SELECT 1 FROM agents WHERE label = NEW.agent COLLATE NOCASE AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'agent or task belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS agent_sessions_org_parent_update BEFORE UPDATE OF agent, task_id ON agent_sessions
WHEN EXISTS (SELECT 1 FROM agents WHERE label = NEW.agent COLLATE NOCASE AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'agent or task belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS agent_tokens_org_parent BEFORE INSERT ON agent_tokens
WHEN EXISTS (SELECT 1 FROM agents WHERE label = NEW.agent_label COLLATE NOCASE AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'agent belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS agent_tokens_org_parent_update BEFORE UPDATE OF agent_label ON agent_tokens
WHEN EXISTS (SELECT 1 FROM agents WHERE label = NEW.agent_label COLLATE NOCASE AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'agent belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS agent_lifecycle_org_parent BEFORE INSERT ON agent_lifecycle
WHEN EXISTS (SELECT 1 FROM agents WHERE label = NEW.agent COLLATE NOCASE AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'agent belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS agent_lifecycle_org_parent_update BEFORE UPDATE OF agent ON agent_lifecycle
WHEN EXISTS (SELECT 1 FROM agents WHERE label = NEW.agent COLLATE NOCASE AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'agent belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS session_profiles_org_parent BEFORE INSERT ON session_profiles
WHEN EXISTS (SELECT 1 FROM agents WHERE label = NEW.identity COLLATE NOCASE AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'agent belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS session_profiles_org_parent_update BEFORE UPDATE OF identity ON session_profiles
WHEN EXISTS (SELECT 1 FROM agents WHERE label = NEW.identity COLLATE NOCASE AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'agent belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS session_credentials_org_parent BEFORE INSERT ON session_credentials
WHEN EXISTS (SELECT 1 FROM agents WHERE label = NEW.agent_label COLLATE NOCASE AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM nodes WHERE node = NEW.node AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM node_dispatch WHERE id = NEW.item_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'agent, node or item belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS session_credentials_org_parent_update
BEFORE UPDATE OF agent_label, node, item_id ON session_credentials
WHEN EXISTS (SELECT 1 FROM agents WHERE label = NEW.agent_label COLLATE NOCASE AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM nodes WHERE node = NEW.node AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM node_dispatch WHERE id = NEW.item_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'agent, node or item belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS session_handoff_notes_org_parent BEFORE INSERT ON session_handoff_notes
WHEN EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.session_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'session belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS session_handoff_notes_org_parent_update
BEFORE UPDATE OF session_id ON session_handoff_notes
WHEN EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.session_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'session belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS session_wake_org_parent BEFORE INSERT ON session_wake
WHEN EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.session_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM nodes WHERE node = NEW.node AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'session or node belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS session_wake_org_parent_update BEFORE UPDATE OF session_id, node ON session_wake
WHEN EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.session_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM nodes WHERE node = NEW.node AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'session or node belongs to another organization'); END;

CREATE TRIGGER IF NOT EXISTS session_wake_offers_org_parent BEFORE INSERT ON session_wake_offers
WHEN EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.session_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM nodes WHERE node = NEW.node AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'session or node belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS session_wake_offers_org_parent_update
BEFORE UPDATE OF session_id, node ON session_wake_offers
WHEN EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.session_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM nodes WHERE node = NEW.node AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'session or node belongs to another organization'); END;
",
};

// --- organizations --------------------------------------------------------------

/// Refuse an organization `orgs` does not hold or holds as suspended,
/// before anything is read for a write or written. The `org_exists`
/// triggers fire only on insert and never read the status, so a write with
/// nothing to insert (a heartbeat, a session end) would otherwise pass.
pub(crate) fn require_org(c: &Connection, org: &str) -> UaResult<()> {
    ua_store::org::require_active_org(c, org, "no agent or session was changed")
}

/// The labels hub configuration names: `human_identities`,
/// `lifecycle_operators`, static `agent_tokens` labels, the `[profiles]` map,
/// `agent_scopes` (prod-action scopes), `agent_workspaces` (sandbox roots),
/// `revoked_agents`, `oauth_identities`, `oauth_client_credentials`
/// identities, Slack identities, and the policy file's role identities and
/// `profile_defaults` keys. They are **reserved** for the default
/// organization (`docs/organization.md`, "Reserved labels"): the
/// configuration's trust is the default organization's, so another
/// organization may never register, bind, or hold a token for such a label,
/// in any letter case, and so never inherits a label-keyed setting (a
/// workspace root, a prod scope, a profile). Compared without regard to case.
///
/// A policy file that cannot be read or parsed contributes no role labels,
/// so the set is then incomplete: [`Reserved::policy_unreadable`] is set and
/// [`require_label_free`] fails closed for every other organization (no new
/// label is registered, bound or given a token there until the file is
/// fixed; a label that organization already holds keeps working).
#[derive(Debug, Clone, Default)]
pub struct Reserved {
    labels: std::collections::BTreeSet<String>,
    policy_unreadable: bool,
}

impl Reserved {
    /// The reserved labels of `cfg`, read now (the policy file is reloaded
    /// when it changes, so this is built per call, not cached).
    pub fn of(cfg: &ua_core::Config) -> Self {
        let mut labels = std::collections::BTreeSet::new();
        let mut add = |l: &str| {
            let l = l.trim();
            if !l.is_empty() {
                labels.insert(l.to_ascii_lowercase());
            }
        };
        ua_org::authz::authority_labels(cfg).for_each(&mut add);
        cfg.static_tokens().iter().for_each(|(l, _)| add(l));
        cfg.profiles.keys().for_each(|l| add(l));
        cfg.agent_scopes.keys().for_each(|l| add(l));
        cfg.agent_workspaces.keys().for_each(|l| add(l));
        cfg.revoked_agents.iter().for_each(|l| add(l));
        cfg.oauth_identities.iter().for_each(|l| add(l));
        cfg.oauth_client_credentials().iter().for_each(|(_, _, l)| add(l));
        cfg.slack_identities.iter().for_each(|i| add(&i.identity));
        let policy = cfg.policy_file.as_deref().map(crate::policy::load);
        let policy_unreadable = matches!(policy, Some(Err(_)));
        if let Some(Ok(policy)) = policy {
            // A role entry is an identity (`agent:<label>` or a bare name,
            // which may also be a profile) or a profile (`profile:<name>`).
            for role in policy.rules.iter().flat_map(|r| &r.roles) {
                if !role.starts_with("profile:") {
                    add(role.strip_prefix("agent:").unwrap_or(role));
                }
            }
            policy.profile_defaults.keys().for_each(|l| add(l));
        }
        Self { labels, policy_unreadable }
    }

    /// Whether configuration names `label`, in any letter case.
    pub fn contains(&self, label: &str) -> bool {
        self.labels.contains(&label.trim().to_ascii_lowercase())
    }

    /// Whether the policy file is configured but could not be read or
    /// parsed, so its role labels are missing from this set.
    pub fn policy_unreadable(&self) -> bool {
        self.policy_unreadable
    }
}

/// The organization holding agent label `label`, compared without regard to
/// case (the label namespace is one and case-insensitive): the default
/// organization for a label hub configuration names ([`Reserved`]), else
/// the organization of an agent row with that label (an exact match wins
/// over a case variant), else of a lifecycle row for it (a label paused or
/// retired before it ever registered), else of an active, unexpired managed
/// token for it (a token issued before its agent first connected), else none.
pub(crate) fn label_org(c: &Connection, reserved: &Reserved, label: &str) -> UaResult<Option<String>> {
    if reserved.contains(label) {
        return Ok(Some(ua_core::DEFAULT_ORG.to_string()));
    }
    row_label_org(c, label)
}

/// [`label_org`] from the database rows alone, configuration aside. Hub
/// recovery reads this, so it can reach another organization's stale row
/// for a configuration-reserved label.
pub(crate) fn row_label_org(c: &Connection, label: &str) -> UaResult<Option<String>> {
    Ok(label_holder(c, label)?.map(|(org, _)| org))
}

/// [`row_label_org`] with the holder's agent id (`agents.agent_id`) when an
/// agent row holds `label` (`None` beside a lifecycle row or a token, which
/// are no principal of their own, and beside an agent row without an id).
/// The one lookup of a principal by label in the credential path: a static
/// configuration token names its agent by label (slice I7a), so the
/// resolver reads the id here, once.
pub(crate) fn label_holder(c: &Connection, label: &str) -> UaResult<Option<(String, Option<String>)>> {
    let now = ua_core::time::now();
    let one: &[&dyn rusqlite::ToSql] = &[&label];
    let two: &[&dyn rusqlite::ToSql] = &[&label, &now];
    for (sql, params) in [
        (
            "SELECT org_id, agent_id FROM agents WHERE label = ?1 COLLATE NOCASE ORDER BY (label = ?1) DESC LIMIT 1",
            one,
        ),
        (
            // `agent_lifecycle.agent` is `COLLATE NOCASE`: this matches any case.
            "SELECT org_id, NULL FROM agent_lifecycle WHERE agent = ?1",
            one,
        ),
        (
            "SELECT org_id, NULL FROM agent_tokens WHERE agent_label = ?1 COLLATE NOCASE AND status = 'active' \
             AND (expires_at IS NULL OR expires_at > ?2) ORDER BY (agent_label = ?1) DESC, id LIMIT 1",
            two,
        ),
    ] {
        let held: Option<(String, Option<String>)> =
            c.query_row(sql, params, |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        if held.is_some() {
            return Ok(held);
        }
    }
    Ok(None)
}

/// The id of the agent `label` names in organization `org`: the agent row
/// holding it there (matched without regard to case), or `None` when no agent
/// row of `org` holds it or the row has no id. The label is the lookup key,
/// resolved once; every row a work or lifecycle check reads after it keys on
/// the id ([`names_agent`]), never on an id read from a label
/// (`docs/identity-migration.md`, open question 15; slices I7b, I7c).
pub(crate) fn holder_id(c: &Connection, org: &str, label: &str) -> UaResult<Option<String>> {
    Ok(label_holder(c, label)?.filter(|(held, _)| held == org).and_then(|(_, id)| id))
}

/// Whether a row's reference `(row_label, row_id)` names the agent
/// `(label, id)`: by the row's id when it has one, whatever label the row
/// recorded, and by the label only when the row's id is `NULL` (a legacy row,
/// or one written for a label no agent held). The Rust form of the SQL
/// literal `<id> = ? OR (<id> IS NULL AND <label> = ?)` (open question 15):
/// a row bound to another id is never this agent's, even under its label.
pub(crate) fn names_agent(row_label: &str, row_id: Option<&str>, label: &str, id: Option<&str>) -> bool {
    match row_id {
        Some(row_id) => Some(row_id) == id,
        None => row_label == label,
    }
}

/// The refusal of a label another organization holds. It says only that the
/// label is taken, never by which organization.
pub(crate) fn label_taken(label: &str) -> UaError {
    UaError::conflict_code(
        "agent_label_taken",
        format!(
            "agent label {label:?} is taken; agent labels are one hub-wide namespace. Nothing was changed"
        ),
    )
}

/// Whether `label` is an agent of another organization than `org` (or,
/// outside the default organization, a label configuration reserves): to
/// `org` it is a missing agent.
pub(crate) fn foreign_label(c: &Connection, reserved: &Reserved, org: &str, label: &str) -> UaResult<bool> {
    Ok(label_org(c, reserved, label)?.is_some_and(|o| o != org))
}

/// Refuse `label` when another organization's agent holds it, or when it is
/// a configuration-reserved label and `org` is not the default organization,
/// or when it is held nowhere yet and so would be a new name outside the §3
/// charset ([`new_label`]).
/// While the policy file cannot be read ([`Reserved::policy_unreadable`]),
/// the reserved set may be missing labels, so outside the default
/// organization a label `org` does not already hold is refused
/// (`policy_unavailable`): fail closed rather than let another organization
/// take a label the broken file may name.
pub(crate) fn require_label_free(
    c: &Connection,
    reserved: &Reserved,
    org: &str,
    label: &str,
) -> UaResult<()> {
    let held = label_org(c, reserved, label)?;
    if held.as_deref().is_some_and(|o| o != org) {
        return Err(label_taken(label));
    }
    if reserved.policy_unreadable()
        && org != ua_core::DEFAULT_ORG
        && row_label_org(c, label)?.as_deref() != Some(org)
    {
        return Err(UaError::denied(
            "policy_unavailable",
            format!(
                "the policy file cannot be read, so the labels it reserves are unknown; agent label \
                 {label:?} cannot be registered, bound or given a token in this organization until it \
                 is fixed. Nothing was changed"
            ),
        ));
    }
    if held.is_none() {
        new_label(label)?;
    }
    Ok(())
}

/// Refuse `label` as a **new** agent label unless it meets the §3 charset
/// (`invalid_label`, `ua_core::names::clean_name`). Only a label held
/// nowhere is new: a label an agent row, a lifecycle row or an active,
/// unexpired managed token holds in any organization, or that hub configuration
/// names, is stored already and keeps its shape (`docs/identity-migration.md`,
/// open question 1). Every path that creates an agent label reaches this
/// through [`require_label_free`] or [`require_new_label_clean`]; the
/// refusal is the same on each.
fn new_label(label: &str) -> UaResult<()> {
    names::clean_name(NameKind::Agent, "label", label).map(drop)
}

/// [`new_label`]'s check for a writer that does not call
/// [`require_label_free`] (the hub host's `ua` token issue, a lifecycle row
/// for a label that never registered).
pub fn require_new_label_clean(c: &Connection, reserved: &Reserved, label: &str) -> UaResult<()> {
    if label_org(c, reserved, label)?.is_none() {
        new_label(label)?;
    }
    Ok(())
}

/// Like [`emit`], returning the appended event's ULID when an event was written.
pub(crate) fn emit_ulid(
    tx: &mut WriteTx<'_>,
    org: &str,
    channel: &str,
    payload: Value,
    by: &str,
    dedupe: Option<String>,
) -> UaResult<Option<String>> {
    let default = org == ua_core::DEFAULT_ORG;
    let by = if default { by } else { "system" };
    let mut ev = EventInput::new(ua_core::DEFAULT_ORG, channel, payload).by(by.to_string());
    if let Some(d) = dedupe.filter(|_| default) {
        ev = ev.dedupe(d);
    }
    Ok(ledger::append(tx, ev)?.map(|e| e.ulid))
}

/// Append an agents-family event about a row of organization `org`.
///
/// ORG-EVENT-DEFAULT: the ledger row stays in the default organization until
/// `org_guard` admits another. So a non-default row's event carries no
/// caller-supplied text or label (callers pass labels, hosts, paths, models,
/// external session ids and reasons through [`ledger_text`] /
/// [`ledger_label`]), its originator is the neutral `system`, and it has no
/// dedupe key or episode built from a label.
pub(crate) fn emit(
    tx: &mut WriteTx<'_>,
    org: &str,
    channel: &str,
    payload: Value,
    by: &str,
    dedupe: Option<String>,
) -> UaResult<()> {
    emit_ulid(tx, org, channel, payload, by, dedupe)?;
    Ok(())
}

/// An open session not seen for this long is not `live` (not offered as a
/// message target).
pub const SESSION_LIVE_MINUTES: i64 = 30;
/// An open session with no heartbeat for this long is reaped to `abandoned`.
pub const SESSION_ABANDON_MINUTES: i64 = 30;
/// `(online, idle, stale)` cutoffs in seconds for agent status; older is `offline`.
pub const STATUS_THRESHOLDS: (i64, i64, i64) = (120, 900, 86_400);

const OPEN_STATUSES: [&str; 3] = ["starting", "running", "waiting"];
const SESSION_STATUSES: [&str; 6] = ["starting", "running", "waiting", "completed", "failed", "abandoned"];
const PEER_SESSION_CAP: usize = 10;

const LIFECYCLE_KINDS: [&str; 8] = [
    "session_start",
    "session_end",
    "prompt_metadata",
    "tool_start",
    "tool_end",
    "compaction",
    "stop",
    "handoff",
];
/// The channel a hook-reported `handoff` observation is recorded on. It is not
/// `agent.lifecycle.handoff`, which carries only the authoritative handoff-note
/// events, so a caller cannot place a note-shaped row in another session's
/// view.
pub(crate) const HOOK_HANDOFF_CHANNEL: &str = "agent.lifecycle.handoff_hook";

/// The ledger channel for a lifecycle `kind`.
fn lifecycle_channel(kind: &str) -> String {
    match kind {
        "handoff" => HOOK_HANDOFF_CHANNEL.to_string(),
        other => format!("agent.lifecycle.{other}"),
    }
}
/// Tools whose lifecycle observations are never captured.
const LIFECYCLE_EXCLUDED_TOOLS: [&str; 2] = ["gemini_ask", "pi_run_task"];
/// Payload keys dropped (not redacted) at any depth, compared case-insensitively,
/// so a stored observation can never carry a transcript, prompt or credential.
const LIFECYCLE_EXCLUDED_KEYS: [&str; 14] = [
    "transcript",
    "transcript_path",
    "transcript_uri",
    "prompt",
    "messages",
    "system",
    "developer",
    "raw_prompt",
    "completion",
    "authorization",
    "token",
    "api_key",
    "password",
    "secret",
];
const LIFECYCLE_MAX_PAYLOAD_BYTES: usize = 16 * 1024;

const RULES: [&str; 5] = [
    "identity_is_authenticated_and_session_scoped",
    "task_claim_is_atomic_and_claimed_by_is_authoritative",
    "note_markers_are_descriptive_not_authorization",
    "development_workspaces_are_separate_from_shared_control_state",
    "remote_cutover_requires_human_approval",
];

// --- shared helpers (also used by the messaging family) ---------------------------

/// The caller's verified label, or `None` for an unverified or in-process
/// caller. A member (a person who is not a hub owner, slice M2a) is
/// verified as itself: it never names another label the way an unverified
/// local caller may.
pub(crate) fn verified(caller: &Caller) -> Option<&str> {
    ua_org::authz::verified_label(caller)
}

/// Trimmed, non-empty text, else `None`.
pub(crate) fn clean(value: Option<&str>) -> Option<String> {
    value.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

/// Unix seconds now.
pub(crate) fn now_s() -> i64 {
    ua_core::time::now_ms() / 1000
}

/// The stored timestamp `secs` seconds ago.
pub(crate) fn ago(secs: i64) -> String {
    let now = Timestamp::now();
    format_ts(now.checked_sub(SignedDuration::from_secs(secs)).unwrap_or(now))
}

fn age_s(ts: Option<&str>, now: i64) -> Option<i64> {
    ts.and_then(parse_ts).map(|t| (now - t.as_second()).max(0))
}

/// `online`, `idle`, `stale`, `offline`, or `unknown` for a label never seen.
pub(crate) fn derive_status(last_seen: Option<&str>, now: i64) -> &'static str {
    let Some(age) = age_s(last_seen, now) else { return "unknown" };
    let (online, idle, stale) = STATUS_THRESHOLDS;
    if age <= online {
        "online"
    } else if age <= idle {
        "idle"
    } else if age <= stale {
        "stale"
    } else {
        "offline"
    }
}

fn is_open(status: &str) -> bool {
    OPEN_STATUSES.contains(&status)
}

pub(super) fn is_live(status: &str, heartbeat: Option<&str>, now: i64) -> bool {
    is_open(status) && age_s(heartbeat, now).is_some_and(|a| a <= SESSION_LIVE_MINUTES * 60)
}

/// Whether the session's agent closed it. An `abandoned` one counts unless the
/// reaper marked it, so silence alone never reads as an end.
fn closed_by_agent(status: &str, exit: Option<&str>) -> bool {
    matches!(status, "completed" | "failed")
        || (status == "abandoned" && exit != Some(super::wake::REAPED_EXIT))
}

/// What a session is doing as far as the hub can see, computed on each read
/// so it cannot go stale: `ended` (its agent closed it), `waiting_on_person`
/// (an open question blocks all its work, which also explains a silence),
/// `quiet` (not seen within the live window, whether or not the reaper has
/// marked it `abandoned`: it can still come back), `waiting` (its harness said
/// so) or `working` (seen recently, which does not prove progress).
fn activity(
    status: &str,
    exit: Option<&str>,
    heartbeat: &str,
    waiting_on_person: bool,
    now: i64,
) -> &'static str {
    if closed_by_agent(status, exit) {
        "ended"
    } else if waiting_on_person {
        "waiting_on_person"
    } else if !is_live(status, Some(heartbeat), now) {
        "quiet"
    } else if status == "waiting" {
        "waiting"
    } else {
        "working"
    }
}

fn load_meta(raw: Option<String>) -> Value {
    raw.and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}))
}

fn open_marks() -> String {
    OPEN_STATUSES.iter().map(|s| format!("'{s}'")).collect::<Vec<_>>().join(",")
}

/// What [`touch_agent`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Touched {
    /// The agent's row was created (and its first sighting ledgered).
    Created,
    /// The existing row's `last_seen` moved.
    Updated,
    /// Nothing was written: another organization's row holds the label
    /// (`agents.label` is the table's key), which only happens for a
    /// configuration-reserved label whose stale row predates the
    /// reservation. A default-organization lifecycle operator clears it with
    /// hub recovery (`agent_retire`, then `agent_forget`, with `any_org`).
    Blocked,
}

/// The typed refusal for a principal write that a slice I4 key or trigger
/// refused (`docs/identity-migration.md`, I4); any other error passes
/// through unchanged. Used on every agent and node insert, rename and forget.
///
/// - `name_taken`: the org-local name key (`agents_org_label_nocase` /
///   `nodes_org_node_nocase`): the caller's own organization already holds
///   the name in another letter case.
/// - `clock_skew`: closing the name's interval would stamp it before it
///   opened (`principal_names_close_before_start`): the hub clock is behind
///   the row's creation time.
/// - `name_stranded`: the name has an open interval whose row is gone (a
///   `REPLACE` in SQL removed it), so no principal can take it until that
///   interval is closed.
pub(crate) fn case_variant(e: rusqlite::Error, what: &str, name: &str) -> UaError {
    let msg = match &e {
        rusqlite::Error::SqliteFailure(f, Some(msg))
            if f.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            msg.clone()
        }
        _ => return e.into(),
    };
    if msg.contains("agents.org_id, agents.label") || msg.contains("nodes.org_id, nodes.node") {
        name_taken(what, name, None)
    } else if msg.starts_with("clock skew") {
        UaError::conflict_code(
            "clock_skew",
            format!(
                "{what} {name:?} cannot be forgotten or renamed now: its name interval opened at its creation \
                 time, which is later than the hub clock (the clock was stepped back, or the row was imported \
                 with a future time). Correct the hub clock, or wait until it passes that time, and retry. \
                 Nothing was changed"
            ),
        )
    } else if msg.starts_with("stranded") {
        UaError::conflict_code(
            "name_stranded",
            format!(
                "{what} {name:?} cannot be registered: its name has an open interval in principal_names whose \
                 row is gone (a REPLACE in SQL removed it). On the hub host, close that interval (set its \
                 `to_at` to the current time; principal_names allows exactly that change) and retry. Nothing \
                 was changed"
            ),
        )
    } else {
        e.into()
    }
}

/// `name_taken`: the caller's own organization holds `name` in another
/// letter case. `held` is that spelling when the caller knows it (it is the
/// caller's own organization's, so naming it reveals nothing beyond it).
pub(crate) fn name_taken(what: &str, name: &str, held: Option<&str>) -> UaError {
    let held = held.map(|h| format!(" as {h:?}")).unwrap_or_default();
    UaError::conflict_code(
        "name_taken",
        format!(
            "{what} {name:?} differs only in letter case from one this organization already holds{held}; names \
             compare case-insensitively (docs/identity-migration.md, I4). Use the stored spelling (fix the \
             configured label, token or node name that sends this one), or retire and forget the existing one \
             first. Nothing was changed"
        ),
    )
}

/// Record that `label`, an agent of organization `org`, was alive just now.
/// The first sighting is written to the ledger, later heartbeats are not
/// (they only move `last_seen`). A label another organization holds is
/// refused ([`label_taken`]) before anything is written: one organization
/// never moves, revives or reads another's agent row. A reserved label
/// whose stale row is in another organization passes that check but cannot
/// be written ([`Touched::Blocked`]); the caller reports it honestly.
#[allow(clippy::too_many_arguments)]
pub(crate) fn touch_agent(
    tx: &mut WriteTx<'_>,
    reserved: &Reserved,
    org: &str,
    label: &str,
    via: &str,
    kind: Option<&str>,
    host: Option<&str>,
    version: Option<&str>,
    verified_self: bool,
) -> UaResult<Touched> {
    require_org(tx, org)?;
    require_label_free(tx, reserved, org, label)?;
    // The row this organization holds under `label`, compared without regard
    // to case (the org-local key, slice I4): the same spelling is this agent;
    // another spelling is a different name this organization already holds,
    // refused `name_taken` here, before the insert, so the refusal does not
    // rest on SQLite's constraint text ([`case_variant`] stays the backstop).
    let spellings: Vec<String> = tx
        .prepare("SELECT label FROM agents WHERE org_id = ?1 AND label = ?2 COLLATE NOCASE")?
        .query_map(params![org, label], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let existed = spellings.iter().any(|h| h == label);
    if !existed && let Some(held) = spellings.first() {
        return Err(name_taken("agent label", label, Some(held)));
    }
    // Agent labels stay one hub-wide namespace until slice I9, though the key
    // no longer says so (`identity.v2.agents.rebuild`). `require_label_free`
    // refused every label another organization holds but one: a reserved label
    // whose stale row is elsewhere, which it reads as the default
    // organization's. The statement's own `NOT EXISTS` writes nothing for it.
    let ts = ua_core::time::now();
    // A new row carries a fresh id, and the `agents_name_open` trigger opens
    // its name interval in this statement (slice I4). The conflict branch
    // never touches `agent_id`: an existing row keeps its id, or its `NULL`
    // until the backfill (slice I6).
    let agent_id = ua_store::principals::mint_agent_id();
    let n = match tx.execute(
        "INSERT INTO agents (org_id, label, kind, host, known, first_seen, last_seen, last_seen_via, version, \
         created_at, updated_at, meta, agent_id) \
         SELECT v.org_id, v.label, COALESCE(?2, 'unknown'), ?3, ?4, ?5, ?5, ?6, ?7, ?5, ?5, '{}', ?9 \
         FROM (SELECT ?8 AS org_id, ?1 AS label) v \
         WHERE NOT EXISTS (SELECT 1 FROM agents o WHERE o.label = v.label AND o.org_id IS NOT v.org_id) \
         ON CONFLICT(org_id, label COLLATE NOCASE) DO UPDATE SET \
           last_seen = excluded.last_seen, \
           last_seen_via = excluded.last_seen_via, \
           known = MAX(agents.known, excluded.known), \
           first_seen = COALESCE(agents.first_seen, excluded.first_seen), \
           kind = CASE WHEN excluded.kind = 'unknown' THEN agents.kind ELSE excluded.kind END, \
           host = COALESCE(excluded.host, agents.host), \
           version = COALESCE(excluded.version, agents.version), \
           updated_at = excluded.updated_at",
        params![label, kind, host, i64::from(verified_self), ts, via, version, org, agent_id.as_str()],
    ) {
        Ok(n) => n,
        Err(e) => return Err(case_variant(e, "agent label", label)),
    };
    if n == 0 {
        return Ok(Touched::Blocked);
    }
    if !existed {
        emit(
            tx,
            org,
            "agent.agent.registered",
            json!({ "label": ledger_text(org, label), "kind": ledger_label(org, kind), "via": via }),
            label,
            Some(format!("agent.registered:{label}")),
        )?;
    }
    Ok(if existed { Touched::Updated } else { Touched::Created })
}

/// Refuse a write that names agent `label` in organization `org` while another
/// organization's agent row holds the label ([`label_blocked`]).
/// [`require_label_free`] lets a configuration-reserved label through whatever
/// row holds it, and the triggers that refused such a write went with slice
/// I8a (`docs/identity-migration.md`), so each writer asks here, until slice
/// I9 makes labels local to an organization.
pub fn require_unblocked(c: &Connection, org: &str, label: &str) -> UaResult<()> {
    if ua_store::principal_ids::agent_label_held_elsewhere(c, org, label)? {
        return Err(label_blocked(label));
    }
    Ok(())
}

/// The refusal of a write for a configuration-reserved label whose stale
/// row is in another organization ([`Touched::Blocked`]).
pub(crate) fn label_blocked(label: &str) -> UaError {
    UaError::conflict_code(
        "agent_label_blocked",
        format!(
            "agent label {label:?} is still held by a stale agent row elsewhere (made before hub \
             configuration reserved the label), so nothing can be recorded for it. A default-organization \
             lifecycle operator clears it with coordination_manage agent_retire then agent_forget, both \
             with any_org=true. Nothing was changed"
        ),
    )
}

/// Mark open sessions with no heartbeat for [`SESSION_ABANDON_MINUTES`] as
/// `abandoned`, in every organization (a hub job: each session is reaped in
/// its own organization). Returns how many were reaped. The ledger event
/// names only hub-generated session ids, the default organization's and the
/// others' in separate events.
pub(crate) fn reap(tx: &mut WriteTx<'_>) -> UaResult<usize> {
    let cutoff = ago(SESSION_ABANDON_MINUTES * 60);
    let rows: Vec<(String, String)> = {
        let mut stmt = tx.prepare(&format!(
            "SELECT id, org_id FROM agent_sessions WHERE status IN ({}) AND last_heartbeat_at < ?1 \
             ORDER BY org_id, id",
            open_marks()
        ))?;
        stmt.query_map([&cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
    };
    if rows.is_empty() {
        return Ok(0);
    }
    let now = ua_core::time::now();
    let mut by_org: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for (id, org) in rows {
        tx.execute(
            "UPDATE agent_sessions SET status = 'abandoned', ended_at = ?2, \
             exit_status = COALESCE(exit_status, 'no_heartbeat') WHERE id = ?1 AND org_id = ?3",
            params![id, now, org],
        )?;
        by_org.entry(org).or_default().push(id);
    }
    let mut n = 0;
    for (org, ids) in by_org {
        n += ids.len();
        emit(
            tx,
            &org,
            "agent.session.reaped",
            json!({ "session_ids": ids, "count": ids.len() }),
            "system",
            None,
        )?;
    }
    Ok(n)
}

/// The parts of a session the messaging family needs.
#[derive(Debug, Clone)]
pub(crate) struct SessionRef {
    pub agent: String,
    pub status: String,
    pub live: bool,
}

impl SessionRef {
    pub fn ended(&self) -> bool {
        matches!(self.status.as_str(), "completed" | "failed")
    }
}

/// Session `id` of organization `org`; another organization's session is
/// `None`, exactly as a missing one.
pub(crate) fn session_ref(conn: &Connection, org: &str, id: &str) -> UaResult<Option<SessionRef>> {
    let row = conn
        .query_row(
            "SELECT agent, status, last_heartbeat_at FROM agent_sessions WHERE org_id = ?1 AND id = ?2",
            [org, id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
        )
        .optional()?;
    Ok(row.map(|(agent, status, hb)| {
        let live = is_live(&status, Some(&hb), now_s());
        SessionRef { agent, status, live }
    }))
}

/// Count a call as the session's heartbeat. `revive` also reopens a session
/// the reaper marked `abandoned`; a session ended by its agent stays ended.
pub(crate) fn touch_session(conn: &Connection, org: &str, id: &str, revive: bool) -> UaResult<bool> {
    let states =
        if revive { "'starting','running','waiting','abandoned'" } else { "'starting','running','waiting'" };
    let n = conn.execute(
        &format!(
            "UPDATE agent_sessions SET last_heartbeat_at = ?2, \
             status = CASE WHEN status = 'abandoned' THEN 'running' ELSE status END, \
             ended_at = CASE WHEN status = 'abandoned' THEN NULL ELSE ended_at END, \
             exit_status = CASE WHEN status = 'abandoned' THEN NULL ELSE exit_status END \
             WHERE id = ?1 AND org_id = ?3 AND status IN ({states})"
        ),
        params![id, ua_core::time::now(), org],
    )?;
    Ok(n > 0)
}

/// Check that `id` is a session of `owner` and count the call as its
/// heartbeat. One error covers "no such session" and "someone else's", so a
/// probe learns nothing about other agents' sessions, or about another
/// organization's (`org` is the caller's). Needs a write connection.
pub(crate) fn own_session(
    conn: &Connection,
    org: &str,
    id: &str,
    owner: &str,
    revive: bool,
) -> UaResult<SessionRef> {
    match session_ref(conn, org, id)? {
        Some(s) if s.agent == owner => {
            touch_session(conn, org, id, revive)?;
            Ok(s)
        }
        _ => Err(UaError::invalid(format!("session {id:?} is not a session of {owner:?}"))),
    }
}

/// Whether `label` can take a message now, splitting the agent registry's
/// lifecycle state (`registry_state`: `active`, `paused`, `terminated`,
/// `retired`, or `unknown`) from heartbeat / session liveness (`liveness`:
/// `live_session`, `online`, `idle`, `stale`, `offline`, `no_heartbeat`, or
/// `unknown`).
///
/// - `available`: active in the registry with a live session or recent
///   heartbeat (`online` / `idle`).
/// - `reachable_by_mailbox`: active in the registry with no heartbeat history
///   (`no_heartbeat`) or declared as a `cloud` agent; no stale warning is
///   emitted because mailbox mail is durable and polled on demand.
/// - `degraded`: active in the registry, non-cloud, and its last heartbeat is
///   `stale` or `offline` with no live session.
/// - `unavailable`: `paused`, `terminated`, or `retired` in the registry.
/// - `unknown`: no agent, lifecycle, or live-session record in `org`.
///
/// Returns the availability object and the delivery warning, if any. Never
/// refuses a send: label mail is durable. Reads only organization `org`'s
/// agent, lifecycle, and sessions, so a label another organization holds reads
/// as `unknown`, exactly as an unregistered one.
pub(crate) fn availability(conn: &Connection, org: &str, label: &str) -> UaResult<(Value, Option<String>)> {
    let now = now_s();
    let live_cutoff = ago(SESSION_LIVE_MINUTES * 60);
    let live: bool = conn
        .query_row(
            &format!(
                "SELECT 1 FROM agent_sessions WHERE org_id = ?3 AND agent = ?1 AND status IN ({}) \
                 AND last_heartbeat_at >= ?2 LIMIT 1",
                open_marks()
            ),
            params![label, live_cutoff, org],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    let agent_row: Option<(Option<String>, Option<String>)> = conn
        .query_row("SELECT kind, last_seen FROM agents WHERE org_id = ?1 AND label = ?2", [org, label], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let lifecycle_state = super::governance::state_in(conn, org, label)?;

    let has_agent_row = agent_row.is_some();
    let (kind, last_seen) = match agent_row {
        Some((k, seen)) => (k, seen),
        None => (None, None),
    };
    let is_cloud = kind.as_deref().is_some_and(|k| {
        let low = k.trim().to_ascii_lowercase();
        low == "cloud" || low.starts_with("cloud-") || low.starts_with("cloud_")
    });
    let registered = has_agent_row || lifecycle_state.is_some() || live;
    let registry_state = match lifecycle_state.as_deref() {
        Some(st) => st,
        None if registered => "active",
        None => "unknown",
    };
    let liveness = if live {
        "live_session"
    } else if let Some(seen) = last_seen.as_deref() {
        match derive_status(Some(seen), now) {
            "unknown" => "no_heartbeat",
            st => st,
        }
    } else if registered {
        "no_heartbeat"
    } else {
        "unknown"
    };

    let (state, reason, warning) = match registry_state {
        "paused" => (
            "unavailable",
            "agent_paused",
            Some(format!(
                "{label} is paused in the agent registry; the message is stored in its mailbox and will wait until resumed"
            )),
        ),
        "terminated" => (
            "unavailable",
            "agent_terminated",
            Some(format!(
                "{label} is terminated in the agent registry; the message is stored in its mailbox and will wait until resumed"
            )),
        ),
        "retired" => (
            "unavailable",
            "agent_retired",
            Some(format!("{label} is retired in the agent registry; the message is stored in its mailbox")),
        ),
        "active" => match liveness {
            "live_session" => ("available", "live_session", None),
            "online" | "idle" => ("available", "recent_heartbeat", None),
            "no_heartbeat" => ("reachable_by_mailbox", "active_no_heartbeat", None),
            _ if is_cloud => ("reachable_by_mailbox", "active_cloud_mailbox", None),
            "stale" => (
                "degraded",
                "heartbeat_stale",
                Some(format!(
                    "{label} is active in the registry, but its last heartbeat is stale with no live session; the message is stored in its mailbox and will wait"
                )),
            ),
            _ => (
                "degraded",
                "heartbeat_offline",
                Some(format!(
                    "{label} is active in the registry, but its last heartbeat is offline with no live session; the message is stored in its mailbox and will wait"
                )),
            ),
        },
        _ => ("unknown", "no_liveness_record", None),
    };
    Ok((
        json!({
            "agent": label,
            "availability": state,
            "reason": reason,
            "registry_state": registry_state,
            "liveness": liveness,
            "live_session": live,
            "last_seen": last_seen,
        }),
        warning,
    ))
}

// --- session rows ---------------------------------------------------------------

/// A session row with its task's title and status, and whether an open question
/// blocks all of its work. `?1` is the reader's
/// organization: every query adds `s.org_id = ?1`, and another
/// organization's task shows no title or status.
const SESSION_SELECT: &str = "SELECT s.*, t.title AS task_title, t.status AS task_status, \
                              EXISTS (SELECT 1 FROM agent_questions q WHERE q.org_id = ?1 AND q.session_id = s.id \
                              AND q.state = 'open' AND q.blocks = 'all') AS waiting_on_person \
                              FROM agent_sessions s LEFT JOIN tasks t ON t.id = s.task_id AND t.org_id = ?1";

fn session_json(r: &Row<'_>, now: i64) -> rusqlite::Result<Value> {
    let status: String = r.get("status")?;
    let started: String = r.get("started_at")?;
    let ended: Option<String> = r.get("ended_at")?;
    let hb: String = r.get("last_heartbeat_at")?;
    let exit: Option<String> = r.get("exit_status")?;
    let doing: Option<String> = r.get("doing")?;
    let reference = ended.as_deref().and_then(parse_ts).map(|t| t.as_second()).unwrap_or(now);
    let since = |ts: &str| parse_ts(ts).map(|t| (reference - t.as_second()).max(0));
    let mut v = json!({
        "id": r.get::<_, String>("id")?,
        "agent": r.get::<_, String>("agent")?,
        "kind": r.get::<_, String>("kind")?,
        "status": status,
        "started_at": started,
        "ended_at": ended,
        "last_heartbeat_at": hb,
        "last_seen_at": hb,
        "live": is_live(&status, Some(&hb), now),
        "duration_s": since(&started),
        "heartbeat_age_s": since(&hb),
        "task_id": r.get::<_, Option<i64>>("task_id")?,
        "task_title": r.get::<_, Option<String>>("task_title")?,
        "task_status": r.get::<_, Option<String>>("task_status")?,
        "delegation_id": r.get::<_, Option<i64>>("delegation_id")?,
        "worktree_path": r.get::<_, Option<String>>("worktree_path")?,
        "branch": r.get::<_, Option<String>>("branch")?,
        "external_session_id": r.get::<_, Option<String>>("external_session_id")?,
        "transcript_path": r.get::<_, Option<String>>("transcript_path")?,
        "host": r.get::<_, Option<String>>("host")?,
        "pid": r.get::<_, Option<i64>>("pid")?,
        "exit_status": exit,
        "summary": r.get::<_, Option<String>>("summary")?,
        "doing": doing,
        "doing_at": r.get::<_, Option<String>>("doing_at")?,
        "activity": activity(&status, exit.as_deref(), &hb, r.get("waiting_on_person")?, now),
        "model": r.get::<_, Option<String>>("model")?,
        "meta": load_meta(r.get("meta")?),
    });
    mark_doing(&mut v);
    Ok(v)
}

/// A session that says what it is doing shows another agent's words, so the
/// row carries the untrusted marker.
fn mark_doing(session: &mut Value) {
    if !session["doing"].is_null() {
        let agent = session["agent"].as_str().map(str::to_string);
        super::injection::mark_untrusted(session, "agent_session", agent.as_deref());
    }
}

fn get_session(conn: &Connection, org: &str, id: &str) -> UaResult<Option<Value>> {
    let now = now_s();
    Ok(conn
        .query_row(&format!("{SESSION_SELECT} WHERE s.org_id = ?1 AND s.id = ?2"), [org, id], |r| {
            session_json(r, now)
        })
        .optional()?)
}

fn list_sessions(
    conn: &Connection,
    org: &str,
    agent: Option<&str>,
    status: Option<&str>,
    limit: i64,
    live_only: bool,
) -> UaResult<Vec<Value>> {
    let mut clauses: Vec<String> = vec!["s.org_id = ?1".into()];
    // `?1` in SESSION_SELECT; the bare `?`s that follow number from 2.
    let mut args: Vec<SqlValue> = vec![SqlValue::Text(org.to_string())];
    if let Some(a) = agent {
        clauses.push("s.agent = ?".into());
        args.push(SqlValue::Text(a.to_string()));
    }
    match status {
        Some("open") => clauses.push(format!("s.status IN ({})", open_marks())),
        Some(s) => {
            clauses.push("s.status = ?".into());
            args.push(SqlValue::Text(s.to_string()));
        }
        None => {}
    }
    if live_only {
        clauses.push(format!("s.status IN ({})", open_marks()));
        clauses.push("s.last_heartbeat_at >= ?".into());
        args.push(SqlValue::Text(ago(SESSION_LIVE_MINUTES * 60)));
    }
    let filter = format!(" WHERE {}", clauses.join(" AND "));
    args.push(SqlValue::Integer(limit.clamp(1, 500)));
    let now = now_s();
    let mut stmt =
        conn.prepare(&format!("{SESSION_SELECT}{filter} ORDER BY s.started_at DESC, s.id DESC LIMIT ?"))?;
    let rows = stmt.query_map(params_from_iter(args), |r| session_json(r, now))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Live sessions as compact message targets, newest first. `task_source` is
/// `session` when the session names its task, `claim` when it names none and
/// its agent holds exactly one `doing` task, else the task is null.
fn live_sessions_compact(conn: &Connection, org: &str) -> UaResult<Vec<Value>> {
    let rows = list_sessions(conn, org, None, None, 500, true)?;
    let mut claims: std::collections::BTreeMap<String, Vec<(i64, String)>> = Default::default();
    if rows.iter().any(|s| s["task_id"].is_null()) {
        let mut stmt = conn.prepare(
            "SELECT id, title, claimed_by FROM tasks WHERE org_id = ?1 AND status = 'doing' \
             AND claimed_by IS NOT NULL ORDER BY id",
        )?;
        let found = stmt.query_map([org], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })?;
        for row in found {
            let (id, title, by) = row?;
            claims.entry(by).or_default().push((id, title));
        }
    }
    Ok(rows
        .into_iter()
        .map(|s| {
            let (mut task_id, mut task_title, mut source) =
                (s["task_id"].clone(), s["task_title"].clone(), Value::from("session"));
            if task_id.is_null() {
                source = Value::Null;
                if let Some([(id, title)]) =
                    s["agent"].as_str().and_then(|a| claims.get(a)).map(Vec::as_slice)
                {
                    task_id = json!(id);
                    task_title = json!(title);
                    source = json!("claim");
                }
            }
            let mut v = json!({
                "session_id": s["id"],
                "agent": s["agent"],
                "kind": s["kind"],
                "host": s["host"],
                "branch": s["branch"],
                "task_id": task_id,
                "task_title": task_title,
                "task_source": source,
                "doing": s["doing"],
                "doing_at": s["doing_at"],
                "activity": s["activity"],
                "started_at": s["started_at"],
                "last_seen_at": s["last_seen_at"],
                "heartbeat_age_s": s["heartbeat_age_s"],
            });
            mark_doing(&mut v);
            v
        })
        .collect())
}

// --- agent rows -----------------------------------------------------------------

fn agent_json(r: &Row<'_>, now: i64) -> rusqlite::Result<Value> {
    let last_seen: Option<String> = r.get("last_seen")?;
    Ok(json!({
        "label": r.get::<_, String>("label")?,
        "kind": r.get::<_, String>("kind")?,
        "host": r.get::<_, Option<String>>("host")?,
        "known": r.get::<_, i64>("known")? != 0,
        "first_seen": r.get::<_, Option<String>>("first_seen")?,
        "status": derive_status(last_seen.as_deref(), now),
        "last_seen": last_seen,
        "last_seen_via": r.get::<_, Option<String>>("last_seen_via")?,
        "pid": r.get::<_, Option<i64>>("pid")?,
        "version": r.get::<_, Option<String>>("version")?,
        "meta": load_meta(r.get("meta")?),
    }))
}

fn get_agent(conn: &Connection, org: &str, label: &str) -> UaResult<Option<Value>> {
    let now = now_s();
    Ok(conn
        .query_row("SELECT * FROM agents WHERE org_id = ?1 AND label = ?2", [org, label], |r| {
            agent_json(r, now)
        })
        .optional()?)
}

/// Every agent of the reader's organization `org`, with its open sessions
/// and its `doing` tasks there.
pub(crate) fn list_agents(conn: &Connection, org: &str) -> UaResult<Vec<Value>> {
    let now = now_s();
    let count_by = |sql: &str, p: &[&str]| -> UaResult<std::collections::BTreeMap<String, i64>> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(p.iter()), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    };
    let open = count_by(
        &format!(
            "SELECT agent, COUNT(*) FROM agent_sessions WHERE org_id = ?1 AND status IN ({}) GROUP BY agent",
            open_marks()
        ),
        &[org],
    )?;
    let active = count_by(
        "SELECT claimed_by, COUNT(*) FROM tasks WHERE org_id = ?1 AND claimed_by IS NOT NULL AND status = 'doing' \
         GROUP BY claimed_by",
        &[org],
    )?;
    let mut stmt = conn.prepare(
        "SELECT * FROM agents WHERE org_id = ?1 ORDER BY (last_seen IS NULL), last_seen DESC, label",
    )?;
    let rows = stmt.query_map([org], |r| agent_json(r, now))?;
    let mut out = Vec::new();
    for row in rows {
        let mut agent = row?;
        let label = agent["label"].as_str().unwrap_or_default().to_string();
        agent["open_sessions"] = json!(open.get(&label).copied().unwrap_or(0));
        agent["active_tasks"] = json!(active.get(&label).copied().unwrap_or(0));
        out.push(agent);
    }
    Ok(out)
}

// --- tool arguments -------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatArgs {
    /// Agent label. Ignored for a verified caller, whose own label is used.
    pub agent: Option<String>,
    /// Agent kind, e.g. `claude-code` or `executor`.
    pub kind: Option<String>,
    /// Agent software version.
    pub version: Option<String>,
    /// Machine the agent runs on; stored on the agent row.
    pub host: Option<String>,
    /// A `system_doctor` snapshot. Accepted for compatibility; this hub keeps
    /// no host registry, so it is not stored.
    pub doctor: Option<Value>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentListArgs {
    /// Add `agent_roster` labels never seen, with status `unknown`
    /// (default true). No effect without a configured roster.
    pub include_configured: Option<bool>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentContextArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionStartArgs {
    /// What kind of session this is, e.g. `interactive`, `executor`, `review`.
    pub kind: String,
    /// Agent label. A verified caller may only name itself.
    pub agent: Option<String>,
    /// Task this session works on.
    pub task_id: Option<i64>,
    /// Worktree the session works in.
    pub worktree_path: Option<String>,
    /// Git branch the session works on.
    pub branch: Option<String>,
    /// The client's own session id. Registering the same `(agent,
    /// external_session_id)` again returns the same `session_id` with
    /// `created: false`, refreshes the heartbeat and reopens an ended row.
    pub external_session_id: Option<String>,
    /// Where the client keeps its transcript (a path, never the transcript).
    pub transcript_path: Option<String>,
    /// Free-form JSON object stored with a new session.
    pub meta: Option<Value>,
    /// Attach a resume packet. Not available in this hub; the result says so.
    #[serde(default)]
    pub include_packet: bool,
    /// Attach the packet of the latest other session on `task_id`. Packets are
    /// not available in this hub; `recalled_from_session_id` is still reported.
    #[serde(default)]
    pub recall_prior_packet: bool,
    /// Machine the agent runs on. A new session without one takes the host the
    /// label last heartbeated from; a refresh keeps the stored host.
    pub host: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionEndArgs {
    /// Hub session id from `session_start`.
    pub session_id: String,
    /// `completed` (default), `failed` or `abandoned`.
    pub status: Option<String>,
    /// Short machine-readable exit status, e.g. `ok` or `error`.
    pub exit_status: Option<String>,
    /// One-line human summary of what the session did.
    pub summary: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionListArgs {
    /// Only this agent's sessions.
    pub agent: Option<String>,
    /// A literal status (`starting`, `running`, `waiting`, `completed`,
    /// `failed`, `abandoned`) or `open` for the first three.
    pub status: Option<String>,
    /// 1-500, default 50.
    pub limit: Option<i64>,
    /// Only open sessions seen within the live window, filtered before `limit`.
    #[serde(default)]
    pub live_only: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LifecycleArgs {
    /// `session_start`, `session_end`, `prompt_metadata`, `tool_start`,
    /// `tool_end`, `compaction`, `stop` or `handoff`.
    pub kind: String,
    /// Hub session id the observation belongs to.
    pub session_id: Option<String>,
    /// Task the observation belongs to.
    pub task_id: Option<i64>,
    /// Agent label. Ignored for a verified caller.
    pub agent: Option<String>,
    /// Tool name, for `tool_start` / `tool_end`.
    pub tool: Option<String>,
    /// Observation details. Keys such as `transcript`, `prompt`, `messages`,
    /// `system`, `token`, `api_key` and `password` are dropped at any depth.
    pub payload: Option<Map<String, Value>>,
    /// A repeated key returns the first committed result without a second event.
    pub idempotency_key: Option<String>,
}

// --- tool bodies ----------------------------------------------------------------

/// The label a call acts as: the verified identity, else the named one, else
/// the local caller's configured label.
pub(crate) fn acting_label(caller: &Caller, named: Option<&str>, field: &str) -> UaResult<String> {
    if ua_org::authz::ordinary_person(caller) {
        return Err(UaError::denied(
            "agent_identity_required",
            "this operation requires an agent or operator identity",
        ));
    }
    match verified(caller) {
        Some(label) => Ok(label.to_string()),
        None => {
            names::legacy_name_ok(NameKind::Agent, field, clean(named).as_deref().unwrap_or(&caller.label))
        }
    }
}

async fn heartbeat(ctx: ToolCtx, a: HeartbeatArgs) -> UaResult<Value> {
    let label = acting_label(&ctx.caller, a.agent.as_deref(), "agent")?;
    let verified_self = verified(&ctx.caller).is_some();
    let host = clean(a.host.as_deref());
    let org = ctx.caller.org_id.clone();
    let reserved = Reserved::of(ctx.hub.cfg());
    ctx.hub
        .db()
        .write_async(move |tx| {
            let touched = touch_agent(
                tx,
                &reserved,
                &org,
                &label,
                "heartbeat_tool",
                clean(a.kind.as_deref()).as_deref(),
                host.as_deref(),
                clean(a.version.as_deref()).as_deref(),
                verified_self,
            )?;
            let recorded = touched != Touched::Blocked;
            let row = get_agent(tx, &org, &label)?.unwrap_or_else(|| json!({}));
            let mut out = json!({
                "agent": label,
                "recorded": recorded,
                "host_recorded": recorded && host.is_some(),
                "status": row["status"],
                "known": row["known"],
            });
            if !recorded {
                out["reason_code"] = json!("agent_label_blocked");
                out["detail"] = json!(label_blocked(&label).to_string());
            }
            Ok(out)
        })
        .await
}

/// `agent_list`, also the `agent_list` action of `coordination_manage`.
///
/// Lists fleet agents only, as the Python hub does: a label on the configured
/// `agent_roster`, or, with no roster configured, any well-formed label that
/// is not a human identity; either way, any agent bound to a registered node.
/// Attribution strings (a cron emitter's name, prose such as "Alex (via
/// ...)") stay in the `agents` table and out of `agents` and `counts`. With a
/// roster, `include_configured` (default true) adds roster labels never seen,
/// with status `unknown`. `unregistered` lists labels seen in the last week
/// that this filter leaves out: the configuration-drift signal. The roster and
/// the human identities apply to the default organization only; another
/// organization's listing uses the open filter over its own rows.
pub(crate) async fn agent_list(ctx: ToolCtx, a: AgentListArgs) -> UaResult<Value> {
    use std::collections::BTreeSet;
    let org = ctx.caller.org_id.clone();
    let (node_bound, rows): (BTreeSet<String>, Vec<Value>) = ctx
        .hub
        .db()
        .read_async(move |c| {
            let mut stmt =
                c.prepare("SELECT DISTINCT agent FROM nodes WHERE org_id = ?1 AND retired_at IS NULL")?;
            let node_bound = stmt.query_map([&org], |r| r.get(0))?.collect::<Result<_, _>>()?;
            Ok((node_bound, list_agents(c, &org)?))
        })
        .await?;
    let cfg = ctx.hub.cfg();
    // `agent_roster` and the human identities are hub configuration, whose
    // trust is the default organization's (see `Reserved`): they shape only
    // that organization's listing. Another organization gets the open filter
    // over its own rows and nothing synthesized.
    let default_org = ctx.caller.org_id == ua_core::DEFAULT_ORG;
    // People are not fleet agents (a display filter, not an authority check).
    let people: BTreeSet<&str> =
        if default_org { ua_org::authz::person_labels(cfg).collect() } else { BTreeSet::new() };
    let human = |label: &str| people.contains(label);
    let roster: BTreeSet<&str> =
        if default_org { cfg.agent_roster.iter().map(String::as_str).collect() } else { BTreeSet::new() };
    let is_fleet = |label: &str| {
        node_bound.contains(label)
            || if roster.is_empty() {
                !human(label) && names::legacy_name_ok(NameKind::Agent, "label", label).is_ok()
            } else {
                roster.contains(label)
            }
    };
    let (mut agents, left_out): (Vec<Value>, Vec<Value>) =
        rows.into_iter().partition(|a| is_fleet(a["label"].as_str().unwrap_or_default()));
    if a.include_configured.unwrap_or(true) {
        let seen: BTreeSet<String> =
            agents.iter().filter_map(|a| a["label"].as_str().map(str::to_string)).collect();
        for label in roster.iter().filter(|l| !seen.contains(**l)) {
            agents.push(json!({
                "label": label, "kind": "unknown", "host": null, "known": true, "first_seen": null,
                "status": "unknown", "last_seen": null, "last_seen_via": null, "pid": null,
                "version": null, "meta": {}, "open_sessions": 0, "active_tasks": 0,
            }));
        }
    }
    let mut counts = Map::new();
    for a in &agents {
        let status = a["status"].as_str().unwrap_or("unknown").to_string();
        let n = counts.get(&status).and_then(Value::as_i64).unwrap_or(0) + 1;
        counts.insert(status, json!(n));
    }
    let recent = ago(7 * 86_400);
    let mut unregistered: Vec<String> = left_out
        .iter()
        .filter(|a| a["last_seen"].as_str().is_some_and(|s| s >= recent.as_str()))
        .filter_map(|a| a["label"].as_str())
        .filter(|l| !human(l))
        .map(str::to_string)
        .collect();
    unregistered.sort();
    Ok(json!({ "agents": agents, "counts": counts, "unregistered": unregistered }))
}

/// `agent_context`, also the `agent_context` action of `coordination_manage`.
pub(crate) async fn agent_context(ctx: ToolCtx, _a: AgentContextArgs) -> UaResult<Value> {
    let identity = verified(&ctx.caller).map(str::to_string);
    let profile = ctx.caller.profile.as_str();
    let org = ctx.caller.org_id.clone();
    // The hub's workspace is the default organization's; another
    // organization's caller gets `null`, never the hub's filesystem path.
    let workspace =
        (org == ua_core::DEFAULT_ORG).then(|| ctx.hub.cfg().workspace_root().to_string_lossy().into_owned());
    let (agents, live) = ctx
        .hub
        .db()
        .write_async(move |tx| {
            reap(tx)?;
            Ok((list_agents(tx, &org)?, live_sessions_compact(tx, &org)?))
        })
        .await?;
    let peers: Vec<Value> = agents
        .into_iter()
        .map(|p| {
            let label = p["label"].as_str().unwrap_or_default();
            let sessions: Vec<&Value> =
                live.iter().filter(|s| s["agent"].as_str() == Some(label)).take(PEER_SESSION_CAP).collect();
            json!({
                "label": p["label"],
                "kind": p["kind"],
                "host": p["host"],
                "status": p["status"],
                "known": p["known"],
                "live_sessions": sessions,
            })
        })
        .collect();
    Ok(json!({
        "identity": identity,
        "profile": profile,
        "workspace": workspace,
        "session_live_minutes": SESSION_LIVE_MINUTES,
        "peers": peers,
        "rules": RULES,
    }))
}

async fn session_start(ctx: ToolCtx, a: SessionStartArgs) -> UaResult<Value> {
    let named = clean(a.agent.as_deref());
    if let (Some(me), Some(n)) = (verified(&ctx.caller), named.as_deref())
        && me != n
    {
        return Err(UaError::denied(
            "identity_mismatch",
            format!(
                "a verified caller registers sessions only under its own label: agent {n:?} is not {me:?}"
            ),
        ));
    }
    let label = acting_label(&ctx.caller, named.as_deref(), "agent")?;
    let kind = a.kind.trim().to_string();
    if kind.is_empty() || kind.len() > 64 {
        return Err(UaError::invalid("kind must be 1-64 characters"));
    }
    let meta = match a.meta {
        None | Some(Value::Null) => json!({}),
        Some(m @ Value::Object(_)) => m,
        Some(_) => return Err(UaError::invalid("meta must be a JSON object")),
    };
    let verified_self = verified(&ctx.caller).is_some();
    let org = ctx.caller.org_id.clone();
    let ext = clean(a.external_session_id.as_deref());
    let (worktree, branch, transcript, host) = (
        clean(a.worktree_path.as_deref()),
        clean(a.branch.as_deref()),
        clean(a.transcript_path.as_deref()),
        clean(a.host.as_deref()),
    );
    let (task_id, include_packet, recall) = (a.task_id, a.include_packet, a.recall_prior_packet);
    let reserved = Reserved::of(ctx.hub.cfg());
    let (mut out, session_id, prior_sid) = ctx
        .hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            require_label_free(tx, &reserved, &org, &label)?;
            // Said before any write: `touch_agent`'s own check compares the
            // label exactly.
            require_unblocked(tx, &org, &label)?;
            reap(tx)?;
            if let Some(tid) = task_id {
                let found = tx
                    .query_row("SELECT 1 FROM tasks WHERE org_id = ?1 AND id = ?2", params![org, tid], |_| Ok(()))
                    .optional()?;
                if found.is_none() {
                    return Err(UaError::not_found(format!("no task with id {tid}")));
                }
            }
            let existing: Option<(String, String)> = match &ext {
                Some(e) => tx
                    .query_row(
                        "SELECT id, status FROM agent_sessions WHERE org_id = ?3 AND agent = ?1 \
                         AND external_session_id = ?2 ORDER BY started_at DESC, id DESC LIMIT 1",
                        params![label, e, org],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?,
                None => None,
            };
            let now = ua_core::time::now();
            let (session_id, created, reopened_from) = match existing {
                Some((id, previous)) => {
                    tx.execute(
                        "UPDATE agent_sessions SET status = 'running', ended_at = NULL, exit_status = NULL, \
                         last_heartbeat_at = ?2, task_id = COALESCE(?3, task_id), \
                         worktree_path = COALESCE(?4, worktree_path), branch = COALESCE(?5, branch), \
                         transcript_path = COALESCE(?6, transcript_path), host = COALESCE(?7, host) \
                         WHERE id = ?1 AND org_id = ?8",
                        params![id, now, task_id, worktree, branch, transcript, host, org],
                    )?;
                    let reopened = (!is_open(&previous)).then_some(previous);
                    (id, false, reopened)
                }
                None => {
                    let host = match host.clone() {
                        Some(h) => Some(h),
                        None => tx
                            .query_row(
                                "SELECT host FROM agents WHERE org_id = ?1 AND label = ?2",
                                [&org, &label],
                                |r| r.get::<_, Option<String>>(0),
                            )
                            .optional()?
                            .flatten(),
                    };
                    let id = ulid::Ulid::generate().to_string();
                    tx.execute(
                        "INSERT INTO agent_sessions (org_id, id, agent, kind, status, started_at, last_heartbeat_at, \
                         task_id, worktree_path, branch, external_session_id, transcript_path, host, meta) \
                         VALUES (?12, ?1, ?2, ?3, 'running', ?4, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                        params![
                            id,
                            label,
                            kind,
                            now,
                            task_id,
                            worktree,
                            branch,
                            ext,
                            transcript,
                            host,
                            meta.to_string(),
                            org
                        ],
                    )?;
                    (id, true, None)
                }
            };
            let touched =
                touch_agent(tx, &reserved, &org, &label, "session_start", None, host.as_deref(), None, verified_self)?;
            if touched == Touched::Blocked {
                return Err(label_blocked(&label));
            }
            if created {
                emit(
                    tx,
                    &org,
                    "agent.session.started",
                    json!({
                        "session_id": session_id, "agent": ledger_text(&org, &label),
                        "kind": ledger_text(&org, &kind), "task_id": task_id,
                        "branch": ledger_label(&org, branch.as_deref()),
                        "external_session_id": ledger_label(&org, ext.as_deref()),
                    }),
                    &label,
                    None,
                )?;
            } else if let Some(previous) = &reopened_from {
                emit(
                    tx,
                    &org,
                    "agent.session.reopened",
                    json!({
                        "session_id": session_id, "agent": ledger_text(&org, &label), "previous_status": previous,
                    }),
                    &label,
                    None,
                )?;
            }
            let row = get_session(tx, &org, &session_id)?.unwrap_or_else(|| json!({}));
            let out = json!({
                "session_id": session_id,
                "agent": label,
                "kind": row["kind"],
                "created": created,
                "reopened": reopened_from.is_some(),
                "status": row["status"],
                "host": row["host"],
                "task_id": row["task_id"],
                "last_seen_at": row["last_seen_at"],
                "live": row["live"],
            });
            let effective_tid = row["task_id"].as_i64().or(task_id);
            let prior_sid: Option<String> = if recall
                && let Some(tid) = effective_tid
            {
                tx.query_row(
                    "SELECT id FROM agent_sessions WHERE org_id = ?3 AND task_id = ?1 AND id != ?2 \
                     ORDER BY started_at DESC, id DESC LIMIT 1",
                    params![tid, session_id, org],
                    |r| r.get(0),
                )
                .optional()?
            } else {
                None
            };
            Ok((out, session_id, prior_sid))
        })
        .await?;

    let effective_task = out["task_id"].as_i64().or(task_id);
    if include_packet {
        match super::sessions_lifecycle::build_packet_for_caller(
            &ctx,
            Some(session_id.clone()),
            effective_task,
        )
        .await
        {
            Ok(pkt) => out["packet"] = pkt,
            Err(e) => {
                out["packet"] = Value::Null;
                out["packet_unavailable"] = json!(e.to_string());
            }
        }
    }
    if recall && effective_task.is_some() {
        out["recalled_from_session_id"] = json!(prior_sid);
        match prior_sid {
            Some(pid) => {
                match super::sessions_lifecycle::build_packet_for_caller(&ctx, Some(pid), effective_task)
                    .await
                {
                    Ok(pkt) => out["recalled_packet"] = pkt,
                    Err(e) => {
                        out["recalled_packet"] = Value::Null;
                        out["packet_unavailable"] = json!(e.to_string());
                    }
                }
            }
            None => {
                out["recalled_packet"] = Value::Null;
            }
        }
    }
    Ok(out)
}

async fn session_end(ctx: ToolCtx, a: SessionEndArgs) -> UaResult<Value> {
    let _ = acting_label(&ctx.caller, None, "agent")?;
    let status = a.status.as_deref().map(str::trim).unwrap_or("completed").to_string();
    if !matches!(status.as_str(), "completed" | "failed" | "abandoned") {
        return Err(UaError::invalid("status must be completed, failed or abandoned"));
    }
    let me = verified(&ctx.caller).map(str::to_string);
    let originator = ctx.caller.label.clone();
    let session_id = a.session_id.trim().to_string();
    let (exit_status, summary) = (clean(a.exit_status.as_deref()), clean(a.summary.as_deref()));
    let org = ctx.caller.org_id.clone();
    let active_handle_hash = crate::approvals::current_verified_session_anchor()
        .as_deref()
        .and_then(ua_store::mcp_handles::parse_handle_anchor)
        .map(str::to_string);
    let clock = ctx.hub.cfg().clock;
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            let row: Option<(String, String, Option<i64>)> = tx
                .query_row(
                    "SELECT agent, status, task_id FROM agent_sessions WHERE org_id = ?1 AND id = ?2",
                    [&org, &session_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((owner, previous, task_id)) = row else {
                return Err(UaError::not_found(format!("no such session: {session_id}")));
            };
            if let Some(me) = &me
                && me != &owner
            {
                return Err(UaError::denied(
                    "not_owner",
                    format!("session {session_id} is owned by {owner:?}; verified caller is {me:?}"),
                ));
            }
            let now = ua_core::time::now();
            tx.execute(
                "UPDATE agent_sessions SET status = ?2, ended_at = ?3, last_heartbeat_at = ?3, \
                 exit_status = COALESCE(?4, exit_status), summary = COALESCE(?5, summary) \
                 WHERE id = ?1 AND org_id = ?6",
                params![session_id, status, now, exit_status, summary, org],
            )?;
            let handle_revoked = if let Some(ref handle_hash) = active_handle_hash {
                ua_store::mcp_handles::revoke_by_hash(tx, &org, handle_hash, &clock.now())?
            } else {
                false
            };
            emit(
                tx,
                &org,
                "agent.session.ended",
                json!({
                    "session_id": session_id, "agent": ledger_text(&org, &owner), "status": status,
                    "previous_status": previous, "exit_status": ledger_label(&org, exit_status.as_deref()),
                    "task_id": task_id,
                }),
                &me.unwrap_or(originator),
                None,
            )?;
            Ok(json!({
                "session_id": session_id,
                "agent": owner,
                "status": status,
                "previous_status": previous,
                "closed": true,
                "context_handle_revoked": handle_revoked,
            }))
        })
        .await
}

fn format_session_list(sessions: Vec<Value>) -> Value {
    let open = sessions.iter().filter(|s| s["status"].as_str().is_some_and(is_open)).count();
    let live = sessions.iter().filter(|s| s["live"] == json!(true)).count();
    let total = sessions.len();
    json!({ "sessions": sessions, "open": open, "live": live, "total": total })
}

async fn session_list(ctx: ToolCtx, a: SessionListArgs) -> UaResult<Value> {
    let status = clean(a.status.as_deref());
    if let Some(s) = &status
        && s != "open"
        && !SESSION_STATUSES.contains(&s.as_str())
    {
        return Err(UaError::invalid(format!(
            "status must be open or one of {}",
            SESSION_STATUSES.join(", ")
        )));
    }
    let agent = clean(a.agent.as_deref());
    let limit = a.limit.unwrap_or(50);
    let live_only = a.live_only;
    let status = if live_only { Some("open".to_string()) } else { status };
    let org = ctx.caller.org_id.clone();

    let (org_r, agent_r, status_r) = (org.clone(), agent.clone(), status.clone());
    if let Some(result) = ctx
        .hub
        .db()
        .read_async(move |c| {
            use ua_store::agent_sessions::{AgentSessionsRead, SqliteAgentSessions};
            let cutoff = ago(SESSION_ABANDON_MINUTES * 60);
            if SqliteAgentSessions::new(c).has_reapable_agent_sessions(&OPEN_STATUSES, &cutoff)? {
                return Ok(None);
            }
            let sessions =
                list_sessions(c, &org_r, agent_r.as_deref(), status_r.as_deref(), limit, live_only)?;
            Ok(Some(format_session_list(sessions)))
        })
        .await?
    {
        return Ok(result);
    }

    ctx.hub
        .db()
        .write_async(move |tx| {
            reap(tx)?;
            let sessions = list_sessions(tx, &org, agent.as_deref(), status.as_deref(), limit, live_only)?;
            Ok(format_session_list(sessions))
        })
        .await
}

/// Drop excluded keys at any depth.
fn strip_excluded(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(k, _)| !LIFECYCLE_EXCLUDED_KEYS.contains(&k.to_ascii_lowercase().as_str()))
                .map(|(k, v)| (k, strip_excluded(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(strip_excluded).collect()),
        other => other,
    }
}

async fn lifecycle_record(ctx: ToolCtx, a: LifecycleArgs) -> UaResult<Value> {
    let kind = a.kind.trim().to_string();
    if !LIFECYCLE_KINDS.contains(&kind.as_str()) {
        return Ok(json!({ "accepted": false, "reason": "unknown_kind" }));
    }
    let tool_name = clean(a.tool.as_deref());
    if tool_name.as_deref().is_some_and(|t| LIFECYCLE_EXCLUDED_TOOLS.contains(&t)) {
        return Ok(json!({ "accepted": false, "reason": "excluded" }));
    }
    let agent = acting_label(&ctx.caller, a.agent.as_deref(), "agent")?;
    let body = strip_excluded(Value::Object(a.payload.unwrap_or_default()));
    if body.to_string().len() > LIFECYCLE_MAX_PAYLOAD_BYTES {
        return Ok(json!({ "accepted": false, "reason": "payload_too_large" }));
    }
    let session_id = clean(a.session_id.as_deref());
    let task_id = a.task_id;
    let key = clean(a.idempotency_key.as_deref())
        .map(|k| format!("lifecycle:{}:{kind}:{k}", session_id.as_deref().unwrap_or("_")));
    // The key is the caller's organization's: another organization's use of
    // the same session id, kind and key is a fresh capture, never a replay.
    let org = ctx.caller.org_id.clone();
    let outcome = ctx
        .hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            if let Some(k) = &key {
                let cached: Option<String> = tx
                    .query_row(
                        "SELECT result_json FROM idempotency_keys \
                         WHERE org_id = ?1 AND key = ?2 AND tool = 'lifecycle_record'",
                        [org.as_str(), k.as_str()],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(text) = cached {
                    let mut out: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({}));
                    out["duplicate"] = json!(true);
                    return Ok(out);
                }
            }
            // A session of another organization is recorded as no session,
            // so an observation never joins another organization's session
            // view; the reply still echoes the id, as for a missing session.
            // Another organization's observation keeps only its kind, its
            // own session id and the task id: no tool name, payload or label
            // reaches the default ledger (ORG-EVENT-DEFAULT).
            let default = org == ua_core::DEFAULT_ORG;
            let foreign_session = match &session_id {
                Some(sid) => tx
                    .query_row(
                        "SELECT 1 FROM agent_sessions WHERE id = ?1 AND org_id != ?2",
                        [sid, &org],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some(),
                None => false,
            };
            let own_session = if foreign_session { None } else { session_id.clone() };
            let recorded_session = if default {
                own_session
            } else {
                match own_session {
                    Some(sid) => tx
                        .query_row(
                            "SELECT id FROM agent_sessions WHERE id = ?1 AND org_id = ?2",
                            [&sid, &org],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()?,
                    None => None,
                }
            };
            let event = ledger::append(
                tx,
                EventInput {
                    channel: lifecycle_channel(&kind),
                    payload: json!({
                        "kind": kind, "session_id": recorded_session, "task_id": task_id,
                        "tool": if default { json!(tool_name) } else { Value::Null },
                        "payload": if default { body } else { Value::Null },
                    }),
                    originator: Some(if default { agent } else { "system".into() }),
                    episode_id: recorded_session.clone(),
                    org_id: ua_core::DEFAULT_ORG.into(),
                    dedupe_key: None,
                    causal_parent_id: None,
                },
            )?
            .ok_or_else(|| UaError::internal("lifecycle event was not appended"))?;
            let out = json!({
                "accepted": true,
                "duplicate": false,
                "kind": kind,
                "session_id": session_id,
                "task_id": task_id,
                "event_id": event.ulid,
            });
            if let Some(k) = &key {
                tx.execute(
                    "INSERT INTO idempotency_keys (org_id, key, tool, result_json, created_at) \
                     VALUES (?1, ?2, 'lifecycle_record', ?3, ?4)",
                    params![org, k, out.to_string(), ua_core::time::now()],
                )?;
            }
            Ok(out)
        })
        .await;
    // Capture is fire-and-forget: a storage failure is reported, not raised.
    Ok(outcome.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "lifecycle_record capture failed");
        json!({ "accepted": false, "reason": "capture_failed" })
    }))
}

/// Longest `doing` line, in characters.
const DOING_MAX: usize = 160;

/// `coordination_manage` `session_status_set` arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionStatusSetArgs {
    /// One of your own open hub sessions. Counts as its heartbeat.
    pub session_id: String,
    /// Task the session works on now.
    pub task_id: Option<i64>,
    /// One line on the current step, at most 160 characters. An empty string
    /// clears it.
    pub doing: Option<String>,
}

/// The caller's own session `id`, refused when it is missing, another
/// agent's, or closed by its agent. One the reaper abandoned counts as open:
/// the call shows it is alive. Writes nothing.
pub(crate) fn require_own_open_session(c: &Connection, org: &str, id: &str, owner: &str) -> UaResult<()> {
    match ua_store::agent_sessions::owner(c, org, id)? {
        Some(s) if s.agent == owner && !closed_by_agent(&s.status, s.exit_status.as_deref()) => Ok(()),
        Some(s) if s.agent == owner => Err(UaError::invalid(format!("session {id:?} has ended"))),
        _ => Err(UaError::invalid(format!("session {id:?} is not a session of {owner:?}"))),
    }
}

/// `coordination_manage` `session_status_set` (`docs/attention.md`): say what
/// one of the caller's own sessions is working on. Changes no claim.
pub(crate) async fn session_status_set(ctx: ToolCtx, a: SessionStatusSetArgs) -> UaResult<Value> {
    let label = acting_label(&ctx.caller, None, "agent")?;
    if a.task_id.is_none() && a.doing.is_none() {
        return Err(UaError::invalid("pass task_id, doing or both"));
    }
    let id = a.session_id.trim().to_string();
    let task_id = a.task_id;
    let line = a.doing.as_deref().map(|d| super::injection::display_text("doing", d, false)).transpose()?;
    let (doing, redacted) = match line.as_deref() {
        Some(d) if d.chars().count() > DOING_MAX => {
            return Err(UaError::invalid(format!("doing must be at most {DOING_MAX} characters")));
        }
        Some(d) => {
            let (text, n) = ua_core::redact::redact_secrets(d);
            (Some(text.to_string()), n)
        }
        None => (None, 0),
    };
    let org = ctx.caller.org_id.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            require_own_open_session(tx, &org, &id, &label)?;
            if let Some(t) = task_id
                && ua_store::task_reads::task_title(tx, &org, t)?.is_none()
            {
                return Err(UaError::not_found(format!("no task with id {t}")));
            }
            touch_session(tx, &org, &id, true)?;
            let change = ua_store::agent_sessions::StatusChange { task_id, doing: doing.as_deref() };
            let changed = ua_store::agent_sessions::set_status(tx, &org, &id, change, "agent", &label)?;
            let row = get_session(tx, &org, &id)?.unwrap_or_else(|| json!({}));
            let mut out = json!({
                "session_id": id,
                "changed": changed,
                "task_id": row["task_id"],
                "task_title": row["task_title"],
                "doing": row["doing"],
                "doing_at": row["doing_at"],
                "activity": row["activity"],
            });
            if redacted > 0 {
                out["redacted"] = json!(redacted);
            }
            Ok(out)
        })
        .await
}

/// Ledger channel for turn-end session-owed reports (`POST /api/inbox/session/owed`).
pub const SESSION_OWED_TURN_CHANNEL: &str = "agent.session.owed.turn";

/// `coordination_manage` `session_owed_check` arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionOwedCheckArgs {
    /// One of your own hub sessions.
    pub session_id: String,
}

/// `coordination_manage` `session_owed_check`: the governed entry point for
/// [`check_session_owed`] (`POST /api/inbox/session/owed` calls it through
/// the registry, so profile, action and policy admission apply under the
/// policy key `coordination_manage:session_owed_check`). A session that is
/// missing or another agent's answers not_found.
pub(crate) async fn session_owed_check(ctx: ToolCtx, a: SessionOwedCheckArgs) -> UaResult<Value> {
    let session_id = a.session_id.trim();
    if session_id.is_empty() {
        return Err(UaError::invalid("session_id is required"));
    }
    match check_session_owed(&ctx.hub, &ctx.caller, session_id).await? {
        Some(report) => serde_json::to_value(report).map_err(|e| UaError::internal(e.to_string())),
        None => Err(UaError::not_found(format!(
            "session '{session_id}' is not a session of '{}'",
            ctx.caller.label
        ))),
    }
}

/// Compute what `caller`'s session `session_id` still owes at a turn end
/// (unanswered `expects_reply` mail, unheld `next_owner` tasks, and `doing`
/// claims with no other action path once the lease expires).
///
/// Returns `Ok(None)` if `session_id` does not exist in `caller.org_id` or
/// belongs to another agent (so probes cannot tell missing sessions from other
/// agents' sessions). Report-only: refuses nothing. When `count > 0`, records
/// one deduplicated `agent.session.owed.turn` ledger event per distinct set of
/// owed items.
pub(crate) async fn check_session_owed(
    hub: &crate::Hub,
    caller: &Caller,
    session_id: &str,
) -> UaResult<Option<ua_store::inbox_owed::SessionOwedReport>> {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;

    if ua_org::authz::ordinary_person(caller) {
        return Ok(None);
    }
    let org = caller.org_id.clone();
    let owner = caller.label.clone();
    let sid = session_id.to_string();
    let human_labels: Vec<String> = ua_org::authz::person_labels(hub.cfg()).map(String::from).collect();
    let now_iso = ua_core::time::now();

    let found = hub
        .db()
        .read_async(move |c| {
            require_org(c, &org)?;
            let Some(session) = ua_store::inbox_owed::load_session(c, &org, &sid)? else {
                return Ok(None);
            };
            if session.agent != owner {
                return Ok(None);
            }
            let report = ua_store::inbox_owed::owed_for_session(c, &session, &now_iso, &human_labels)?;
            Ok(Some((session, report)))
        })
        .await?;

    let Some((session, report)) = found else {
        return Ok(None);
    };

    if report.count > 0 {
        let message_ids: Vec<String> = report.unanswered.iter().map(|m| m.message_id.clone()).collect();
        let task_ids: Vec<i64> = report
            .next_moves
            .iter()
            .chain(&report.claims)
            .map(|t| t.id)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let items = serde_json::to_string(&json!([&message_ids, &task_ids])).unwrap_or_default();
        let digest = hex::encode(Sha256::digest(items.as_bytes()));
        let dedupe_key = format!("session-owed-turn:{}:{}", session.id, &digest[..16]);

        let org = caller.org_id.clone();
        let originator = caller.label.clone();
        let is_default = org == ua_core::DEFAULT_ORG;
        let payload = json!({
            "session_id": session.id,
            "agent": ledger_text(&org, &session.agent),
            "status": session.status,
            "counts": report.counts,
            "count": report.count,
            "other_open_sessions": report.other_open_sessions,
            "message_ids": message_ids,
            "task_ids": if is_default { json!(task_ids) } else { Value::Null },
        });
        let actor = ua_store::ledger::LedgerActor::of(caller);
        ua_store::ledger::scope_actor(actor, async {
            hub.db()
                .write_async(move |tx| {
                    require_org(tx, &org)?;
                    emit(tx, &org, SESSION_OWED_TURN_CHANNEL, payload, &originator, Some(dedupe_key))
                })
                .await
        })
        .await?;
    }

    Ok(Some(report))
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "agent_heartbeat",
            "Declare that an agent is alive now. A verified caller's own label wins over `agent`. Returns {agent, recorded, host_recorded, status, known}.",
            heartbeat,
        )
        .family("agents"),
    );
    r.add(
        tool(
            "agent_list",
            "List agents with liveness derived at read time (online/idle/stale/offline, unknown when never seen), open session and active task counts. Returns {agents, counts, unregistered}.",
            agent_list,
        )
        .family("agents")
        .read_only(),
    );
    r.add(
        tool(
            "agent_context",
            "The verified caller's identity and profile, and each peer with its live sessions (pass a session_id as message_send(to_session=...) to reach that session alone). No tokens are returned.",
            agent_context,
        )
        .family("agents"),
    );
    r.add(
        tool(
            "session_start",
            "Open a session row and return its id. Idempotent on (agent, external_session_id): a repeat returns the same session_id with created=false, refreshes its heartbeat and reopens an ended row, so it doubles as a heartbeat.",
            session_start,
        )
        .family("agents"),
    );
    r.add(
        tool(
            "session_end",
            "Close a session: status completed (default), failed or abandoned. Only the owning agent may close it.",
            session_end,
        )
        .family("agents"),
    );
    r.add(
        tool(
            "session_list",
            "List sessions newest first, joined to their task. status takes a literal status or `open`; each row has `live` (open and seen within the live window); live_only returns only live ones. Stale sessions are reaped to abandoned first.",
            session_list,
        )
        .family("agents"),
    );
    r.add(
        tool(
            "lifecycle_record",
            "Record one sanitized lifecycle observation on agent.lifecycle.<kind> (kind handoff goes to agent.lifecycle.handoff_hook, readable only by its writer and note-reading operators). Unknown kinds, excluded tools and storage failures return {accepted: false, reason}. A repeated idempotency_key returns the first result. Transcripts, prompts and credentials in the payload are dropped.",
            lifecycle_record,
        )
        .family("agents"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// While the policy file cannot be parsed, the reserved set is missing
    /// its role labels, so outside the default organization a label the
    /// organization does not already hold is refused; a held one, and the
    /// default organization, are not. Fake values only.
    #[test]
    fn an_unreadable_policy_file_fails_closed_for_new_labels_outside_the_default_organization() {
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("policy.yaml");
        std::fs::write(&policy, "rules: [ not : yaml : {{\n").unwrap();
        let mut cfg = ua_core::Config::for_home(dir.path().join("home"));
        cfg.policy_file = Some(policy);
        let hub = crate::Hub::in_memory(cfg).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute_batch(
                    "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
                         VALUES ('org-b', 'org-b', 'Org', 'active', '[\"developer\"]', 't0');
                     INSERT INTO agents (org_id, label, created_at, updated_at)
                         VALUES ('org-b', 'held-b-not-real', 't0', 't0');",
                )?;
                Ok(())
            })
            .unwrap();
        let reserved = Reserved::of(hub.cfg());
        assert!(reserved.policy_unreadable());
        hub.db()
            .read(|c| {
                let e = require_label_free(c, &reserved, "org-b", "new-b-not-real").unwrap_err();
                assert_eq!(e.reason_code(), Some("policy_unavailable"), "{e:?}");
                require_label_free(c, &reserved, "org-b", "held-b-not-real").unwrap();
                require_label_free(c, &reserved, "org-b", "HELD-B-NOT-REAL").unwrap();
                require_label_free(c, &reserved, ua_core::DEFAULT_ORG, "new-a-not-real").unwrap();
                Ok(())
            })
            .unwrap();
    }
}
