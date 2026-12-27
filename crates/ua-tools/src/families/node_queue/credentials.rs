//! Session credentials: a short-lived, revocable hub credential for the ACP
//! session a node launches for one claimed item.
//!
//! The node's agent asks for one with `node_session_credential`
//! (`POST /api/node/session_credential`, body `{node, item_id, attempt}`).
//! The value is `uas_` plus 43 base64url characters (32 random bytes). It is
//! returned once and never stored, logged or ledgered: the table keeps its
//! SHA-256 only, and events carry the public `credential_id` (16 hex).
//!
//! Binding comes from rows the hub owns, never from the request: the subject
//! is the item's agent, and the credential is bound to the node, the item
//! and the claim's attempt (and so to the item's task and run). It expires
//! at the claim's lease deadline (`claimed_at + timeout_s + 300`); an idle
//! window of [`IDLE_WINDOW_S`] (never past the expiry) is slid forward by
//! the node's heartbeats for the running item. A second mint for the same
//! item and attempt revokes the first (`superseded`).
//!
//! The HTTP adapter runs [`verify`] on every request; nothing is cached. A
//! verified request runs as the subject under the `acp-session` profile and
//! the grant ([`crate::grant`]): the tools in [`Profile::AcpSession`]'s list
//! that the subject's own profile also exposes, with `task_comment` confined
//! to the item's task.
//!
//! A credential stops working when the item's receipt arrives
//! (`session_end`), the item is cancelled (`cancelled`), its lease lapses
//! (`lease_expired`), its task is closed or deleted (`task_closed`,
//! `task_deleted`, found on the next request), the agent is retired
//! (`agent_retired`), an operator revokes it (`operator`, through
//! `coordination_manage session_credential_revoke`), or its windows lapse
//! (`expired`, `idle_expired`). Turning `session_credentials_enabled` off
//! refuses every outstanding credential at once.
//!
//! Events: `hub.session_credential.minted`, `.revoked` (one per credential)
//! and `.refused` (the failed check, rate-limited per check). `.minted` and
//! `.revoked` carry the credential's `kind`.
//!
//! # Dispatch-run credentials
//!
//! The same table, namespace, verification and grant serve a second kind
//! (`session_credentials.kind = 'dispatch'`, part [`KIND_PART`]): the
//! credential the hub mints itself when it launches a local dispatch harness
//! that sets `pass_agent_token` (`families::dispatch::credential`). It is
//! bound to the run's organization, agent, task, run and fence, expires at
//! the harness's wall-clock deadline plus a short grace, and is verified
//! against the live run on every request ([`verify`]): the run must still be
//! live at the bound fence with no cancellation recorded and an unexpired
//! lease, as well as every check both kinds share (the task open, the agent
//! not retired, revoked or a person, the switch on). A row's kind decides
//! which checks it gets; the shape triggers of [`KIND_PART`] keep a node row
//! from ever carrying a run binding, and a dispatch row a node binding.

use std::collections::{BTreeSet, HashMap};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::{SignedDuration, Timestamp};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::time::{format_ts, parse_ts};
use ua_core::{PrincipalKind, Profile, UaError, UaResult};
use ua_store::{EventInput, SchemaPart, WriteTx, ledger};

use super::{
    LEASE_GRACE_S, check_item_id, device_agent, load_item, load_node, owned_node, require_org, run_gate,
};
use crate::families::plans::ledger_text;
use crate::families::{governance, nodes};
use crate::grant::{GrantBinding, SessionGrant};
use crate::hub::Hub;
use crate::registry::{Registry, ToolCtx, tool};
use ua_org::authz::{Authority, Authz};

pub const SCHEMA: SchemaPart = SchemaPart {
    name: "session_credentials.v1",
    sql: "
CREATE TABLE IF NOT EXISTS session_credentials (
    credential_id TEXT PRIMARY KEY,
    token_sha256 TEXT NOT NULL UNIQUE,
    agent_label TEXT NOT NULL,
    node TEXT NOT NULL,
    item_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    task_id INTEGER,
    run_id TEXT,
    tools_json TEXT NOT NULL,
    issued_by TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    idle_expires_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT,
    revoke_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_session_credentials_item ON session_credentials(item_id, attempt);
CREATE INDEX IF NOT EXISTS idx_session_credentials_node ON session_credentials(node);
CREATE INDEX IF NOT EXISTS idx_session_credentials_agent ON session_credentials(agent_label);
",
};

/// `session_credentials.v2.kind`: the credential's kind, `node` (every
/// existing row) or `dispatch`, and the run fence a dispatch credential is
/// bound to (it reuses `task_id` and `run_id`). A dispatch row carries the
/// empty node binding (`node = ''`, `item_id = ''`, `attempt = 0`); the
/// triggers refuse a row of either kind with the other's binding, a dispatch
/// row whose run is not its organization's run of its task, and any update
/// that changes a row's kind or a dispatch row's binding.
pub const KIND_PART: SchemaPart = SchemaPart {
    name: "session_credentials.v2.kind",
    sql: "
ALTER TABLE session_credentials ADD COLUMN kind TEXT NOT NULL DEFAULT 'node'
    CHECK (kind IN ('node', 'dispatch'));
ALTER TABLE session_credentials ADD COLUMN fence INTEGER;
CREATE INDEX IF NOT EXISTS idx_session_credentials_org_run ON session_credentials(org_id, run_id)
    WHERE kind = 'dispatch';

CREATE TRIGGER IF NOT EXISTS session_credentials_kind_shape BEFORE INSERT ON session_credentials
WHEN NOT (
    (NEW.kind = 'node' AND NEW.node <> '' AND NEW.item_id <> '' AND NEW.attempt >= 1 AND NEW.fence IS NULL)
    OR (NEW.kind = 'dispatch' AND NEW.node = '' AND NEW.item_id = '' AND NEW.attempt = 0
        AND NEW.task_id IS NOT NULL AND NEW.run_id IS NOT NULL AND NEW.fence IS NOT NULL)
)
BEGIN SELECT RAISE(ABORT, 'a session credential is bound to a node item or to a dispatch run'); END;

CREATE TRIGGER IF NOT EXISTS session_credentials_dispatch_run BEFORE INSERT ON session_credentials
WHEN NEW.kind = 'dispatch' AND NOT EXISTS (
    SELECT 1 FROM dispatch_runs r
    WHERE r.run_id = NEW.run_id AND r.org_id = NEW.org_id AND r.task_id = NEW.task_id
)
BEGIN SELECT RAISE(ABORT, 'a dispatch credential names a run of its own organization and task'); END;

CREATE TRIGGER IF NOT EXISTS session_credentials_kind_fixed
BEFORE UPDATE OF kind, node, item_id, attempt, task_id, run_id, fence ON session_credentials
WHEN NEW.kind IS NOT OLD.kind
    OR (OLD.kind = 'dispatch' AND (NEW.node IS NOT OLD.node OR NEW.item_id IS NOT OLD.item_id
        OR NEW.attempt IS NOT OLD.attempt OR NEW.task_id IS NOT OLD.task_id OR NEW.run_id IS NOT OLD.run_id
        OR NEW.fence IS NOT OLD.fence))
    OR (OLD.kind = 'node' AND (NEW.node = '' OR NEW.item_id = '' OR NEW.fence IS NOT NULL))
BEGIN SELECT RAISE(ABORT, 'a session credential keeps its kind and its binding'); END;
",
};

/// Every session credential starts with this.
pub const PREFIX: &str = "uas_";
/// The node feature a node advertises when it can use a session credential;
/// the hub lists it in `hub_features` too.
pub const FEATURE: &str = "acp_session_mcp";
/// The MCP server name a node gives the harness for the hub.
pub const MCP_SERVER_NAME: &str = "unified-agent";
/// Sliding idle window, renewed by the node's heartbeats for the item.
pub const IDLE_WINDOW_S: i64 = 600;

pub const CHANNEL_MINTED: &str = "hub.session_credential.minted";
pub const CHANNEL_REVOKED: &str = "hub.session_credential.revoked";
pub const CHANNEL_REFUSED: &str = "hub.session_credential.refused";

/// A refused-check event is written at most this often per (subject, check).
const REFUSED_LOG_INTERVAL: Duration = Duration::from_secs(60);
/// `last_used_at` is written at most this often per credential.
const LAST_USED_RESOLUTION_S: i64 = 30;
const VALUE_TAIL: usize = 43;

const PUBLIC_COLUMNS: &str = "credential_id, agent_label, node, item_id, attempt, task_id, run_id, tools_json, \
    issued_by, issued_at, idle_expires_at, expires_at, last_used_at, revoked_at, revoke_reason, kind, fence";

/// The SHA-256 (hex) a credential value is stored as.
pub(crate) fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Whether a bearer value is in the session-credential namespace. Routing is
/// by prefix alone, so a malformed `uas_` value never reaches another check.
pub fn is_session_token(token: &str) -> bool {
    token.starts_with(PREFIX)
}

pub(crate) fn well_formed(token: &str) -> bool {
    token.strip_prefix(PREFIX).is_some_and(|t| {
        t.len() == VALUE_TAIL && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn valid_credential_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn plus(t: Timestamp, secs: i64) -> Timestamp {
    t.checked_add(SignedDuration::from_secs(secs)).unwrap_or(Timestamp::MAX)
}

/// A label refused a session credential in organization `org`: revoked or
/// reserved for human credentials. A failed lookup refuses the subject.
pub(crate) fn label_refused(hub: &Hub, c: &Connection, org: &str, label: &str) -> bool {
    hub.cfg().revoked_agents.iter().any(|r| r.eq_ignore_ascii_case(label))
        || ua_org::people::reserved_agent_subject(c, hub.cfg(), org, label).unwrap_or(true)
}

/// Pure in-memory ceiling calculation against a preloaded `catalog`.
fn ceiling_with_catalog(
    cfg: &ua_core::Config,
    catalog: &ua_core::ProfileCatalog,
    org: &str,
    label: &str,
) -> BTreeSet<String> {
    let own = crate::sessions::default_profile_with_catalog(cfg, catalog, org, label);
    let own_res = catalog.resolve_for_org(org, &own);
    let acp_res = catalog.resolve_for_org(org, &Profile::AcpSession);
    crate::builtin_registry_shared()
        .all()
        .map(|t| t.name)
        .filter(|t| acp_res.is_some_and(|a| a.allows_tool(t)) && own_res.is_some_and(|o| o.allows_tool(t)))
        .map(str::to_string)
        .collect()
}

/// [`ceiling`] using an already-open SQLite connection `conn` (never opens a
/// nested DB connection inside a write transaction).
pub(crate) fn ceiling_on_conn(
    conn: &Connection,
    hub: &Hub,
    org: &str,
    label: &str,
) -> UaResult<BTreeSet<String>> {
    let catalog = hub.org_profile_catalog_on_conn(conn, org)?;
    Ok(ceiling_with_catalog(hub.cfg(), &catalog, org, label))
}

/// [`run_ceiling`] using an already-open SQLite connection `conn` (never opens
/// a nested DB connection inside a write transaction).
pub(crate) fn run_ceiling_on_conn(
    conn: &Connection,
    hub: &Hub,
    org: &str,
    label: &str,
) -> UaResult<BTreeSet<String>> {
    let catalog = hub.org_profile_catalog_on_conn(conn, org)?;
    let mut tools = ceiling_with_catalog(hub.cfg(), &catalog, org, label);
    if let Some(own) =
        crate::sessions::effective_resolved_profile_with_catalog(hub.cfg(), &catalog, org, label)
    {
        tools.extend(
            crate::grant::DISPATCH_RUN_TOOLS.iter().filter(|t| own.allows_tool(t)).map(|t| t.to_string()),
        );
    }
    Ok(tools)
}

/// The `acp-session` list, narrowed by `label`'s own default profile in its
/// organization `org`: a credential never reaches a tool its subject could
/// not. Fails closed to empty on a DB error.
pub(crate) fn ceiling(hub: &Hub, org: &str, label: &str) -> BTreeSet<String> {
    let Ok(catalog) = hub.org_profile_catalog(org) else {
        return BTreeSet::new();
    };
    ceiling_with_catalog(hub.cfg(), &catalog, org, label)
}

/// The ceiling of a dispatch-run credential: [`ceiling`], plus the run's own
/// report ([`crate::grant::DISPATCH_RUN_TOOLS`]) when the agent's effective
/// profile ([`crate::sessions::effective_resolved_profile`]) allows it.
pub(crate) fn run_ceiling(hub: &Hub, org: &str, label: &str) -> BTreeSet<String> {
    let Ok(catalog) = hub.org_profile_catalog(org) else {
        return BTreeSet::new();
    };
    let mut tools = ceiling_with_catalog(hub.cfg(), &catalog, org, label);
    if let Some(own) =
        crate::sessions::effective_resolved_profile_with_catalog(hub.cfg(), &catalog, org, label)
    {
        tools.extend(
            crate::grant::DISPATCH_RUN_TOOLS.iter().filter(|t| own.allows_tool(t)).map(|t| t.to_string()),
        );
    }
    tools
}

// --- revocation -----------------------------------------------------------------

/// Revoke every active credential matching `clause` (one of this module's
/// constant clauses) in the caller's transaction, in organization `org` when
/// one is given (else in each credential's own organization: a lapse found
/// by [`verify`]), with one `.revoked` event each, in the credential's
/// organization (another organization's names no actor). Returns the ids.
fn revoke_where(
    tx: &mut WriteTx<'_>,
    org: Option<&str>,
    clause: &str,
    p: &[&dyn rusqlite::ToSql],
    reason: &str,
    actor: Option<&str>,
) -> UaResult<Vec<String>> {
    let rows: Vec<(String, String, String)> = {
        let mut stmt = tx.prepare(&format!(
            "SELECT credential_id, org_id, kind FROM session_credentials WHERE revoked_at IS NULL AND ({clause}) \
             ORDER BY issued_at"
        ))?;
        stmt.query_map(p, |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?
    };
    let ts = ua_core::time::now();
    let mut ids = Vec::new();
    for (id, row_org, kind) in rows {
        if org.is_some_and(|o| o != row_org) {
            continue;
        }
        tx.execute(
            "UPDATE session_credentials SET revoked_at = ?2, revoke_reason = ?3 \
             WHERE credential_id = ?1 AND org_id = ?4 AND revoked_at IS NULL",
            params![id, ts, reason, row_org],
        )?;
        crate::families::agents::emit(
            tx,
            &row_org,
            CHANNEL_REVOKED,
            json!({ "credential_id": id, "kind": kind, "reason": reason }),
            actor.unwrap_or("system"),
            None,
        )?;
        ids.push(id);
    }
    Ok(ids)
}

/// Revoke the credentials of item `item_id` of organization `org` (receipt,
/// cancel, lease expiry).
pub(crate) fn revoke_for_item(
    tx: &mut WriteTx<'_>,
    org: &str,
    item_id: &str,
    reason: &str,
    actor: &str,
) -> UaResult<Vec<String>> {
    revoke_where(tx, Some(org), "kind = 'node' AND item_id = ?1", &[&item_id], reason, Some(actor))
}

/// Revoke the credentials running as `agent`, an agent of organization
/// `org` whose id is `agent_id` (agent retirement and forget). A credential
/// bound to the id is revoked whatever label it recorded; one bound to
/// another agent's id is not, even under this label; the label reaches only
/// credentials whose id is `NULL` (slice I7b).
pub(crate) fn revoke_for_agent(
    tx: &mut WriteTx<'_>,
    org: &str,
    agent: &str,
    agent_id: Option<&str>,
    reason: &str,
    actor: &str,
) -> UaResult<Vec<String>> {
    revoke_where(
        tx,
        Some(org),
        "agent_id = ?2 OR (agent_id IS NULL AND agent_label = ?1 COLLATE NOCASE)",
        &[&agent, &agent_id],
        reason,
        Some(actor),
    )
}

/// Slide the idle window of `item_id`'s live credentials (in organization
/// `org`, the item's) forward, in the heartbeat's transaction. Never past
/// the expiry, never reviving a lapsed window.
pub(crate) fn slide_idle(tx: &mut WriteTx<'_>, org: &str, item_id: &str, node: &str) -> UaResult<()> {
    let now = Timestamp::now();
    let rows: Vec<(String, String, String)> = {
        let mut stmt = tx.prepare(
            "SELECT credential_id, idle_expires_at, expires_at FROM session_credentials \
             WHERE org_id = ?3 AND item_id = ?1 AND node = ?2 AND revoked_at IS NULL",
        )?;
        stmt.query_map(params![item_id, node, org], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?
    };
    for (id, idle, cap) in rows {
        let (Some(idle), Some(cap)) = (parse_ts(&idle), parse_ts(&cap)) else { continue };
        if idle <= now {
            continue;
        }
        let renewed = plus(now, IDLE_WINDOW_S).min(cap);
        if renewed > idle {
            tx.execute(
                "UPDATE session_credentials SET idle_expires_at = ?2 \
                 WHERE credential_id = ?1 AND org_id = ?3 AND revoked_at IS NULL",
                params![id, format_ts(renewed), org],
            )?;
        }
    }
    Ok(())
}

// --- refusal events -------------------------------------------------------------

/// At most this many `.refused` events per check per interval, across
/// subjects: a spray of random values cannot flood the ledger.
const REFUSED_PER_CHECK_CAP: usize = 32;
/// The rate-limit map is pruned of expired entries past this size.
const REFUSED_MAP_PRUNE: usize = 1024;

static REFUSED_LAST: LazyLock<Mutex<HashMap<(String, String), Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Whether a `.refused` event for (`check`, `subject`) is due: at most one
/// per pair per interval, and at most [`REFUSED_PER_CHECK_CAP`] per check.
fn refusal_due(check: &str, subject: &str) -> bool {
    let mut last = REFUSED_LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.len() > REFUSED_MAP_PRUNE {
        last.retain(|_, t| t.elapsed() < REFUSED_LOG_INTERVAL);
    }
    let key = (check.to_string(), subject.to_string());
    if last.get(&key).is_some_and(|t| t.elapsed() < REFUSED_LOG_INTERVAL) {
        return false;
    }
    let recent = last.iter().filter(|((c, _), t)| c == check && t.elapsed() < REFUSED_LOG_INTERVAL).count();
    if recent >= REFUSED_PER_CHECK_CAP {
        return false;
    }
    last.insert(key, Instant::now());
    true
}

/// What a refusal is rate-limited by: the credential when one was found,
/// else a short prefix of the presented value's SHA-256 (never the value).
fn refusal_subject(credential_id: Option<&str>, token: Option<&str>) -> String {
    match (credential_id, token) {
        (Some(id), _) => format!("cred:{id}"),
        (None, Some(t)) => format!("sha:{}", &digest(t)[..16]),
        (None, None) => "-".into(),
    }
}

/// A rate-limited `.refused` event naming the failed check, never a value.
/// Limited per (credential or presented value, check), so repeated replays
/// of different credentials are each ledgered.
fn record_refused(hub: &Hub, check: &str, credential_id: Option<&str>, subject: &str) {
    if !refusal_due(check, subject) {
        return;
    }
    let mut payload = json!({ "check": check });
    if let Some(id) = credential_id {
        payload["credential_id"] = json!(id);
    }
    let res = hub.db().write(move |tx| {
        ledger::append(tx, EventInput::new(ua_core::DEFAULT_ORG, CHANNEL_REFUSED, payload))?;
        Ok(())
    });
    if let Err(e) = res {
        tracing::warn!(error = %e, "session credential refusal was not recorded");
    }
}

// --- mint -----------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MintArgs {
    /// Your node's name.
    pub node: String,
    /// The claimed ACP item the session runs (`nd-` + 16 hex).
    pub item_id: String,
    /// The claim's attempt, as `node_claim` returned it.
    pub attempt: Value,
}

fn refuse(code: &str, msg: impl Into<String>) -> UaError {
    UaError::denied(code, msg)
}

fn conflict(code: &str, msg: impl Into<String>) -> UaError {
    UaError::conflict_code(code, msg)
}

/// Mint a credential for the node token of organization `org`.
///
/// The credential is the item's organization's (`session_credentials.org_id`,
/// the node token's organization, which is the node's and the item's), and
/// the HTTP adapter runs its requests as a caller of that organization
/// ([`Verified::org`]).
fn mint_tx(
    tx: &mut WriteTx<'_>,
    hub: &Hub,
    org: &str,
    agent: &str,
    node: &str,
    item_id: &str,
    attempt: i64,
) -> UaResult<Value> {
    require_org(tx, org)?;
    // Ownership: another label's node, or a retired node, is a binding failure.
    let row = owned_node(tx, org, node, agent).map_err(|e| match e {
        UaError::NotFound(m) => conflict("node_binding", m),
        UaError::Denied { reason, .. } => refuse("node_binding", reason),
        other => other,
    })?;
    let node = row.node.clone();
    if !row.has_feature(FEATURE) {
        return Err(conflict("node_feature_missing", format!("node {node:?} did not advertise {FEATURE}")));
    }
    let Some(item) = load_item(tx, org, item_id)?.filter(|i| i.node == node) else {
        return Err(conflict("item_not_found", format!("item {item_id} is not queued for node {node:?}")));
    };
    if !item.is_acp() {
        return Err(conflict("not_acp", "session credentials are issued for ACP items only"));
    }
    if item.status != "claimed" {
        return Err(conflict("item_not_claimed", format!("item {item_id} is {}, not claimed", item.status)));
    }
    if item.attempts != attempt {
        return Err(conflict("stale_attempt", format!("attempt {attempt} is not the item's current claim")));
    }
    let now = Timestamp::now();
    let lease = item.lease_expires_at.as_deref().and_then(parse_ts);
    let claimed = item.claimed_at.as_deref().and_then(parse_ts);
    let (Some(lease), Some(claimed)) = (lease, claimed) else {
        return Err(conflict("lease_expired", "the item's lease has expired"));
    };
    if lease <= now {
        return Err(conflict("lease_expired", "the item's lease has expired"));
    }
    if item.cancel_requested || run_gate(tx, &item)?.is_some() {
        return Err(conflict("cancel_requested", "the item is being cancelled"));
    }
    // The claim's lease deadline; heartbeats never move it.
    let expires = plus(claimed, item.timeout_s + LEASE_GRACE_S);
    if expires <= now {
        return Err(conflict("lease_expired", "the item's lease has expired"));
    }
    let subject = item.agent.clone();
    // The session runs as the item's agent, which must be the node's owner:
    // verify() would refuse any other subject on every request (node_stale).
    if subject != row.agent {
        return Err(refuse(
            "node_binding",
            format!(
                "item {item_id} runs as {subject:?}, not as node {node:?}'s agent; no credential is minted"
            ),
        ));
    }
    if governance::is_retired(tx, &subject)? {
        return Err(refuse(
            "agent_retired",
            format!("agent {subject:?} is retired; no session credential is minted for it"),
        ));
    }
    if hub.cfg().revoked_agents.iter().any(|r| r.eq_ignore_ascii_case(&subject)) {
        return Err(refuse("label_refused", "the session's agent label is revoked"));
    }
    if ua_org::people::reserved_agent_subject(tx, hub.cfg(), org, &subject)? {
        return Err(refuse("human_subject", "a session credential is never minted for a person"));
    }
    crate::families::agents::require_unblocked(tx, org, &subject)?;
    // The item's task is the item's organization's (`insert_item`, and the
    // `node_dispatch_org_parent` trigger).
    if let Some(task_id) = item.task_id {
        let status: Option<String> = tx
            .query_row(
                "SELECT status FROM tasks WHERE org_id = ?1 AND id = ?2",
                rusqlite::params![org, task_id],
                |r| r.get(0),
            )
            .optional()?;
        if status.as_deref().is_none_or(|s| matches!(s, "done" | "cancelled")) {
            return Err(conflict("task_closed", "the item's task is closed or missing"));
        }
    }
    let tools: Vec<String> = ceiling_on_conn(tx, hub, org, &subject)?.into_iter().collect();
    let idle = plus(now, IDLE_WINDOW_S).min(expires);

    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    let value = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(raw));
    let mut idb = [0u8; 8];
    rand::rng().fill_bytes(&mut idb);
    let credential_id = hex::encode(idb);
    if !well_formed(&value) {
        return Err(UaError::internal("credential generation failed"));
    }

    // At most one active credential per (item, attempt).
    let superseded = revoke_where(
        tx,
        Some(org),
        "kind = 'node' AND item_id = ?1 AND attempt = ?2",
        &[&item_id, &attempt],
        "superseded",
        Some(agent),
    )?;
    let issued = ua_core::time::now();
    tx.execute(
        "INSERT INTO session_credentials (org_id, credential_id, token_sha256, agent_label, node, item_id, attempt, \
         task_id, run_id, tools_json, issued_by, issued_at, idle_expires_at, expires_at) \
         VALUES (?14, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            credential_id,
            digest(&value),
            subject,
            node,
            item_id,
            attempt,
            item.task_id,
            item.run_id,
            json!(tools).to_string(),
            agent,
            issued,
            format_ts(idle),
            format_ts(expires),
            org,
        ],
    )?;
    crate::families::agents::emit(
        tx,
        org,
        CHANNEL_MINTED,
        json!({
            "credential_id": credential_id,
            "kind": "node",
            "item_id": item_id,
            "attempt": attempt,
            "node": ledger_text(org, &node),
            "task_id": item.task_id,
            "run_id": item.run_id,
            "agent_label": ledger_text(org, &subject),
            "tools": tools,
            "idle_expires_at": format_ts(idle),
            "expires_at": format_ts(expires),
            "superseded": superseded,
        }),
        agent,
        None,
    )?;
    Ok(json!({
        "credential": value,
        "credential_id": credential_id,
        "expires_at": format_ts(expires),
        "idle_expires_at": format_ts(idle),
        "tools": tools,
        "mcp_server_name": MCP_SERVER_NAME,
    }))
}

async fn node_session_credential(ctx: ToolCtx, a: MintArgs) -> UaResult<Value> {
    if !ctx.hub.cfg().session_credentials_enabled {
        return Err(refuse(
            "disabled",
            "session credentials are off on this hub (session_credentials_enabled)",
        ));
    }
    // A session credential never mints another one.
    if crate::grant::current().is_some() {
        return Err(refuse("node_binding", "a session credential cannot mint credentials"));
    }
    let agent = device_agent(&ctx.caller)?;
    let node = nodes::validate_node_name(&a.node)?;
    let item_id = check_item_id(&a.item_id)?;
    let attempt = match &a.attempt {
        Value::Number(n) if n.as_i64().is_some_and(|v| v >= 1) => n.as_i64().unwrap_or(0),
        _ => return Err(UaError::invalid("attempt must be a positive integer")),
    };
    let hub = ctx.hub.clone();
    let subject = format!("item:{item_id}");
    let org = ctx.caller.org_id.clone();
    let out =
        ctx.hub.db().write_async(move |tx| mint_tx(tx, &hub, &org, &agent, &node, &item_id, attempt)).await;
    if let Err(e) = &out
        && let Some(code) = e.reason_code()
    {
        let (hub, check) = (ctx.hub.clone(), format!("mint:{code}"));
        let _ = tokio::task::spawn_blocking(move || record_refused(&hub, &check, None, &subject)).await;
    }
    out
}

// --- per-request verification ---------------------------------------------------

/// A credential the hub let in: who it runs as, in which organization (the
/// credential's, so its item's and node's, or its run's), and its grant.
#[derive(Debug, Clone)]
pub struct Verified {
    /// The label the request runs as: for a credential bound to an agent
    /// id, the label that agent holds now.
    pub subject: String,
    pub org: String,
    pub grant: SessionGrant,
    /// The principal the credential row is bound to (slice I7a, condition
    /// D1 of `docs/identity-migration.md`): `('agent', agent_id)` when the
    /// row names an agent id, else `('node', node_id)` when it names a node
    /// id, else `None` (a legacy row whose ids are still `NULL`).
    pub principal: Option<(PrincipalKind, String)>,
}

/// Why a presented credential was refused: a short check name, never secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub check: &'static str,
}

/// What the read half of [`verify`] decided.
enum Decision {
    Refuse(&'static str, Option<String>),
    Lapse(&'static str, String),
    Admit { row: CredRow, touch: bool },
}

struct CredRow {
    credential_id: String,
    org: String,
    agent_label: String,
    principal: Option<(PrincipalKind, String)>,
    binding: GrantBinding,
    task_id: Option<i64>,
    tools: Vec<String>,
}

/// The kind-specific columns of a credential row: a node row's item binding
/// or a dispatch row's run binding (`kind`, `node`, `item_id`, `attempt`,
/// `run_id`, `fence`).
type KindCols = (String, String, String, i64, Option<String>, Option<i64>);

fn decide(c: &Connection, hub: &Hub, token: &str, now: Timestamp) -> UaResult<Decision> {
    type Raw = (
        String,
        String,
        String,
        Option<i64>,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        (Option<String>, Option<String>),
        KindCols,
    );
    let raw: Option<Raw> = c
        .query_row(
            "SELECT credential_id, agent_label, node, item_id, attempt, task_id, tools_json, idle_expires_at, \
             expires_at, last_used_at, revoked_at, org_id, agent_id, node_id, kind, run_id, fence \
             FROM session_credentials WHERE token_sha256 = ?1",
            [digest(token)],
            |r| {
                Ok((
                    r.get(11)?,
                    r.get(0)?,
                    r.get(1)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    (r.get(12)?, r.get(13)?),
                    (r.get(14)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(15)?, r.get(16)?),
                ))
            },
        )
        .optional()?;
    let Some((org, id, agent, task_id, tools, idle, expires, last_used, revoked, ids, kind_cols)) = raw
    else {
        return Ok(Decision::Refuse("unknown_or_revoked", None));
    };
    if revoked.is_some() {
        return Ok(Decision::Refuse("unknown_or_revoked", Some(id)));
    }
    if parse_ts(&expires).is_none_or(|e| now >= e) {
        return Ok(Decision::Lapse("expired", id));
    }
    if parse_ts(&idle).is_none_or(|i| now >= i) {
        return Ok(Decision::Lapse("idle_expired", id));
    }
    // Everything is read in the credential's own organization: its item or
    // run, its task and its node are that organization's
    // (`session_credentials_org_parent`, `session_credentials_dispatch_run`).
    let org = org.as_str();
    // The row's kind decides which binding it is checked against; a row of
    // one kind never takes the other's path (`KIND_PART`'s triggers keep the
    // binding columns to the kind).
    let (kind, node, item_id, attempt, run_id, fence) = kind_cols;
    let binding = match (kind.as_str(), run_id, fence) {
        ("node", _, None) => {
            let item = load_item(c, org, &item_id)?;
            let Some(item) =
                item.filter(|i| i.status == "claimed" && i.node == node && i.attempts == attempt)
            else {
                return Ok(Decision::Refuse("item_not_live", Some(id)));
            };
            if item.cancel_requested || run_gate(c, &item)?.is_some() {
                return Ok(Decision::Refuse("cancel_requested", Some(id)));
            }
            GrantBinding::NodeItem { item_id }
        }
        ("dispatch", Some(run_id), Some(fence)) => {
            if let Some(check) =
                dispatch_run_refusal(c, org, &run_id, fence, task_id, &agent, ids.0.as_deref(), now)?
            {
                return Ok(match check {
                    RunCheck::Lapse(reason) => Decision::Lapse(reason, id),
                    RunCheck::Refuse(check) => Decision::Refuse(check, Some(id)),
                });
            }
            GrantBinding::DispatchRun { run_id, fence }
        }
        _ => return Ok(Decision::Refuse("unknown_or_revoked", Some(id))),
    };
    // The bound task, read live: closed by any path, it ends access.
    if let Some(t) = task_id {
        let status: Option<String> = c
            .query_row(
                "SELECT status FROM tasks WHERE org_id = ?1 AND id = ?2",
                rusqlite::params![org, t],
                |r| r.get(0),
            )
            .optional()?;
        match status.as_deref() {
            None => return Ok(Decision::Lapse("task_deleted", id)),
            Some("done" | "cancelled") => return Ok(Decision::Lapse("task_closed", id)),
            _ => {}
        }
    }
    // A node credential's node must still be the credential's agent's: by
    // the node's owner id when it records one, against the credential's own
    // agent id (or, for a row with none, the id of the label's holder), so a
    // rename by SQL keeps the node and another agent's node never passes
    // (slice I7c). A dispatch credential names no node.
    if matches!(binding, GrantBinding::NodeItem { .. }) {
        let node_row = load_node(c, org, &node)?;
        let agent_id = match &ids.0 {
            Some(agent_id) => Some(agent_id.clone()),
            None => crate::families::agents::holder_id(c, org, &agent)?,
        };
        if node_row.as_ref().is_none_or(|n| {
            !crate::families::agents::names_agent(
                &n.agent,
                n.agent_id.as_deref(),
                &agent,
                agent_id.as_deref(),
            ) || n.retired
                || !n.liveness().live
        }) {
            return Ok(Decision::Refuse("node_stale", Some(id)));
        }
    }
    let reserved = crate::families::agents::Reserved::of(hub.cfg());
    // Defence in depth, as for a managed token: the credential's
    // organization must be the one holding its subject's label (a
    // configuration-reserved label is the default organization's). The
    // `_org_parent` triggers keep a credential in its item's organization,
    // but nothing there ties the item's agent label to that organization.
    if crate::families::agents::label_org(c, &reserved, &agent)?.is_some_and(|held| held != org) {
        return Ok(Decision::Refuse("org_mismatch", Some(id)));
    }
    // Slice I7a: a row bound to an agent id runs as the agent that id names,
    // under the label it holds now. The node check above is by id (slice
    // I7c); the item, run and task checks are keyed by the item, run and task
    // the credential names, not a label. A renamed agent keeps its
    // credential, and retirement/revocation apply to the name it holds now —
    // never to the stale recorded `agent_label` (which another agent in the
    // same organization may later reuse and retire).
    let (agent_id, node_id) = ids;
    let (agent, principal) = match (agent_id, node_id) {
        (Some(agent_id), _) => {
            let Some(now_held) = ua_store::principal_ids::agent_by_id(c, &agent_id)? else {
                return Ok(Decision::Lapse("agent_forgotten", id));
            };
            if now_held.org_id != org {
                return Ok(Decision::Refuse("org_mismatch", Some(id)));
            }
            if ua_store::principal_ids::agent_retired_by_id(c, &agent_id)?
                || governance::is_retired(c, &now_held.label)?
            {
                return Ok(Decision::Lapse("agent_retired", id));
            }
            let current = now_held.label;
            if label_refused(hub, c, org, &current) {
                return Ok(Decision::Refuse("label_revoked", Some(id)));
            }
            if crate::families::agents::label_org(c, &reserved, &current)?.is_some_and(|held| held != org) {
                return Ok(Decision::Refuse("org_mismatch", Some(id)));
            }
            (current, Some((PrincipalKind::Agent, agent_id)))
        }
        (None, node_id) => {
            if governance::is_retired(c, &agent)? {
                return Ok(Decision::Lapse("agent_retired", id));
            }
            if label_refused(hub, c, org, &agent) {
                return Ok(Decision::Refuse("label_revoked", Some(id)));
            }
            (agent, node_id.map(|nid| (PrincipalKind::Node, nid)))
        }
    };
    let touch =
        last_used.as_deref().and_then(parse_ts).is_none_or(|t| (now - t).as_secs() >= LAST_USED_RESOLUTION_S);
    let tools: Vec<String> = serde_json::from_str::<Vec<String>>(&tools).unwrap_or_default();
    Ok(Decision::Admit {
        row: CredRow {
            credential_id: id,
            org: org.to_string(),
            agent_label: agent,
            principal,
            binding,
            task_id,
            tools,
        },
        touch,
    })
}

/// A failed dispatch-run check: written as a revocation (`Lapse`) when the
/// run has moved on for good, else only refused.
enum RunCheck {
    Lapse(&'static str),
    Refuse(&'static str),
}

/// The run checks of a dispatch credential bound to run `run_id` at `fence`
/// (task `task_id`, agent `agent` / `agent_id`) in organization `org`, read
/// live: `None` when the run still admits it.
///
/// - the run is gone (its task deleted), ended, handed back, or not live:
///   `run_not_live`;
/// - a resume moved it to another fence: `fence_changed`;
/// - a cancellation is recorded on it: `cancel_requested`;
/// - its lease lapsed (no supervisor renewed it, as after a hub crash):
///   `run_lease_lapsed`;
/// - the hub process recorded as its supervisor is proven gone (a crash; the
///   startup sweep only reaches a run once its lease lapses):
///   `supervisor_gone`;
/// - it names another task or agent than the credential: `run_binding`
///   (refused; a run's task and agent never change).
#[allow(clippy::too_many_arguments)]
fn dispatch_run_refusal(
    c: &Connection,
    org: &str,
    run_id: &str,
    fence: i64,
    task_id: Option<i64>,
    agent: &str,
    agent_id: Option<&str>,
    now: Timestamp,
) -> UaResult<Option<RunCheck>> {
    use crate::families::dispatch::{load_run, states};
    let Some(run) = load_run(c, org, run_id)? else {
        return Ok(Some(RunCheck::Lapse("run_not_live")));
    };
    if Some(run.task_id) != task_id
        || !crate::families::agents::names_agent(&run.agent_label, run.agent_id.as_deref(), agent, agent_id)
    {
        return Ok(Some(RunCheck::Refuse("run_binding")));
    }
    if run.fence != fence {
        return Ok(Some(RunCheck::Lapse("fence_changed")));
    }
    if !states::is_live(&run.state) {
        return Ok(Some(RunCheck::Lapse("run_not_live")));
    }
    if run.termination_outcome.is_some() {
        return Ok(Some(RunCheck::Lapse("cancel_requested")));
    }
    if run.lease_expires_at.as_deref().and_then(parse_ts).is_none_or(|l| l <= now) {
        return Ok(Some(RunCheck::Lapse("run_lease_lapsed")));
    }
    // A run whose recorded supervisor is proven gone (a crashed hub) is not
    // live, whatever its row says until the reaper reaches it.
    if let (Some(pid), Some(start)) = (run.supervisor_pid, run.supervisor_start_time)
        && crate::families::dispatch::executor::supervisor_gone(pid, start)
    {
        return Ok(Some(RunCheck::Lapse("supervisor_gone")));
    }
    Ok(None)
}

/// Run every per-request check on a presented `uas_` value and return its
/// subject and grant, or the failed check. Reads the database on every call;
/// a lapsed window or a closed task is written as a revocation.
pub fn verify(hub: &Hub, token: &str) -> Result<Verified, Refused> {
    let refused = |check: &'static str, id: Option<&str>| {
        record_refused(hub, check, id, &refusal_subject(id, Some(token)));
        Err(Refused { check })
    };
    if !hub.cfg().session_credentials_enabled {
        return refused("flag_off", None);
    }
    if !well_formed(token) {
        return refused("unknown", None);
    }
    let now = Timestamp::now();
    let decision = match hub.db().read(|c| decide(c, hub, token, now)) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "session credential check failed");
            return Err(Refused { check: "internal" });
        }
    };
    match decision {
        Decision::Refuse(check, id) => refused(check, id.as_deref()),
        Decision::Lapse(reason, id) => {
            let cid = id.clone();
            let res = hub.db().write(move |tx| {
                revoke_where(tx, None, "credential_id = ?1", &[&cid], reason, None)?;
                Ok(())
            });
            if let Err(e) = res {
                tracing::warn!(error = %e, "a lapsed session credential was not revoked");
            }
            refused(reason, Some(&id))
        }
        Decision::Admit { row, touch } => {
            if touch {
                let (id, org) = (row.credential_id.clone(), row.org.clone());
                let ts = format_ts(now);
                let _ = hub.db().write(move |tx| {
                    tx.execute(
                        "UPDATE session_credentials SET last_used_at = ?2 WHERE credential_id = ?1 AND org_id = ?3",
                        params![id, ts, org],
                    )?;
                    Ok(())
                });
            }
            let ceiling = match row.binding {
                GrantBinding::NodeItem { .. } => ceiling(hub, &row.org, &row.agent_label),
                GrantBinding::DispatchRun { .. } => run_ceiling(hub, &row.org, &row.agent_label),
            };
            let tools = row.tools.into_iter().filter(|t| ceiling.contains(t)).collect();
            Ok(Verified {
                subject: row.agent_label,
                org: row.org,
                principal: row.principal,
                grant: SessionGrant {
                    tools,
                    credential_id: row.credential_id,
                    binding: row.binding,
                    task_id: row.task_id,
                },
            })
        }
    }
}

// --- operator revoke ------------------------------------------------------------

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeArgs {
    /// One credential, by its public id (16 hex).
    pub credential_id: Option<String>,
    /// Every credential of one node item.
    pub item_id: Option<String>,
    /// Every credential minted on one node.
    pub node: Option<String>,
}

/// `coordination_manage(action="session_credential_revoke")`: an operator
/// revokes by exactly one of `credential_id`, `item_id` or `node`. Returns
/// the revoked ids and their metadata, never a value.
pub(crate) async fn session_credential_revoke(ctx: ToolCtx, a: RevokeArgs) -> UaResult<Value> {
    let who = super::verified_caller(&ctx.caller, "revoking session credentials")?;
    if !Authz::new(ctx.hub.cfg()).holds(&ctx.caller, &[Authority::Operator], ua_core::DEFAULT_ORG) {
        return Err(UaError::denied(
            "not_operator",
            "revoking session credentials is for an operator (a verified human)",
        ));
    }
    let chosen =
        [a.credential_id.is_some(), a.item_id.is_some(), a.node.is_some()].iter().filter(|b| **b).count();
    if chosen != 1 {
        return Err(UaError::invalid("pass exactly one of credential_id, item_id or node"));
    }
    let (clause, key) = if let Some(id) = a.credential_id {
        let id = id.trim().to_string();
        if !valid_credential_id(&id) {
            return Err(UaError::invalid("credential_id must be 16 hex characters"));
        }
        ("credential_id = ?1", id)
    } else if let Some(item) = a.item_id {
        ("kind = 'node' AND item_id = ?1", check_item_id(&item)?)
    } else {
        ("kind = 'node' AND node = ?1", nodes::validate_node_name(a.node.as_deref().unwrap_or(""))?)
    };
    let org = ctx.caller.org_id.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            let ids = revoke_where(tx, Some(&org), clause, &[&key], "operator", Some(&who))?;
            let creds = metadata(tx, &ids)?;
            Ok(json!({ "revoked": ids, "count": ids.len(), "credentials": creds }))
        })
        .await
}

/// The public metadata of credentials, in the given order.
fn metadata(c: &Connection, ids: &[String]) -> UaResult<Vec<Value>> {
    let now = Timestamp::now();
    let mut out = Vec::new();
    for id in ids {
        let row = c
            .query_row(
                &format!("SELECT {PUBLIC_COLUMNS} FROM session_credentials WHERE credential_id = ?1"),
                [id],
                |r| {
                    let tools: String = r.get(7)?;
                    let idle: String = r.get(10)?;
                    let expires: String = r.get(11)?;
                    let revoked: Option<String> = r.get(13)?;
                    let lapsed = [idle.as_str(), expires.as_str()]
                        .iter()
                        .any(|t| parse_ts(t).is_none_or(|t| t <= now));
                    let state = if revoked.is_some() {
                        "revoked"
                    } else if lapsed {
                        "expired"
                    } else {
                        "active"
                    };
                    Ok(json!({
                        "credential_id": r.get::<_, String>(0)?,
                        "agent_label": r.get::<_, String>(1)?,
                        "node": r.get::<_, String>(2)?,
                        "item_id": r.get::<_, String>(3)?,
                        "attempt": r.get::<_, i64>(4)?,
                        "task_id": r.get::<_, Option<i64>>(5)?,
                        "run_id": r.get::<_, Option<String>>(6)?,
                        "tools": serde_json::from_str::<Value>(&tools).unwrap_or(json!([])),
                        "issued_by": r.get::<_, String>(8)?,
                        "issued_at": r.get::<_, String>(9)?,
                        "idle_expires_at": idle,
                        "expires_at": expires,
                        "last_used_at": r.get::<_, Option<String>>(12)?,
                        "revoked_at": revoked,
                        "revoke_reason": r.get::<_, Option<String>>(14)?,
                        "kind": r.get::<_, String>(15)?,
                        "fence": r.get::<_, Option<i64>>(16)?,
                        "state": state,
                    }))
                },
            )
            .optional()?;
        out.extend(row);
    }
    Ok(out)
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "node_session_credential",
            "Device plane: mint a short-lived hub credential (uas_...) for the ACP session your node runs for one \
             claimed item ({node, item_id, attempt}). The value is returned once. It is bound to the item's agent, \
             node, item and attempt, expires at the claim's lease deadline, idles out after 600 s without a \
             heartbeat for the item, and reaches /mcp and /api/tools with a small read/report tool set. Off unless \
             session_credentials_enabled. A second mint for the same attempt revokes the first.",
            node_session_credential,
        )
        .family("nodes"),
    );
}
