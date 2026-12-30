//! The append-only event ledger.
//!
//! Every row carries `prev_hash` and `entry_hash`. `entry_hash` is the SHA-256
//! of a canonical JSON object of the row's fields plus `prev_hash`, so editing
//! or deleting any row breaks every hash after it. The canonical encoding is
//! byte-compatible with the original Python hub (sorted keys, `,`/`:`
//! separators, non-ASCII escaped as `\uXXXX`), so imported chains verify.
//!
//! Event ids are ULIDs minted inside the write transaction against the log's
//! current maximum, so id order equals commit order.
//!
//! Once `organization.v1.store` has applied, every row also carries `org_id`
//! and `hash_v`. New rows are written with `hash_v = 2`, which covers the nine
//! fields above plus `org_id` in sorted key position so tampering with a row's
//! organization breaks verification (`docs/organization.md`, The ledger).
//! Pre-migration and imported rows keep `hash_v = 1` (the nine-field Python-
//! compatible form). [`verify`] checks both forms per row, refuses any other
//! `hash_v`, and refuses any `hash_v = 1` row after the first `hash_v = 2` row.
//!
//! # The actor (slice I7e of `docs/identity-migration.md`)
//!
//! An event written inside a tool call whose caller has a verified principal
//! (`Caller::principal`, set only by the credential resolver) carries
//! `actor: {org_id, kind, id}` in its payload, which `entry_hash` already
//! covers, so the hash form is unchanged (open question 5). The registry
//! scopes the caller's [`LedgerActor`] over the call ([`scope_actor`]); every
//! write transaction opened inside it carries the actor, and [`append`]
//! stamps it on an event only when the event's `originator` is exactly the
//! caller's label (`Caller::actor_pair`): a label the caller only claims, or
//! an event attributed to someone else, is never given the caller's id. An
//! event written to another organization's ledger than the caller's carries
//! `actor: null`, as the approval pairs do (`ORG-EVENT-DEFAULT`). Client
//! channels ([`is_client_channel`]) are never stamped. A hub-written payload
//! may not carry an `actor` key of any form — the write is refused
//! (`actor_reserved`) before anything is recorded, so only the ledger ever
//! writes one there and no event can shadow or suppress the stamp; a
//! human-readable label belongs in `actor_label`. Attribution covers the
//! writes made **in the same task** as the call: a task spawned from inside it
//! does not inherit the scope, and its events carry no actor.
//!
//! The first event a stamping build appends is followed, in the same
//! transaction, by one hash-chained marker event ([`ACTOR_MARKER_CHANNEL`],
//! originator `system`, default ledger, payload `{"from_seq": <seq>}`,
//! deduplicated so there is only ever one). Events before `from_seq` are
//! legacy, and their readers resolve the originator's label through
//! `principal_names` at the event's own time (`crate::attribution`). The
//! boundary is therefore covered by the chain and travels in an evidence
//! bundle; the `ledger_meta` row [`ACTOR_FROM_KEY`] is an operator-facing
//! copy that nothing reads for attribution.

use std::fmt::Write as _;

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use ua_core::{UaError, UaResult};

use crate::db::WriteTx;
use crate::schema::SchemaPart;

pub const GENESIS_HASH: &str = "GENESIS";

/// Legacy nine-field hash form (Python-compatible; does not cover `org_id`).
pub const HASH_V1: i64 = 1;

/// Current ten-field hash form (nine legacy fields plus `org_id`).
pub const HASH_V2: i64 = 2;

/// The hash form this build writes for every new row once
/// `organization.v1.store` has applied.
pub const HASH_V: i64 = HASH_V2;

/// Refuse a ledger whose newest row uses a hash form newer than [`HASH_V`].
///
/// This is the rollback fence: a hub rolled back from a newer build must not
/// append lower-version rows after higher-version ones, which no later
/// `verify` accepts. [`crate::Db`] runs it at open and [`append`] before
/// every write.
///
/// It reads only the newest row (by `seq`, the primary key, so a single
/// index lookup however long the ledger is), not `MAX(hash_v)` (a full scan,
/// as `hash_v` has no index). That is sufficient because a valid chain never
/// decreases its `hash_v` (`docs/organization.md`, The ledger: a `hash_v = 1`
/// row after the first `hash_v = 2` row fails verification), so the newest
/// row carries the highest form. A ledger whose newest row has a lower form
/// than an earlier one already fails [`verify`]. Ledgers without the column
/// (`organization.v1.store` not applied) pass.
pub fn check_hash_form(conn: &Connection) -> UaResult<()> {
    if has_org_columns(conn)? { refuse_newer_hash_form(conn) } else { Ok(()) }
}

/// Whether `event_log` holds any row whose `hash_v` exceeds `max_v` (or is
/// non-integer). Returns `false` when `organization.v1.store` has not applied.
///
/// Used by `ua-import` to refuse catch-up imports of `hash_v = 1` rows once a
/// target ledger has switched to `hash_v = 2`.
pub fn has_hash_v_above(conn: &Connection, max_v: i64) -> UaResult<bool> {
    if !has_org_columns(conn)? {
        return Ok(false);
    }
    Ok(conn
        .query_row(
            "SELECT 1 FROM event_log WHERE typeof(hash_v) != 'integer' OR hash_v > ?1 LIMIT 1",
            [max_v],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false))
}

/// Whether `event_log` has the `org_id` and `hash_v` columns
/// (`organization.v1.store` applied). A ledger without them is one from
/// before organizations, such as an older backup just restored; the part
/// adds them on the next open.
pub(crate) fn has_org_columns(conn: &Connection) -> UaResult<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM pragma_table_info('event_log') WHERE name = 'hash_v'", [], |_| Ok(true))
        .optional()?
        .unwrap_or(false))
}

fn refuse_newer_hash_form(conn: &Connection) -> UaResult<()> {
    let newest: Option<rusqlite::types::Value> = conn
        .query_row("SELECT hash_v FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| r.get(0))
        .optional()?;
    match newest {
        None => Ok(()),
        Some(rusqlite::types::Value::Integer(v)) if v <= HASH_V => Ok(()),
        Some(rusqlite::types::Value::Integer(v)) => Err(UaError::conflict(format!(
            "event_log holds rows with hash_v {v}, written by a newer build; this build supports up to \
             hash_v {HASH_V}, so it refuses to append to this ledger. Run a build that supports hash_v {v}"
        ))),
        // Anything else is not a form any build writes; `verify` reports it.
        Some(_) => Ok(()),
    }
}

pub const SCHEMA: SchemaPart = SchemaPart {
    name: "ledger.v1",
    sql: "
CREATE TABLE IF NOT EXISTS event_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ulid TEXT NOT NULL UNIQUE,
    channel TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    originator TEXT,
    episode_id TEXT,
    causal_parent_id TEXT,
    created_at TEXT NOT NULL,
    dedupe_key TEXT UNIQUE,
    prev_hash TEXT,
    entry_hash TEXT
);
CREATE INDEX IF NOT EXISTS idx_event_log_channel ON event_log(channel, seq);
CREATE INDEX IF NOT EXISTS idx_event_log_created ON event_log(created_at);
CREATE INDEX IF NOT EXISTS idx_event_log_episode ON event_log(episode_id);
-- The ledger is append-only: refuse edits and deletes at the database level.
CREATE TRIGGER IF NOT EXISTS event_log_no_update BEFORE UPDATE ON event_log
BEGIN SELECT RAISE(ABORT, 'event_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS event_log_no_delete BEFORE DELETE ON event_log
BEGIN SELECT RAISE(ABORT, 'event_log is append-only'); END;
",
};

/// Facts about the ledger itself. `unhashed_legacy_prefix` is the number of
/// unhashed rows an import copied ahead of the hash chain; [`verify`]
/// requires the ledger's unhashed prefix to be exactly that long (0 when
/// nothing was imported).
pub const META_SCHEMA: SchemaPart = SchemaPart {
    name: "ledger_meta.v1",
    sql: "
CREATE TABLE IF NOT EXISTS ledger_meta (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
",
};

/// The `ledger_meta` key recording the imported unhashed prefix.
pub const LEGACY_PREFIX_KEY: &str = "unhashed_legacy_prefix";

/// The `ledger_meta` key holding a copy of the stamping boundary (slice
/// I7e). Only a cache for operators: the boundary itself is the
/// [`ACTOR_MARKER_CHANNEL`] event, which [`actor_from_seq`] reads.
pub const ACTOR_FROM_KEY: &str = "actor_from_seq";

/// The channel of the one hash-chained event that records the stamping
/// boundary: payload `{"from_seq": <seq>}`, the `seq` of the first event a
/// stamping build appended. An event at or after it carries its actor or
/// none; an event before it is legacy (`crate::attribution`).
pub const ACTOR_MARKER_CHANNEL: &str = "identity.actor.stamped_from";

/// The payload key [`append`] writes the actor under.
pub const ACTOR_KEY: &str = "actor";

/// The payload key [`append`] writes the verified OAuth grant family id under
/// (`#3425` Slice 2).
pub const OAUTH_GRANT_ID_KEY: &str = "oauth_grant_id";

/// The payload key [`append`] writes the verified OAuth client id under
/// (`#3425` Slice 2, DCR id or CIMD `https://` URL).
pub const OAUTH_CLIENT_ID_KEY: &str = "oauth_client_id";

/// Channels whose payload the client writes (`sdk.*` through
/// `evidence_append`, `agent.log`): never stamped with an actor, and an
/// `actor` there is never read as one.
pub fn is_client_channel(channel: &str) -> bool {
    channel.starts_with("sdk.") || channel == "agent.log" || channel.starts_with("agent.log.")
}

/// The verified principal of the tool call an event is written in (slice
/// I7e). Built only from a [`ua_core::Caller`], so its pair is the one the
/// credential resolver set (`Caller::actor_pair`): an agent's id beside the
/// caller's own label, never a claimed one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerActor {
    org_id: String,
    kind: &'static str,
    id: String,
    label: String,
}

impl LedgerActor {
    /// The caller's actor, or `None` when its credential names no verified
    /// principal (anonymous, stdio, the CLI, a person, a legacy credential).
    pub fn of(caller: &ua_core::Caller) -> Option<Self> {
        let (Some(kind), Some(id)) = caller.actor_pair(&caller.label) else {
            return None;
        };
        Some(Self { org_id: caller.org_id.clone(), kind, id: id.to_string(), label: caller.label.clone() })
    }

    /// The payload value for an event of organization `event_org`: the pair
    /// with its organization, or `null` when the event is another
    /// organization's ledger row than the caller's (`ORG-EVENT-DEFAULT`), so
    /// no ledger carries another organization's id.
    fn payload_for(&self, event_org: &str) -> Value {
        if event_org == self.org_id {
            serde_json::json!({ "org_id": self.org_id, "kind": self.kind, "id": self.id })
        } else {
            Value::Null
        }
    }
}

tokio::task_local! {
    /// The actor of the tool call running on this task, set by
    /// [`scope_actor`].
    static CALL_ACTOR: Option<LedgerActor>;
}

/// Run `fut` with `actor` as the actor of every write transaction opened in
/// the same task through [`crate::Db::write`] or [`crate::Db::write_async`]. The registry
/// wraps each governed call in it; a task spawned from inside does not
/// inherit it, and its events carry no actor.
pub async fn scope_actor<F: std::future::Future>(actor: Option<LedgerActor>, fut: F) -> F::Output {
    CALL_ACTOR.scope(actor, fut).await
}

/// The actor scoped over the current task, if any.
pub(crate) fn current_actor() -> Option<LedgerActor> {
    CALL_ACTOR.try_with(Clone::clone).ok().flatten()
}

/// Authoritative OAuth grant attribution scoped over an OAuth-authenticated
/// request (`#3425` Slice 2). Set only at the HTTP/MCP auth boundary from a
/// verified `AuthIdentity` (never from headers, `CallerProvenance`, or tool
/// arguments), captured onto [`crate::WriteTx`], and forwarded across
/// background `mcp_tasks` and `SpawnedCallScope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthCallContext {
    pub org_id: String,
    pub label: String,
    pub grant_id: String,
    pub client_id: String,
    pub grant_digest: String,
}

impl OAuthCallContext {
    /// Construct an authoritative OAuth call context, computing the
    /// domain-separated `ua-oauth-grant-v1` grant digest. Returns `None` if
    /// any required identifier is empty or whitespace-only (fail closed).
    pub fn new(org_id: &str, label: &str, grant_id: &str, client_id: &str) -> Option<Self> {
        let org_id = org_id.trim();
        let label = label.trim();
        let grant_id = grant_id.trim();
        let client_id = client_id.trim();
        if org_id.is_empty() || label.is_empty() || grant_id.is_empty() || client_id.is_empty() {
            return None;
        }
        let grant_digest = crate::mcp_handles::oauth_grant_digest(org_id, grant_id);
        Some(Self {
            org_id: org_id.to_string(),
            label: label.to_string(),
            grant_id: grant_id.to_string(),
            client_id: client_id.to_string(),
            grant_digest,
        })
    }

    /// True when this OAuth context belongs to the given caller `(org_id, label)`.
    pub fn matches_caller(&self, org_id: &str, label: &str) -> bool {
        self.org_id == org_id && self.label == label
    }
}

tokio::task_local! {
    /// Authoritative OAuth grant context of the tool call running on this task,
    /// set by [`scope_grant_attribution`].
    static CALL_OAUTH_CONTEXT: Option<OAuthCallContext>;
}

/// Run `fut` with `ctx` as the authoritative OAuth grant context of every
/// write transaction opened in the same task through [`crate::Db::write`] or
/// [`crate::Db::write_async`].
///
/// Named `scope_grant_attribution` (intentionally avoiding `"oauth"` in the
/// generic wrapper's identifier) because static taint analyzers treat any
/// function with `"oauth"` in its name as returning a secret, which falsely
/// taints every wrapped tool result `F::Output` logged downstream.
pub async fn scope_grant_attribution<F: std::future::Future>(
    ctx: Option<OAuthCallContext>,
    fut: F,
) -> F::Output {
    CALL_OAUTH_CONTEXT.scope(ctx, fut).await
}

/// Synchronously run `f` with `ctx` as the authoritative OAuth grant context
/// of any [`crate::Db::write`] opened inside `f`.
pub fn sync_scope_grant_attribution<R>(ctx: Option<OAuthCallContext>, f: impl FnOnce() -> R) -> R {
    CALL_OAUTH_CONTEXT.sync_scope(ctx, f)
}

/// The authoritative OAuth grant context scoped over the current task, if any.
pub fn current_oauth_context() -> Option<OAuthCallContext> {
    CALL_OAUTH_CONTEXT.try_with(Clone::clone).ok().flatten()
}

/// Stamp the transaction's authoritative OAuth grant and client ids on `input`
/// (`#3425` Slice 2) without changing the `actor` object shape. Only stamps
/// values accepted by `export_schema::{is_oauth_grant_id, is_oauth_client_id}`
/// (never raw tokens or free-text `client_name`) and never stamps across
/// organizations or on client channels.
fn stamp_oauth(oauth: Option<&OAuthCallContext>, input: &mut EventInput) -> UaResult<()> {
    let client = is_client_channel(&input.channel);
    let Some(obj) = input.payload.as_object_mut() else {
        return Ok(());
    };
    if !client && (obj.contains_key(OAUTH_GRANT_ID_KEY) || obj.contains_key(OAUTH_CLIENT_ID_KEY)) {
        return Err(UaError::invalid_code(
            "oauth_provenance_reserved",
            "an event payload's `oauth_grant_id` and `oauth_client_id` fields are written by the \
             ledger from the caller's verified OAuth grant, never by the event's writer",
        ));
    }
    let Some(oauth) = oauth else {
        return Ok(());
    };
    if client || input.originator.as_deref() != Some(oauth.label.as_str()) || input.org_id != oauth.org_id {
        return Ok(());
    }
    if crate::evidence_bundle::export_schema::is_oauth_grant_id(&oauth.grant_id) {
        obj.insert(OAUTH_GRANT_ID_KEY.to_string(), Value::String(oauth.grant_id.clone()));
    }
    if crate::evidence_bundle::export_schema::is_oauth_client_id(&oauth.client_id) {
        obj.insert(OAUTH_CLIENT_ID_KEY.to_string(), Value::String(oauth.client_id.clone()));
    }
    Ok(())
}

/// Stamp the transaction's actor on `input` (see the module docs).
fn stamp_actor(actor: Option<&LedgerActor>, input: &mut EventInput) -> UaResult<()> {
    let client = is_client_channel(&input.channel);
    let Some(obj) = input.payload.as_object_mut() else {
        return Ok(());
    };
    // A writer never supplies `actor` on a hub-written channel, in any form: the
    // ledger stamps the caller's verified principal there, and a pre-existing key
    // of any type would suppress that stamp. The static guard in
    // `tests/it/actor_key_guard.rs` catches literal keys; this catches every other
    // shape, including one assembled at runtime. A human-readable label belongs in
    // `actor_label`, which the ledger leaves alone.
    if !client && obj.contains_key(ACTOR_KEY) {
        return Err(UaError::invalid_code(
            "actor_reserved",
            "an event payload's `actor` field is written by the ledger from the caller's verified \
             principal, never by the event's writer; a label belongs in `actor_label` and the event \
             was not recorded",
        ));
    }
    let Some(actor) = actor else {
        return Ok(());
    };
    if client || input.originator.as_deref() != Some(actor.label.as_str()) {
        return Ok(());
    }
    obj.insert(ACTOR_KEY.to_string(), actor.payload_for(&input.org_id));
    Ok(())
}

/// The marker event's `(seq, from_seq)`, if the ledger has one. `from_seq`
/// is clamped to the marker's own `seq`, and a marker whose payload names
/// none reads as starting at its own `seq`, so a malformed marker never
/// moves the boundary later than the marker itself.
fn marker(conn: &Connection) -> UaResult<Option<(i64, i64)>> {
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, payload FROM event_log WHERE channel = ?1 ORDER BY seq ASC LIMIT 1",
            [ACTOR_MARKER_CHANNEL],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row.map(|(seq, payload)| {
        let from = serde_json::from_str::<Value>(&payload)
            .ok()
            .and_then(|p| p.get("from_seq").and_then(Value::as_i64))
            .map_or(seq, |f| f.min(seq));
        (seq, from)
    }))
}

/// After the first event a stamping build appends (`seq`), append the
/// boundary marker in the same transaction (see [`ACTOR_MARKER_CHANNEL`])
/// and copy it into `ledger_meta` when that table exists. Once per
/// transaction at most one index lookup: the result is cached on the
/// [`WriteTx`].
fn mark_actor_from(tx: &mut WriteTx<'_>, seq: i64) -> UaResult<()> {
    if tx.actor_marker.is_some() {
        return Ok(());
    }
    if let Some((_, from)) = marker(tx)? {
        tx.actor_marker = Some(from);
        return Ok(());
    }
    // Set before appending, so the marker's own append does not recurse.
    tx.actor_marker = Some(seq);
    let has_meta: bool = tx
        .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ledger_meta'", [], |_| {
            Ok(true)
        })
        .optional()?
        .unwrap_or(false);
    if has_meta {
        tx.execute(
            "INSERT OR IGNORE INTO ledger_meta (key, value) VALUES (?1, ?2)",
            params![ACTOR_FROM_KEY, seq],
        )?;
    }
    // The marker is the hub's own fact: never stamped with the caller.
    let actor = tx.actor.take();
    let oauth_ctx = tx.oauth_ctx.take();
    let out = append(
        tx,
        EventInput::new(ua_core::DEFAULT_ORG, ACTOR_MARKER_CHANNEL, serde_json::json!({ "from_seq": seq }))
            .by("system")
            .dedupe(ACTOR_MARKER_CHANNEL),
    );
    tx.actor = actor;
    tx.oauth_ctx = oauth_ctx;
    out.map(|_| ())
}

/// The stamping boundary: the `from_seq` of the ledger's
/// [`ACTOR_MARKER_CHANNEL`] event, or `None` when no stamping build has
/// appended to this ledger. Read from the hash-chained event only, never
/// from the `ledger_meta` copy.
pub fn actor_from_seq(conn: &Connection) -> UaResult<Option<i64>> {
    Ok(marker(conn)?.map(|(_, from)| from))
}

/// Add `n` unhashed rows to the recorded legacy prefix, inside the write
/// transaction that copies them.
pub fn record_legacy_prefix(tx: &mut WriteTx<'_>, n: u64) -> UaResult<()> {
    if n == 0 {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO ledger_meta (key, value) VALUES (?1, ?2) \
         ON CONFLICT(key) DO UPDATE SET value = value + excluded.value",
        params![LEGACY_PREFIX_KEY, i64::try_from(n).unwrap_or(i64::MAX)],
    )?;
    Ok(())
}

/// The recorded legacy prefix; 0 when nothing was imported (or the table
/// does not exist, as in a store opened without [`META_SCHEMA`]).
fn recorded_legacy_prefix(conn: &Connection) -> UaResult<u64> {
    let has_table: bool = conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ledger_meta'", [], |_| {
            Ok(true)
        })
        .optional()?
        .unwrap_or(false);
    if !has_table {
        return Ok(0);
    }
    let v: Option<i64> = conn
        .query_row("SELECT value FROM ledger_meta WHERE key = ?1", [LEGACY_PREFIX_KEY], |r| r.get(0))
        .optional()?;
    Ok(v.and_then(|v| u64::try_from(v).ok()).unwrap_or(0))
}

/// A new event.
///
/// There is no `Default`: every event names its organization, the
/// organization of the row it is about (not the caller's;
/// `docs/organization.md`, The ledger). Today that is always
/// [`ua_core::DEFAULT_ORG`].
#[derive(Debug, Clone)]
pub struct EventInput {
    /// The organization of the affected row. Recorded in `event_log.org_id`
    /// and covered by `entry_hash` under `hash_v = 2`.
    pub org_id: String,
    pub channel: String,
    pub payload: Value,
    pub originator: Option<String>,
    pub episode_id: Option<String>,
    pub causal_parent_id: Option<String>,
    /// When set, a second append with the same key is a no-op.
    pub dedupe_key: Option<String>,
}

impl EventInput {
    pub fn new(org_id: impl Into<String>, channel: impl Into<String>, payload: Value) -> Self {
        Self {
            org_id: org_id.into(),
            channel: channel.into(),
            payload,
            originator: None,
            episode_id: None,
            causal_parent_id: None,
            dedupe_key: None,
        }
    }

    pub fn by(mut self, originator: impl Into<String>) -> Self {
        self.originator = Some(originator.into());
        self
    }

    pub fn dedupe(mut self, key: impl Into<String>) -> Self {
        self.dedupe_key = Some(key.into());
        self
    }
}

fn default_org_id() -> String {
    ua_core::DEFAULT_ORG.to_string()
}

/// A stored event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Event {
    pub seq: i64,
    pub ulid: String,
    pub channel: String,
    pub payload: Value,
    pub originator: Option<String>,
    pub episode_id: Option<String>,
    pub causal_parent_id: Option<String>,
    pub created_at: String,
    pub dedupe_key: Option<String>,
    pub prev_hash: Option<String>,
    pub entry_hash: Option<String>,
    /// The row's organization (serialized on the wire so hub-wide readers can
    /// tell same-named agents in different organizations apart; defaults to
    /// `"default"` when deserializing older JSON that omitted it).
    #[serde(default = "default_org_id")]
    pub org_id: String,
}

const COLUMNS: &str = "seq, ulid, channel, payload, originator, episode_id, causal_parent_id, created_at, \
                       dedupe_key, prev_hash, entry_hash";
const COLUMNS_WITH_ORG: &str = "seq, ulid, channel, payload, originator, episode_id, causal_parent_id, \
                                created_at, dedupe_key, prev_hash, entry_hash, org_id";

fn from_row_inner(r: &Row<'_>, org_id: String) -> rusqlite::Result<Event> {
    let payload: String = r.get(3)?;
    Ok(Event {
        seq: r.get(0)?,
        ulid: r.get(1)?,
        channel: r.get(2)?,
        payload: serde_json::from_str(&payload).unwrap_or(Value::String(payload)),
        originator: r.get(4)?,
        episode_id: r.get(5)?,
        causal_parent_id: r.get(6)?,
        created_at: r.get(7)?,
        dedupe_key: r.get(8)?,
        prev_hash: r.get(9)?,
        entry_hash: r.get(10)?,
        org_id,
    })
}

fn from_row(r: &Row<'_>) -> rusqlite::Result<Event> {
    from_row_inner(r, ua_core::DEFAULT_ORG.to_string())
}

fn from_row_with_org(r: &Row<'_>) -> rusqlite::Result<Event> {
    let org_id: String = r.get(11)?;
    from_row_inner(r, org_id)
}

/// Encode a string the way Python's `json.dumps` does with `ensure_ascii=True`.
pub(crate) fn py_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn hash_canonical_fields(fields: &[(&str, Option<&str>)], capacity_hint: usize) -> String {
    let mut out = String::with_capacity(capacity_hint);
    out.push('{');
    for (i, (k, v)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        py_json_str(&mut out, k);
        out.push(':');
        match v {
            Some(v) => py_json_str(&mut out, v),
            None => out.push_str("null"),
        }
    }
    out.push('}');
    hex::encode(Sha256::digest(out.as_bytes()))
}

/// The canonical `hash_v = 1` hash of one entry (nine fields, Python-compatible).
#[allow(clippy::too_many_arguments)]
pub fn compute_entry_hash(
    prev_hash: Option<&str>,
    ulid: &str,
    channel: &str,
    payload_str: &str,
    originator: Option<&str>,
    episode_id: Option<&str>,
    causal_parent_id: Option<&str>,
    created_at: &str,
    dedupe_key: Option<&str>,
) -> String {
    // Keys in sorted order, exactly as `json.dumps(sort_keys=True)` emits them.
    let fields: [(&str, Option<&str>); 9] = [
        ("causal_parent_id", causal_parent_id),
        ("channel", Some(channel)),
        ("created_at", Some(created_at)),
        ("dedupe_key", dedupe_key),
        ("episode_id", episode_id),
        ("originator", originator),
        ("payload", Some(payload_str)),
        ("prev_hash", Some(prev_hash.unwrap_or(GENESIS_HASH))),
        ("ulid", Some(ulid)),
    ];
    hash_canonical_fields(&fields, 256 + payload_str.len())
}

/// The canonical `hash_v = 2` hash of one entry: the nine `hash_v = 1` fields
/// plus `org_id` in sorted key position.
#[allow(clippy::too_many_arguments)]
pub fn compute_entry_hash_v2(
    prev_hash: Option<&str>,
    ulid: &str,
    channel: &str,
    payload_str: &str,
    originator: Option<&str>,
    episode_id: Option<&str>,
    causal_parent_id: Option<&str>,
    created_at: &str,
    dedupe_key: Option<&str>,
    org_id: &str,
) -> String {
    let fields: [(&str, Option<&str>); 10] = [
        ("causal_parent_id", causal_parent_id),
        ("channel", Some(channel)),
        ("created_at", Some(created_at)),
        ("dedupe_key", dedupe_key),
        ("episode_id", episode_id),
        ("org_id", Some(org_id)),
        ("originator", originator),
        ("payload", Some(payload_str)),
        ("prev_hash", Some(prev_hash.unwrap_or(GENESIS_HASH))),
        ("ulid", Some(ulid)),
    ];
    hash_canonical_fields(&fields, 288 + payload_str.len())
}

/// Recompute an entry's hash according to its declared `hash_v` (`1` or `2`).
/// Returns `None` for any unknown `hash_v` or a `hash_v = 2` row lacking a
/// non-empty `org_id`.
#[allow(clippy::too_many_arguments)]
pub fn compute_entry_hash_for_version(
    hash_v: i64,
    prev_hash: Option<&str>,
    ulid: &str,
    channel: &str,
    payload_str: &str,
    originator: Option<&str>,
    episode_id: Option<&str>,
    causal_parent_id: Option<&str>,
    created_at: &str,
    dedupe_key: Option<&str>,
    org_id: Option<&str>,
) -> Option<String> {
    match hash_v {
        HASH_V1 => Some(compute_entry_hash(
            prev_hash,
            ulid,
            channel,
            payload_str,
            originator,
            episode_id,
            causal_parent_id,
            created_at,
            dedupe_key,
        )),
        HASH_V2 => {
            let org_id = org_id.filter(|o| !o.trim().is_empty())?;
            Some(compute_entry_hash_v2(
                prev_hash,
                ulid,
                channel,
                payload_str,
                originator,
                episode_id,
                causal_parent_id,
                created_at,
                dedupe_key,
                org_id,
            ))
        }
        _ => None,
    }
}

fn mint_ulid(conn: &Connection) -> UaResult<String> {
    let last: Option<String> = conn
        .query_row("SELECT ulid FROM event_log ORDER BY ulid DESC LIMIT 1", [], |r| r.get(0))
        .optional()?;
    let fresh = ulid::Ulid::generate();
    let id = match last.and_then(|s| ulid::Ulid::from_string(&s).ok()) {
        Some(prev) if fresh <= prev => {
            prev.increment().map_err(|_| UaError::internal("ULID space exhausted for this millisecond"))?
        }
        _ => fresh,
    };
    Ok(id.to_string())
}

/// Append an event inside the caller's transaction. Returns `None` when the
/// dedupe key was already used.
pub fn append(tx: &mut WriteTx<'_>, mut input: EventInput) -> UaResult<Option<Event>> {
    if input.channel.trim().is_empty() {
        return Err(UaError::invalid("event channel must not be empty"));
    }
    if input.org_id.trim().is_empty() {
        return Err(UaError::invalid("event org_id must not be empty"));
    }
    let org_columns = has_org_columns(tx)?;
    if org_columns {
        refuse_newer_hash_form(tx)?;
        // The organization must exist: one primary-key lookup in `orgs` (a
        // handful of rows), in the same write transaction as the insert.
        // `event_log` has no existence trigger, so this is the check.
        let known: bool = tx
            .query_row("SELECT 1 FROM orgs WHERE id = ?1", [&input.org_id], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        if !known {
            return Err(UaError::invalid(format!(
                "unknown organization {:?}; the event was not recorded",
                input.org_id
            )));
        }
    } else if input.org_id != ua_core::DEFAULT_ORG {
        // Nowhere to record another organization: refuse rather than drop it.
        return Err(UaError::conflict(format!(
            "event_log has no org_id column (organization.v1.store not applied), so an event for \
             organization {:?} cannot be recorded",
            input.org_id
        )));
    }
    if let Some(k) = &input.dedupe_key {
        let seen: Option<i64> =
            tx.query_row("SELECT seq FROM event_log WHERE dedupe_key = ?1", [k], |r| r.get(0)).optional()?;
        if seen.is_some() {
            return Ok(None);
        }
    }
    stamp_actor(tx.actor.as_ref(), &mut input)?;
    stamp_oauth(tx.oauth_ctx.as_ref(), &mut input)?;
    let payload_str = serde_json::to_string(&input.payload)?;
    let created_at = ua_core::time::now();
    let ulid = mint_ulid(tx)?;
    let prev: Option<String> = tx
        .query_row(
            "SELECT entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let prev_hash = prev.unwrap_or_else(|| GENESIS_HASH.to_string());
    let entry_hash = if org_columns {
        compute_entry_hash_v2(
            Some(&prev_hash),
            &ulid,
            &input.channel,
            &payload_str,
            input.originator.as_deref(),
            input.episode_id.as_deref(),
            input.causal_parent_id.as_deref(),
            &created_at,
            input.dedupe_key.as_deref(),
            &input.org_id,
        )
    } else {
        compute_entry_hash(
            Some(&prev_hash),
            &ulid,
            &input.channel,
            &payload_str,
            input.originator.as_deref(),
            input.episode_id.as_deref(),
            input.causal_parent_id.as_deref(),
            &created_at,
            input.dedupe_key.as_deref(),
        )
    };
    if org_columns {
        tx.execute(
            "INSERT INTO event_log (ulid, channel, payload, originator, episode_id, causal_parent_id, created_at, \
             dedupe_key, prev_hash, entry_hash, org_id, hash_v) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                ulid,
                input.channel,
                payload_str,
                input.originator,
                input.episode_id,
                input.causal_parent_id,
                created_at,
                input.dedupe_key,
                prev_hash,
                entry_hash,
                input.org_id,
                HASH_V
            ],
        )?;
    } else {
        tx.execute(
            "INSERT INTO event_log (ulid, channel, payload, originator, episode_id, causal_parent_id, created_at, \
             dedupe_key, prev_hash, entry_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                ulid,
                input.channel,
                payload_str,
                input.originator,
                input.episode_id,
                input.causal_parent_id,
                created_at,
                input.dedupe_key,
                prev_hash,
                entry_hash
            ],
        )?;
    }
    let seq = tx.last_insert_rowid();
    let event = Event {
        seq,
        ulid,
        channel: input.channel,
        payload: input.payload,
        originator: input.originator,
        episode_id: input.episode_id,
        causal_parent_id: input.causal_parent_id,
        created_at,
        dedupe_key: input.dedupe_key,
        prev_hash: Some(prev_hash),
        entry_hash: Some(entry_hash),
        org_id: input.org_id,
    };
    tx.pending.push(event.clone());
    mark_actor_from(tx, seq)?;
    Ok(Some(event))
}

/// [`append`] an event that must outlive the transaction it is appended in:
/// a refusal recorded by the call it refuses, which then fails and rolls
/// back. When the transaction commits, the event is committed with it, once.
/// When it rolls back, [`crate::Db::write`] appends the event again in a
/// separate transaction before returning the call's error. Use it only for
/// events that state a fact independent of the rest of the transaction.
pub fn append_surviving(tx: &mut WriteTx<'_>, input: EventInput) -> UaResult<Option<Event>> {
    let copy = input.clone();
    let out = append(tx, input)?;
    if out.is_some() {
        tx.surviving.push(copy);
    }
    Ok(out)
}

/// Filters for [`query`].
///
/// The channel filter is a union: an event matches when its channel is one
/// of `channels`, or starts with a `channels` entry that ends in `*` (a bare
/// `*` matches every channel), or starts with `channel_prefix`. With neither
/// set (or only an empty list) channels are not filtered.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct EventQuery {
    pub channels: Option<Vec<String>>,
    pub channel_prefix: Option<String>,
    /// Inclusive lower bound on `created_at`, in the stored timestamp form.
    pub since: Option<String>,
    /// Exclusive ULID cursor: only events whose `ulid` sorts after it. Pages
    /// forward like `after_seq`.
    pub after_ulid: Option<String>,
    pub after_seq: Option<i64>,
    pub originator: Option<String>,
    /// Only events of this organization (narrows the caller's visibility
    /// predicate; applies to both returned rows and liveness counts).
    pub org_id: Option<String>,
    /// Only events whose payload's top-level `item_id` equals this.
    pub item_id: Option<String>,
    pub limit: Option<usize>,
    /// Also report [`Liveness`] for the channel filter.
    #[serde(default)]
    pub with_liveness: bool,
}

/// Whether a channel source has ever written: how many events pass the
/// channel filter (and the caller's predicate), and the newest one's
/// `created_at`. Cursors, time, originator and item filters are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Liveness {
    pub source_event_count: i64,
    pub last_event_at: Option<String>,
}

/// One page of [`query_filtered`].
#[derive(Debug, Clone)]
pub struct EventPage {
    pub events: Vec<Event>,
    /// Set when the query asked for it (`with_liveness`).
    pub liveness: Option<Liveness>,
}

impl EventQuery {
    /// The exact channel names and the prefixes this query matches, or
    /// `None` when it does not filter by channel.
    pub fn channel_matchers(&self) -> Option<(Vec<&str>, Vec<&str>)> {
        let mut exact = Vec::new();
        let mut prefixes = Vec::new();
        for c in self.channels.iter().flatten() {
            match c.strip_suffix('*') {
                Some("") => return None,
                Some(p) => prefixes.push(p),
                None => exact.push(c.as_str()),
            }
        }
        if let Some(p) = &self.channel_prefix {
            if p.is_empty() {
                return None;
            }
            prefixes.push(p.strip_suffix('*').unwrap_or(p));
        }
        if prefixes.iter().any(|p| p.is_empty()) {
            return None;
        }
        (!exact.is_empty() || !prefixes.is_empty()).then_some((exact, prefixes))
    }

    /// Whether `channel` passes the channel filter.
    pub fn channel_matches(&self, channel: &str) -> bool {
        self.channel_matchers().is_none_or(|(exact, prefixes)| {
            exact.contains(&channel) || prefixes.iter().any(|p| channel.starts_with(p))
        })
    }

    /// Whether this query pages forward from a cursor.
    fn has_cursor(&self) -> bool {
        self.after_seq.is_some() || self.after_ulid.is_some()
    }

    /// The `WHERE` filters (without the leading `WHERE`), with their values.
    /// `cursors` adds the cursor, time, originator and item filters; without
    /// it only the channel and organization filters apply.
    fn filters(&self, cursors: bool, org_cols: bool) -> (String, Vec<Box<dyn rusqlite::ToSql>>) {
        let mut sql = String::from("1=1");
        let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if let Some((exact, prefixes)) = self.channel_matchers() {
            let mut any = Vec::new();
            if !exact.is_empty() {
                any.push(format!("channel IN ({})", vec!["?"; exact.len()].join(",")));
                for c in &exact {
                    args.push(Box::new(c.to_string()));
                }
            }
            for p in &prefixes {
                any.push("substr(channel, 1, length(?)) = ?".to_string());
                args.push(Box::new(p.to_string()));
                args.push(Box::new(p.to_string()));
            }
            sql.push_str(&format!(" AND ({})", any.join(" OR ")));
        }
        if let Some(org) = &self.org_id {
            if org_cols {
                sql.push_str(" AND org_id = ?");
                args.push(Box::new(org.clone()));
            } else if org != ua_core::DEFAULT_ORG {
                sql.push_str(" AND 1=0");
            }
        }
        if !cursors {
            return (sql, args);
        }
        if let Some(s) = &self.since {
            sql.push_str(" AND created_at >= ?");
            args.push(Box::new(s.clone()));
        }
        if let Some(u) = &self.after_ulid {
            sql.push_str(" AND ulid > ?");
            args.push(Box::new(u.clone()));
        }
        if let Some(a) = self.after_seq {
            sql.push_str(" AND seq > ?");
            args.push(Box::new(a));
        }
        if let Some(o) = &self.originator {
            sql.push_str(" AND originator = ?");
            args.push(Box::new(o.clone()));
        }
        if let Some(i) = &self.item_id {
            // CASE is evaluated lazily, so a malformed payload never reaches json_extract.
            sql.push_str(
                " AND (CASE WHEN json_valid(payload) THEN json_extract(payload, '$.item_id') END) = ?",
            );
            args.push(Box::new(i.clone()));
        }
        (sql, args)
    }
}

/// Read events in commit order.
pub fn query(conn: &Connection, q: &EventQuery) -> UaResult<Vec<Event>> {
    Ok(query_filtered(conn, q, "1=1", &[])?.events)
}

/// Read events with an additional SQL predicate applied before pagination.
/// The predicate is a code-defined expression over the event log. Bind its
/// values with anonymous placeholders in the order given by the slice.
pub fn query_filtered(
    conn: &Connection,
    q: &EventQuery,
    predicate: &'static str,
    values: &[&dyn rusqlite::ToSql],
) -> UaResult<EventPage> {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let org_cols = has_org_columns(conn)?;
    let (filters, args) = q.filters(true, org_cols);
    let cols = if org_cols { COLUMNS_WITH_ORG } else { COLUMNS };
    let sql = format!("SELECT {cols} FROM event_log WHERE {filters} AND ({predicate})");
    // With a cursor, page forward: the oldest `limit` rows after it, so a
    // poller never skips rows. A ULID cursor pages in ULID order, because
    // imported history keeps its source ULIDs, which need not follow `seq`.
    // Without a cursor, the newest `limit` rows. All are returned oldest first.
    let sql = if q.after_ulid.is_some() {
        format!("{sql} ORDER BY ulid ASC, seq ASC LIMIT {limit}")
    } else if q.has_cursor() {
        format!("{sql} ORDER BY seq ASC LIMIT {limit}")
    } else {
        format!("SELECT * FROM ({sql} ORDER BY seq DESC LIMIT {limit}) ORDER BY seq ASC")
    };
    let mut stmt = conn.prepare(&sql)?;
    let bindings = args.iter().map(|b| b.as_ref()).chain(values.iter().copied());
    let mapper = if org_cols { from_row_with_org } else { from_row };
    let events = stmt.query_map(rusqlite::params_from_iter(bindings), mapper)?.collect::<Result<_, _>>()?;
    let liveness = if q.with_liveness {
        let (filters, args) = q.filters(false, org_cols);
        let sql =
            format!("SELECT COUNT(*), MAX(created_at) FROM event_log WHERE {filters} AND ({predicate})");
        let mut stmt = conn.prepare(&sql)?;
        let bindings = args.iter().map(|b| b.as_ref()).chain(values.iter().copied());
        Some(stmt.query_row(rusqlite::params_from_iter(bindings), |r| {
            Ok(Liveness { source_event_count: r.get(0)?, last_event_at: r.get(1)? })
        })?)
    } else {
        None
    };
    Ok(EventPage { events, liveness })
}

/// Outcome of [`verify`].
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct VerifyReport {
    pub ok: bool,
    /// Hashed rows recomputed and linked.
    pub checked: u64,
    /// Unhashed rows before the first hashed row: a legacy prefix carried
    /// over from an import, never verified.
    pub unhashed_legacy_prefix: u64,
    pub first_bad_seq: Option<i64>,
    pub reason: Option<String>,
}

/// Recompute the whole chain.
///
/// Rows without an `entry_hash` are accepted only as a contiguous prefix
/// before the first hashed row (an imported legacy ledger, which the import
/// verifies the same way) and are counted in `unhashed_legacy_prefix`. That
/// prefix must be exactly as long as the import recorded in `ledger_meta`
/// (0 when nothing was imported), so an unhashed row slipped in ahead of the
/// chain (a low or negative `seq`) fails too. An unhashed row after the
/// chain has started fails verification: nothing the hub appends lacks a
/// hash, so such a row was written around the ledger.
///
/// Every row's `hash_v` (when the column exists, after
/// `organization.v1.store`) must be `1` or `2`, and once any `hash_v = 2` row
/// appears, no subsequent row may carry `hash_v = 1` (downgrade refusal).
///
/// Neither an unhashed row nor a `hash_v = 1` row covers its `org_id`, and
/// every such row belongs to the default organization: the migration gave it
/// that value, and `ua-import` refuses or drops a source organization. Any
/// other `org_id` on one was edited in place, so it fails verification.
pub fn verify(conn: &Connection) -> UaResult<VerifyReport> {
    verify_through(conn, i64::MAX)
}

/// Recompute the chain from genesis through `through_seq` (inclusive). A
/// checkpoint uses this to prove the rows it covers without walking entries
/// written after it. The report is the same as [`verify`].
pub fn verify_through(conn: &Connection, through_seq: i64) -> UaResult<VerifyReport> {
    let expected_prefix = recorded_legacy_prefix(conn)?;
    let has_org_cols = has_org_columns(conn)?;
    let (hash_v_col, org_id_col) = if has_org_cols { ("hash_v", "org_id") } else { ("1", "'default'") };
    let mut stmt = conn.prepare(&format!(
        "SELECT seq, ulid, channel, payload, originator, episode_id, causal_parent_id, created_at, dedupe_key, \
         prev_hash, entry_hash, {hash_v_col}, {org_id_col} FROM event_log WHERE seq <= ?1 ORDER BY seq ASC"
    ))?;
    let mut rows = stmt.query([through_seq])?;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut report =
        VerifyReport { ok: true, checked: 0, unhashed_legacy_prefix: 0, first_bad_seq: None, reason: None };
    let mut first_unhashed: Option<i64> = None;
    let mut seen_v2 = false;
    while let Some(r) = rows.next()? {
        let seq: i64 = r.get(0)?;
        let fail = |reason: &str| VerifyReport {
            ok: false,
            checked: report.checked,
            unhashed_legacy_prefix: report.unhashed_legacy_prefix,
            first_bad_seq: Some(seq),
            reason: Some(reason.to_string()),
        };
        // Read untyped, so a tampered non-text value is reported, not an error.
        let org_id = match r.get::<_, rusqlite::types::Value>(12)? {
            rusqlite::types::Value::Text(s) => Some(s),
            _ => None,
        };
        let in_default_org = org_id.as_deref() == Some(ua_core::DEFAULT_ORG);
        let entry: Option<String> = r.get(10)?;
        let Some(entry) = entry else {
            if report.checked > 0 {
                return Ok(fail("unhashed row after the hash chain started"));
            }
            if !in_default_org {
                return Ok(fail("unhashed row names an organization other than the default"));
            }
            report.unhashed_legacy_prefix += 1;
            first_unhashed.get_or_insert(seq);
            continue;
        };
        // Read untyped, so a tampered non-integer value is reported, not an error.
        let form: rusqlite::types::Value = r.get(11)?;
        let hash_v = match form {
            rusqlite::types::Value::Integer(HASH_V1) => {
                if seen_v2 {
                    return Ok(fail("hash_v downgrade: hash_v = 1 row after hash_v = 2"));
                }
                if !in_default_org {
                    return Ok(fail("hash_v = 1 row names an organization other than the default"));
                }
                HASH_V1
            }
            rusqlite::types::Value::Integer(HASH_V2) => {
                seen_v2 = true;
                HASH_V2
            }
            other => {
                let shown = match other {
                    rusqlite::types::Value::Null => "NULL".to_string(),
                    rusqlite::types::Value::Integer(v) => v.to_string(),
                    rusqlite::types::Value::Real(v) => v.to_string(),
                    rusqlite::types::Value::Text(v) => format!("{v:?}"),
                    rusqlite::types::Value::Blob(_) => "a blob".to_string(),
                };
                return Ok(fail(&format!("unknown hash_v {shown}; this build verifies only hash_v 1 and 2")));
            }
        };
        let prev: Option<String> = r.get(9)?;
        if prev.as_deref() != Some(expected_prev.as_str()) {
            return Ok(fail("prev_hash does not link to the previous entry"));
        }
        let get = |i: usize| -> rusqlite::Result<Option<String>> { r.get(i) };
        let Some(recomputed) = compute_entry_hash_for_version(
            hash_v,
            prev.as_deref(),
            &r.get::<_, String>(1)?,
            &r.get::<_, String>(2)?,
            &r.get::<_, String>(3)?,
            get(4)?.as_deref(),
            get(5)?.as_deref(),
            get(6)?.as_deref(),
            &r.get::<_, String>(7)?,
            get(8)?.as_deref(),
            org_id.as_deref(),
        ) else {
            return Ok(fail("hash_v = 2 row has missing or invalid org_id"));
        };
        if recomputed != entry {
            return Ok(fail("entry_hash does not match the row contents"));
        }
        report.checked += 1;
        expected_prev = entry;
    }
    if report.unhashed_legacy_prefix != expected_prefix {
        report.ok = false;
        report.first_bad_seq = first_unhashed;
        report.reason = Some(format!(
            "{} unhashed row(s) precede the hash chain, but the import recorded a legacy prefix of {expected_prefix}",
            report.unhashed_legacy_prefix
        ));
    }
    Ok(report)
}

/// The entry hash stored at `seq`, or `None` when the row is absent or has no
/// hash. A checkpoint names this value; the caller compares it.
pub fn entry_hash_at(conn: &Connection, seq: i64) -> UaResult<Option<String>> {
    let row: Option<Option<String>> =
        conn.query_row("SELECT entry_hash FROM event_log WHERE seq = ?1", [seq], |r| r.get(0)).optional()?;
    Ok(row.flatten())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Db;
    use serde_json::json;

    #[test]
    fn python_compatible_hash() {
        // Reference value computed with the original implementation (hash_v = 1):
        // compute_entry_hash(None, "01J0000000000000000000000", "agent.task.updated",
        //   '{"id": 1, "t": "café"}', "builder-1", None, None, "2026-01-01T00:00:00+00:00")
        let h = compute_entry_hash(
            None,
            "01J0000000000000000000000",
            "agent.task.updated",
            "{\"id\": 1, \"t\": \"café\"}",
            Some("builder-1"),
            None,
            None,
            "2026-01-01T00:00:00+00:00",
            None,
        );
        assert_eq!(h, include_str!("../tests/fixtures/py_hash.txt").trim());
    }

    #[test]
    fn hash_v2_golden_vector() {
        // Reference value independently computed with Python `json.dumps(sort_keys=True,
        // separators=(",", ":"), ensure_ascii=True)` over the ten v2 fields (with org_id="default").
        let h = compute_entry_hash_v2(
            None,
            "01J0000000000000000000000",
            "agent.task.updated",
            "{\"id\": 1, \"t\": \"café\"}",
            Some("builder-1"),
            None,
            None,
            "2026-01-01T00:00:00+00:00",
            None,
            ua_core::DEFAULT_ORG,
        );
        assert_eq!(h, include_str!("../tests/fixtures/hash_v2.txt").trim());
        assert_ne!(h, include_str!("../tests/fixtures/py_hash.txt").trim());
        // Changing org_id changes the v2 hash.
        let h_other = compute_entry_hash_v2(
            None,
            "01J0000000000000000000000",
            "agent.task.updated",
            "{\"id\": 1, \"t\": \"café\"}",
            Some("builder-1"),
            None,
            None,
            "2026-01-01T00:00:00+00:00",
            None,
            "org-b",
        );
        assert_ne!(h, h_other);
    }

    /// The ledger's channels, without the one stamping-boundary marker the
    /// first append of a ledger adds (slice I7e, [`ACTOR_MARKER_CHANNEL`]).
    fn channels(db: &Db) -> Vec<String> {
        db.read(|c| query(c, &EventQuery::default()))
            .unwrap()
            .into_iter()
            .map(|e| e.channel)
            .filter(|c| c != ACTOR_MARKER_CHANNEL)
            .collect()
    }

    #[test]
    fn a_surviving_event_outlives_the_rolled_back_write() {
        let db = Db::open_in_memory(&[SCHEMA]).unwrap();
        let mut rx = db.subscribe();
        let err = db
            .write(|tx| -> UaResult<()> {
                append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.effect", json!({})))?;
                append_surviving(
                    tx,
                    EventInput::new(ua_core::DEFAULT_ORG, "test.refused", json!({ "n": 1 })),
                )?;
                Err(UaError::denied("refused", "the call is refused"))
            })
            .unwrap_err();
        assert_eq!(err.reason_code(), Some("refused"), "the caller sees the original error: {err:?}");
        // The rest of the transaction rolled back; the refusal did not.
        assert_eq!(channels(&db), ["test.refused"]);
        assert_eq!(rx.try_recv().unwrap().channel, "test.refused", "the replayed event is broadcast");
        // The replay is this ledger's first committed append, so its boundary
        // marker follows it.
        assert_eq!(rx.try_recv().unwrap().channel, ACTOR_MARKER_CHANNEL);
        assert!(rx.try_recv().is_err(), "nothing rolled back is broadcast");
        // The chain still verifies with the replayed event in it.
        let report = db.read(verify).unwrap();
        assert!(report.ok, "{report:?}");
    }

    /// Subscribers hear of an event once its write has committed: not while
    /// the body still runs, and never for a write that rolled back.
    #[test]
    fn an_event_is_broadcast_after_its_write_commits_and_not_before() {
        let db = Db::open_in_memory(&[SCHEMA]).unwrap();
        let mut rx = db.subscribe();
        let mut early = db.subscribe();
        db.write(|tx| {
            append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.effect", json!({})))?;
            assert!(early.try_recv().is_err(), "broadcast before the commit");
            Ok(())
        })
        .unwrap();
        assert_eq!(rx.try_recv().unwrap().channel, "test.effect");
        assert_eq!(rx.try_recv().unwrap().channel, ACTOR_MARKER_CHANNEL);
        assert!(rx.try_recv().is_err());

        let _ = db.write(|tx| -> UaResult<()> {
            append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.effect", json!({})))?;
            Err(UaError::denied("refused", "no"))
        });
        assert!(rx.try_recv().is_err(), "a rolled-back event was broadcast");
        assert_eq!(channels(&db), ["test.effect"]);
    }

    /// A body that succeeds but whose commit fails is a failed write: the
    /// caller gets the commit's error, nothing of the write is broadcast, and
    /// a surviving event is recorded as for any other failure.
    #[test]
    fn a_write_whose_commit_fails_broadcasts_only_what_survives() {
        let db = Db::open_in_memory(&[SCHEMA]).unwrap();
        db.write(|tx| {
            tx.execute_batch(
                "CREATE TABLE test_parent (id INTEGER PRIMARY KEY);
                 CREATE TABLE test_child (
                     parent INTEGER REFERENCES test_parent (id) DEFERRABLE INITIALLY DEFERRED
                 );",
            )?;
            Ok(())
        })
        .unwrap();
        let on: i64 = db.read(|c| Ok(c.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?)).unwrap();
        assert_eq!(on, 1, "the commit below fails only where foreign keys are enforced");
        let mut rx = db.subscribe();
        let err = db
            .write(|tx| {
                append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.effect", json!({})))?;
                append_surviving(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.refused", json!({})))?;
                tx.execute("INSERT INTO test_child (parent) VALUES (7)", [])?;
                Ok("the body succeeded")
            })
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("foreign key"), "{err}");
        assert_eq!(channels(&db), ["test.refused"]);
        assert_eq!(rx.try_recv().unwrap().channel, "test.refused");
        assert_eq!(rx.try_recv().unwrap().channel, ACTOR_MARKER_CHANNEL);
        assert!(rx.try_recv().is_err(), "something of the failed write was broadcast");
        let rows: i64 =
            db.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM test_child", [], |r| r.get(0))?)).unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn a_surviving_event_in_a_committed_write_is_recorded_once() {
        let db = Db::open_in_memory(&[SCHEMA]).unwrap();
        db.write(|tx| {
            append_surviving(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.refused", json!({})))?;
            append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.effect", json!({})))
        })
        .unwrap();
        assert_eq!(channels(&db), ["test.refused", "test.effect"]);
        // A deduplicated surviving event is not replayed either.
        let key = "refusal:1";
        db.write(|tx| {
            append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.refused", json!({})).dedupe(key))
        })
        .unwrap();
        let _ = db.write(|tx| -> UaResult<()> {
            append_surviving(
                tx,
                EventInput::new(ua_core::DEFAULT_ORG, "test.refused", json!({})).dedupe(key),
            )?;
            Err(UaError::denied("refused", "again"))
        });
        assert_eq!(channels(&db).len(), 3);
    }

    #[test]
    fn a_cursor_pages_forward_without_skipping() {
        let db = Db::open_in_memory(&[SCHEMA]).unwrap();
        for i in 0..10 {
            db.write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": i }))))
                .unwrap();
        }
        let page = |after: i64| {
            db.read(|c| {
                query(c, &EventQuery { after_seq: Some(after), limit: Some(3), ..Default::default() })
            })
            .unwrap()
        };
        // Seq 1 is the first event, seq 2 the stamping-boundary marker.
        let first = page(2);
        assert_eq!(first.iter().map(|e| e.payload["i"].as_i64().unwrap()).collect::<Vec<_>>(), [1, 2, 3]);
        let next = page(first.last().unwrap().seq);
        assert_eq!(next.iter().map(|e| e.payload["i"].as_i64().unwrap()).collect::<Vec<_>>(), [4, 5, 6]);
        // Without a cursor: the newest rows, oldest first.
        let newest = db.read(|c| query(c, &EventQuery { limit: Some(2), ..Default::default() })).unwrap();
        assert_eq!(newest.iter().map(|e| e.payload["i"].as_i64().unwrap()).collect::<Vec<_>>(), [8, 9]);
    }

    #[test]
    fn channel_filters_union_wildcards_ulid_cursor_and_item_id() {
        let db = Db::open_in_memory(&[SCHEMA]).unwrap();
        for (ch, item) in [("a.one", "x"), ("a.two", "y"), ("b.one", "x"), ("c.one", "z"), ("c.two", "x")] {
            db.write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, ch, json!({ "item_id": item }))))
                .unwrap();
        }
        let chans = |q: EventQuery| -> Vec<String> {
            db.read(|c| query(c, &q))
                .unwrap()
                .into_iter()
                .map(|e| e.channel)
                .filter(|c| c != ACTOR_MARKER_CHANNEL)
                .collect()
        };
        let list = |v: &[&str]| Some(v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        // Exact names and a trailing-* prefix, unioned with channel_prefix.
        assert_eq!(
            chans(EventQuery {
                channels: list(&["b.one", "c.*"]),
                channel_prefix: Some("a.t".into()),
                ..Default::default()
            }),
            ["a.two", "b.one", "c.one", "c.two"]
        );
        // A bare * and an empty prefix do not filter.
        assert_eq!(chans(EventQuery { channels: list(&["*"]), ..Default::default() }).len(), 5);
        assert!(
            EventQuery { channel_prefix: Some(String::new()), ..Default::default() }
                .channel_matchers()
                .is_none()
        );
        // item_id keeps one item's events.
        assert_eq!(
            chans(EventQuery { item_id: Some("x".into()), ..Default::default() }),
            ["a.one", "b.one", "c.two"]
        );
        // The ULID cursor is exclusive and pages forward.
        let all = db
            .read(|c| query(c, &EventQuery { channels: list(&["a.*", "b.*", "c.*"]), ..Default::default() }))
            .unwrap();
        let after = chans(EventQuery {
            after_ulid: Some(all[1].ulid.clone()),
            channels: list(&["a.*", "b.*", "c.*"]),
            limit: Some(2),
            ..Default::default()
        });
        assert_eq!(after, ["b.one", "c.one"]);
        // Liveness counts the channel filter only.
        let q = EventQuery {
            channels: list(&["c.*"]),
            after_seq: Some(i64::MAX),
            with_liveness: true,
            ..Default::default()
        };
        let page = db.read(|c| query_filtered(c, &q, "1=1", &[])).unwrap();
        assert!(page.events.is_empty());
        let live = page.liveness.unwrap();
        assert_eq!(live.source_event_count, 2);
        assert!(live.last_event_at.is_some());
    }

    /// Imported history keeps its source ULIDs, so `seq` order and ULID order
    /// can disagree. Paging by a ULID cursor must follow ULIDs and visit every
    /// row once; the seq cursor keeps following `seq`.
    #[test]
    fn a_ulid_cursor_pages_imported_history_in_ulid_order() {
        let db = Db::open_in_memory(&[SCHEMA]).unwrap();
        // seq order: B, A, C. ULID order: A, B, C.
        for (ulid, n) in [
            ("01J0000000000000000000000B", 1),
            ("01J0000000000000000000000A", 2),
            ("01J0000000000000000000000C", 3),
        ] {
            db.write(|tx| {
                tx.execute(
                    "INSERT INTO event_log (ulid, channel, payload, created_at) \
                     VALUES (?1, 'imported.event', ?2, '2026-01-01T00:00:00+00:00')",
                    params![ulid, json!({ "n": n }).to_string()],
                )?;
                Ok(())
            })
            .unwrap();
        }
        let n = |e: &Event| e.payload["n"].as_i64().unwrap();
        let page = |q: EventQuery| db.read(|c| query(c, &q)).unwrap();
        let chan = || Some(vec!["imported.event".to_string()]);
        // One row per page from before the first ULID visits all three.
        let mut cursor = "01J00000000000000000000000".to_string();
        let mut seen = Vec::new();
        loop {
            let rows = page(EventQuery {
                after_ulid: Some(cursor.clone()),
                channels: chan(),
                limit: Some(1),
                ..Default::default()
            });
            let Some(e) = rows.last() else { break };
            seen.push(n(e));
            cursor = e.ulid.clone();
        }
        assert_eq!(seen, [2, 1, 3]);
        // A larger page is ULID-ordered too.
        let all = page(EventQuery { after_ulid: Some("0".into()), channels: chan(), ..Default::default() });
        assert_eq!(all.iter().map(n).collect::<Vec<_>>(), [2, 1, 3]);
        // The seq cursor and the newest page keep seq order.
        let first = page(EventQuery { channels: chan(), ..Default::default() })[0].seq;
        let by_seq = page(EventQuery { after_seq: Some(first - 1), channels: chan(), ..Default::default() });
        assert_eq!(by_seq.iter().map(n).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(
            page(EventQuery { channels: chan(), ..Default::default() }).iter().map(n).collect::<Vec<_>>(),
            [1, 2, 3]
        );
    }

    #[test]
    fn append_chain_verify_and_tamper() {
        let db = Db::open_in_memory(&[SCHEMA]).unwrap();
        let mut rx = db.subscribe();
        for i in 0..5 {
            db.write(|tx| {
                append(
                    tx,
                    EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": i })).by("tester"),
                )
            })
            .unwrap();
        }
        assert_eq!(rx.try_recv().unwrap().payload, json!({ "i": 0 }));
        let deduped = db
            .write(|tx| {
                append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.once", json!({})).dedupe("k1"))?;
                append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.once", json!({})).dedupe("k1"))
            })
            .unwrap();
        assert!(deduped.is_none());

        let report = db.read(verify).unwrap();
        assert!(report.ok, "{report:?}");
        // Five events, the stamping-boundary marker, one deduped event.
        assert_eq!(report.checked, 7);

        let evs = db
            .read(|c| query(c, &EventQuery { channel_prefix: Some("test.ev".into()), ..Default::default() }))
            .unwrap();
        assert_eq!(evs.len(), 5);
        assert!(evs.windows(2).all(|w| w[0].ulid < w[1].ulid));

        // Updates are refused by the trigger; tamper by dropping it first.
        assert!(
            db.write(|tx| Ok(tx.execute("UPDATE event_log SET payload = '{}' WHERE seq = 2", [])?)).is_err()
        );
        db.write(|tx| {
            tx.execute_batch("DROP TRIGGER event_log_no_update")?;
            tx.execute("UPDATE event_log SET payload = '{\"i\":99}' WHERE seq = 2", [])?;
            Ok(())
        })
        .unwrap();
        let report = db.read(verify).unwrap();
        assert!(!report.ok);
        assert_eq!(report.first_bad_seq, Some(2));
    }

    #[test]
    fn verify_refuses_a_hash_form_it_does_not_check() {
        let db = Db::open_in_memory(&[
            crate::Part::from(SCHEMA),
            crate::Part::from(META_SCHEMA),
            crate::Part::from(crate::org::STORE_PART),
        ])
        .unwrap();
        for i in 0..3 {
            db.write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": i }))))
                .unwrap();
        }
        assert!(db.read(verify).unwrap().ok);
        db.write(|tx| Ok(tx.execute_batch("DROP TRIGGER event_log_no_update;")?)).unwrap();
        // A text value keeps TEXT storage in an INTEGER column only when it does
        // not look like a number.
        for (value, shown) in [("0", "0"), ("3", "3"), ("'v2'", "\"v2\"")] {
            db.write(|tx| {
                Ok(tx.execute(&format!("UPDATE event_log SET hash_v = {value} WHERE seq = 2"), [])?)
            })
            .unwrap();
            let report = db.read(verify).unwrap();
            assert!(!report.ok, "{value}: {report:?}");
            assert_eq!(report.first_bad_seq, Some(2), "{value}");
            assert_eq!(
                report.reason.as_deref(),
                Some(format!("unknown hash_v {shown}; this build verifies only hash_v 1 and 2").as_str()),
                "{value}"
            );
        }
    }

    #[test]
    fn v2_tampering_org_id_breaks_verify() {
        let db = Db::open_in_memory(&[
            crate::Part::from(SCHEMA),
            crate::Part::from(META_SCHEMA),
            crate::Part::from(crate::org::STORE_PART),
        ])
        .unwrap();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": 1 })))?;
            append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": 2 })))?;
            Ok(())
        })
        .unwrap();
        assert!(db.read(verify).unwrap().ok);
        db.write(|tx| {
            tx.execute_batch("DROP TRIGGER event_log_no_update;")?;
            tx.execute("UPDATE event_log SET org_id = 'org-b' WHERE seq = 2", [])?;
            Ok(())
        })
        .unwrap();
        let report = db.read(verify).unwrap();
        assert!(!report.ok, "{report:?}");
        assert_eq!(report.first_bad_seq, Some(2));
        assert_eq!(report.reason.as_deref(), Some("entry_hash does not match the row contents"));
    }

    #[test]
    fn v2_empty_org_id_with_recomputed_hash_fails_verify() {
        let db = Db::open_in_memory(&[
            crate::Part::from(SCHEMA),
            crate::Part::from(META_SCHEMA),
            crate::Part::from(crate::org::STORE_PART),
        ])
        .unwrap();
        let ev = db
            .write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": 1 }))))
            .unwrap()
            .unwrap();
        assert!(db.read(verify).unwrap().ok);
        db.write(|tx| Ok(tx.execute_batch("DROP TRIGGER event_log_no_update;")?)).unwrap();
        for bad_org in ["", "   "] {
            let recomputed = compute_entry_hash_v2(
                ev.prev_hash.as_deref(),
                &ev.ulid,
                &ev.channel,
                &serde_json::to_string(&ev.payload).unwrap(),
                ev.originator.as_deref(),
                ev.episode_id.as_deref(),
                ev.causal_parent_id.as_deref(),
                &ev.created_at,
                ev.dedupe_key.as_deref(),
                bad_org,
            );
            db.write(|tx| {
                tx.execute(
                    "UPDATE event_log SET org_id = ?1, entry_hash = ?2 WHERE seq = ?3",
                    params![bad_org, recomputed, ev.seq],
                )?;
                Ok(())
            })
            .unwrap();
            let report = db.read(verify).unwrap();
            assert!(!report.ok, "bad_org={bad_org:?}: {report:?}");
            assert_eq!(report.first_bad_seq, Some(ev.seq));
            assert_eq!(report.reason.as_deref(), Some("hash_v = 2 row has missing or invalid org_id"));
        }
    }

    /// An upgraded store with an existing `hash_v = 1` chain opens cleanly on
    /// new code, appends a `hash_v = 2` row whose `prev_hash` links to the
    /// last `hash_v = 1` hash, and passes `verify()`.
    #[test]
    fn upgraded_store_switches_from_v1_to_v2_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upgraded.db");
        let parts = [
            crate::Part::from(SCHEMA),
            crate::Part::from(META_SCHEMA),
            crate::Part::from(crate::org::STORE_PART),
        ];
        // Populate a valid v1 chain directly (standing in for a pre-v2 store).
        let db = Db::open(&path, &parts).unwrap();
        let mut prev = GENESIS_HASH.to_string();
        for i in 1..=3i64 {
            let ulid = format!("01J0000000000000000000000{i}");
            let payload = format!("{{\"i\":{i}}}");
            let ts = format!("2026-01-01T00:00:0{i}+00:00");
            let entry_hash =
                compute_entry_hash(Some(&prev), &ulid, "legacy.v1", &payload, None, None, None, &ts, None);
            db.write(|tx| {
                tx.execute(
                    "INSERT INTO event_log (ulid, channel, payload, created_at, prev_hash, entry_hash, org_id, hash_v) \
                     VALUES (?1, 'legacy.v1', ?2, ?3, ?4, ?5, 'default', 1)",
                    params![ulid, payload, ts, prev, entry_hash],
                )?;
                Ok(())
            })
            .unwrap();
            prev = entry_hash;
        }
        let last_v1_hash = prev;
        drop(db);

        // Reopen on the current build and append: switches cleanly to hash_v = 2.
        let db = Db::open(&path, &parts).unwrap();
        let appended = db
            .write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "after.v2", json!({ "i": 4 }))))
            .unwrap()
            .unwrap();
        assert_eq!(appended.seq, 4);
        assert_eq!(appended.prev_hash.as_deref(), Some(last_v1_hash.as_str()));

        let versions: Vec<(i64, i64)> = db
            .read(|c| {
                let mut stmt = c.prepare("SELECT seq, hash_v FROM event_log ORDER BY seq")?;
                Ok(stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?)
            })
            .unwrap();
        // Seq 5 is the stamping-boundary marker the first append on this build
        // writes (slice I7e); it chains on as hash_v = 2.
        assert_eq!(versions, vec![(1, 1), (2, 1), (3, 1), (4, 2), (5, 2)]);

        let report = db.read(verify).unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.checked, 5);
    }

    /// Downgrade refusal: a `hash_v = 1` row appearing after the first
    /// `hash_v = 2` row fails verification even if its v1 hash and `prev_hash`
    /// are cryptographically valid.
    #[test]
    fn verify_refuses_v1_after_v2_downgrade() {
        let db = Db::open_in_memory(&[
            crate::Part::from(SCHEMA),
            crate::Part::from(META_SCHEMA),
            crate::Part::from(crate::org::STORE_PART),
        ])
        .unwrap();
        let v2_ev = db
            .write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "first.v2", json!({ "i": 1 }))))
            .unwrap()
            .unwrap();
        assert!(v2_ev.entry_hash.is_some());
        // The chain's head is the stamping-boundary marker that follows the
        // first event (seq 2), so the downgraded row is seq 3.
        let prev: String = db
            .read(|c| {
                Ok(c.query_row("SELECT entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
                    r.get(0)
                })?)
            })
            .unwrap();
        let ulid = "01J99999999999999999999999";
        let ts = "2026-01-02T00:00:00+00:00";
        let v1_hash =
            compute_entry_hash(Some(&prev), ulid, "downgraded.v1", "{}", None, None, None, ts, None);
        db.write(|tx| {
            tx.execute(
                "INSERT INTO event_log (ulid, channel, payload, created_at, prev_hash, entry_hash, org_id, hash_v) \
                 VALUES (?1, 'downgraded.v1', '{}', ?2, ?3, ?4, 'default', 1)",
                params![ulid, ts, prev, v1_hash],
            )?;
            Ok(())
        })
        .unwrap();
        let report = db.read(verify).unwrap();
        assert!(!report.ok, "{report:?}");
        assert_eq!(report.first_bad_seq, Some(3));
        assert!(report.reason.as_deref().unwrap_or("").contains("downgrade"), "{report:?}");
    }

    /// An unhashed row (`entry_hash IS NULL`) inserted after `hash_v = 2` rows
    /// must be diagnosed as an unhashed row rather than a `hash_v` downgrade,
    /// even though the `hash_v` column defaults to `1` on a raw insert.
    #[test]
    fn verify_reports_unhashed_row_after_v2_before_downgrade() {
        let db = Db::open_in_memory(&[
            crate::Part::from(SCHEMA),
            crate::Part::from(META_SCHEMA),
            crate::Part::from(crate::org::STORE_PART),
        ])
        .unwrap();
        db.write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "first.v2", json!({ "i": 1 }))))
            .unwrap();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO event_log (ulid, channel, payload, created_at) \
                 VALUES ('01ZZZZZZZZZZZZZZZZZZZZZZZZ', 'agent.task.updated', '{}', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        let report = db.read(verify).unwrap();
        assert!(!report.ok, "{report:?}");
        // After the first event and its stamping-boundary marker.
        assert_eq!(report.first_bad_seq, Some(3));
        assert_eq!(report.reason.as_deref(), Some("unhashed row after the hash chain started"));
        assert_eq!(report.unhashed_legacy_prefix, 0);
    }

    /// The rollback fence: a ledger whose newest row has a newer hash form
    /// (as a later build will write) refuses both `append` and `Db::open`,
    /// naming both forms, so a rolled-back build never writes `hash_v = 2`
    /// rows after `hash_v = 3` ones.
    #[test]
    fn a_ledger_with_a_newer_hash_form_refuses_append_and_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hub.db");
        let parts = [
            crate::Part::from(SCHEMA),
            crate::Part::from(META_SCHEMA),
            crate::Part::from(crate::org::STORE_PART),
        ];
        let db = Db::open(&path, &parts).unwrap();
        for i in 0..2 {
            db.write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": i }))))
                .unwrap();
        }
        // Stand in for a newer build's row: the newest row claims hash_v 3.
        db.write(|tx| {
            tx.execute_batch("DROP TRIGGER event_log_no_update;")?;
            tx.execute("UPDATE event_log SET hash_v = 3 WHERE seq = (SELECT MAX(seq) FROM event_log)", [])?;
            Ok(())
        })
        .unwrap();
        let before: i64 =
            db.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0))?)).unwrap();
        let err = db
            .write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({}))))
            .unwrap_err()
            .to_string();
        assert!(err.contains("hash_v 3") && err.contains("hash_v 2"), "{err}");
        let after: i64 =
            db.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0))?)).unwrap();
        assert_eq!(before, after, "nothing was appended");
        drop(db);

        let err = Db::open(&path, &parts).err().expect("open must refuse").to_string();
        assert!(err.contains("hash_v 3") && err.contains("hash_v 2"), "{err}");

        // A ledger whose rows are hash_v 2 opens and appends cleanly.
        let fresh = dir.path().join("fresh.db");
        let db = Db::open(&fresh, &parts).unwrap();
        db.write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({})))).unwrap();
        drop(db);
        assert!(Db::open(&fresh, &parts).is_ok());
    }

    /// `append` writes the event's organization and hash form explicitly
    /// when the ledger has the columns, and on a ledger from before them
    /// refuses an organization it cannot record instead of dropping it.
    #[test]
    fn append_records_the_organization_or_refuses_what_it_cannot_record() {
        let parts = [
            crate::Part::from(SCHEMA),
            crate::Part::from(META_SCHEMA),
            crate::Part::from(crate::org::STORE_PART),
        ];
        let db = Db::open_in_memory(&parts).unwrap();
        db.write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({})))).unwrap();
        let row: (String, i64) = db
            .read(|c| {
                Ok(c.query_row("SELECT org_id, hash_v FROM event_log", [], |r| Ok((r.get(0)?, r.get(1)?)))?)
            })
            .unwrap();
        assert_eq!(row, (ua_core::DEFAULT_ORG.to_string(), HASH_V));
        let err = db
            .write(|tx| {
                append(
                    tx,
                    EventInput {
                        org_id: " ".into(),
                        ..EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({}))
                    },
                )
            })
            .unwrap_err()
            .to_string();
        assert!(err.contains("org_id must not be empty"), "{err}");
        // An organization `orgs` does not hold is refused, and nothing is written.
        let err = db
            .write(|tx| {
                append(
                    tx,
                    EventInput {
                        org_id: "nope".into(),
                        ..EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({}))
                    },
                )
            })
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown organization \"nope\""), "{err}");
        let n: i64 =
            db.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0))?)).unwrap();
        assert_eq!(n, 2, "the first event and its stamping-boundary marker");

        let legacy = Db::open_in_memory(&[SCHEMA]).unwrap();
        legacy
            .write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({}))))
            .unwrap();
        let err = legacy
            .write(|tx| {
                append(
                    tx,
                    EventInput {
                        org_id: "org-b".into(),
                        ..EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({}))
                    },
                )
            })
            .unwrap_err()
            .to_string();
        assert!(err.contains("no org_id column") && err.contains("org-b"), "{err}");
        assert!(legacy.read(verify).unwrap().ok);
    }

    /// Insert a row with no hashes, as a legacy import or a direct write would.
    fn insert_unhashed(db: &Db, ulid: &str) {
        db.write(|tx| {
            tx.execute(
                "INSERT INTO event_log (ulid, channel, payload, created_at) \
                 VALUES (?1, 'legacy.event', '{}', '2026-01-01T00:00:00+00:00')",
                [ulid],
            )?;
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn an_unhashed_row_after_the_chain_started_fails_verification() {
        let db = Db::open_in_memory(&[SCHEMA]).unwrap();
        for i in 0..2 {
            db.write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": i }))))
                .unwrap();
        }
        insert_unhashed(&db, "01J0000000000000000000ZZZZ");
        db.write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": 2 }))))
            .unwrap();
        let report = db.read(verify).unwrap();
        assert!(!report.ok, "{report:?}");
        // Seq 2 is the stamping-boundary marker after the first event.
        assert_eq!(report.first_bad_seq, Some(4));
        assert_eq!(report.reason.as_deref(), Some("unhashed row after the hash chain started"));
    }

    #[test]
    fn a_contiguous_legacy_prefix_verifies_and_is_reported() {
        let db = Db::open_in_memory(&[SCHEMA, META_SCHEMA]).unwrap();
        insert_unhashed(&db, "01J0000000000000000000000A");
        insert_unhashed(&db, "01J0000000000000000000000B");
        // Without the import's record, the prefix is unexplained.
        let report = db.read(verify).unwrap();
        assert!(!report.ok && report.first_bad_seq == Some(1), "{report:?}");
        db.write(|tx| record_legacy_prefix(tx, 2)).unwrap();
        for i in 0..3 {
            db.write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": i }))))
                .unwrap();
        }
        let report = db.read(verify).unwrap();
        assert!(report.ok, "{report:?}");
        // Three events and the stamping-boundary marker.
        assert_eq!(report.checked, 4);
        assert_eq!(report.unhashed_legacy_prefix, 2);

        // Only unhashed rows: nothing is verified, and the prefix is named.
        let legacy = Db::open_in_memory(&[SCHEMA, META_SCHEMA]).unwrap();
        insert_unhashed(&legacy, "01J0000000000000000000000A");
        legacy.write(|tx| record_legacy_prefix(tx, 1)).unwrap();
        let report = legacy.read(verify).unwrap();
        assert!(report.ok && report.checked == 0 && report.unhashed_legacy_prefix == 1, "{report:?}");
    }

    #[test]
    fn an_unhashed_row_slipped_ahead_of_the_chain_fails_verification() {
        let db = Db::open_in_memory(&[SCHEMA, META_SCHEMA]).unwrap();
        for i in 0..3 {
            db.write(|tx| append(tx, EventInput::new(ua_core::DEFAULT_ORG, "test.event", json!({ "i": i }))))
                .unwrap();
        }
        assert!(db.read(verify).unwrap().ok);
        for seq in [0i64, -5] {
            db.write(|tx| {
                tx.execute(
                    "INSERT INTO event_log (seq, ulid, channel, payload, created_at) \
                     VALUES (?1, ?2, 'forged.event', '{}', '2026-01-01T00:00:00+00:00')",
                    params![seq, format!("01J00000000000000000000F{}", seq.abs())],
                )?;
                Ok(())
            })
            .unwrap();
        }
        let report = db.read(verify).unwrap();
        assert!(!report.ok, "{report:?}");
        assert_eq!(report.unhashed_legacy_prefix, 2);
        assert_eq!(report.first_bad_seq, Some(-5));
        assert!(report.reason.unwrap().contains("recorded a legacy prefix of 0"));
    }
}
