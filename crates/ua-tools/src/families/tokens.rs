//! Credentials: managed agent tokens, OAuth grants and browser sessions.
//!
//! This family owns the tables behind every hub credential except the static
//! `agent_tokens` list in configuration:
//!
//! - `oauth.v1`: the OAuth 2.1 authorization server (clients, pending consent
//!   requests, authorization codes, access and refresh tokens, and one
//!   `oauth_grants` row per approved sign-in, called a session below).
//! - `ui_auth.v1`: Control Center browser sessions, one-time login links,
//!   passkeys and in-flight WebAuthn ceremonies.
//!
//! Every token, code, session id and link is stored as a SHA-256 hex digest;
//! raw values exist only in the response that hands them out.
//!
//! Tools:
//! - `agent_token_issue` / `agent_token_rotate`: human-only. The caller
//!   supplies the token value; the hub stores its digest and returns
//!   metadata, never the value. `ua token issue` is the one path that mints
//!   and prints a value.
//! - `agent_token_revoke`: human-only. Ends one token by its id; the agent's
//!   other tokens keep working. `ua token revoke-id` is the same on the host.
//! - `agent_token_list`: metadata rows.
//! - `oauth_device_manage`: list OAuth sessions, or revoke one session or
//!   every session of an identity (revoke needs a one-time human approval).

use rusqlite::{OptionalExtension, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{UaError, UaResult};
use ua_store::{EventInput, SchemaPart, WriteTx, ledger};

use crate::approvals::{self, GateOutcome};
use crate::families::managed_secrets::config_fingerprint;
use crate::families::plans::ledger_text;
use crate::registry::{Registry, ToolCtx, tool};

pub const OAUTH_SCHEMA: SchemaPart = SchemaPart {
    name: "oauth.v1",
    sql: "
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT,
    redirect_uris TEXT NOT NULL DEFAULT '[]',
    grant_types TEXT NOT NULL DEFAULT '[\"authorization_code\",\"refresh_token\"]',
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
    secret_hash TEXT,
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    last_used_at TEXT
);
CREATE TABLE IF NOT EXISTS oauth_requests (
    id_hash TEXT PRIMARY KEY,
    session_hash TEXT NOT NULL,
    client_id TEXT NOT NULL,
    params TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash TEXT PRIMARY KEY,
    family_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    scope TEXT NOT NULL,
    resource TEXT NOT NULL,
    subject TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);
CREATE TABLE IF NOT EXISTS oauth_grants (
    family_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    client_name TEXT,
    subject TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    grant_type TEXT NOT NULL,
    scope TEXT NOT NULL,
    resource TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    revoked_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_subject ON oauth_grants(subject);
CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('access','refresh')),
    family_id TEXT NOT NULL REFERENCES oauth_grants(family_id) ON DELETE CASCADE,
    client_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    scope TEXT NOT NULL,
    resource TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','rotated','revoked')),
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_family ON oauth_tokens(family_id, kind, status);
",
};

pub const UI_AUTH_SCHEMA: SchemaPart = SchemaPart {
    name: "ui_auth.v1",
    sql: "
CREATE TABLE IF NOT EXISTS ui_sessions (
    id_hash TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    csrf TEXT NOT NULL,
    method TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT,
    user_agent TEXT,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_ui_sessions_label ON ui_sessions(label);
CREATE TABLE IF NOT EXISTS login_links (
    token_hash TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);
CREATE TABLE IF NOT EXISTS passkeys (
    cred_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    name TEXT,
    passkey TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_passkeys_label ON passkeys(label);
CREATE TABLE IF NOT EXISTS webauthn_states (
    id_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('register','login')),
    label TEXT NOT NULL,
    session_hash TEXT,
    state TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ui_keys (
    name TEXT PRIMARY KEY,
    key_hex TEXT NOT NULL,
    created_at TEXT NOT NULL
);
",
};

/// `oauth_codes(family_id)`, an additive part beside `oauth.v1` (gate 1
/// follow-up, hub #2864): the grant's code lookups scan this table by
/// `family_id` — `identity.v1.tools.credentials`' `oauth_codes_family_id_rehome`
/// check runs that scan once per grant insert, and the code is never purged,
/// so the table only grows. `oauth_codes` carries no organization of its own
/// (its grant does, `docs/identity-migration.md` I5a), so no organization
/// part adds an organization column to it and no no-move guard covers it: it
/// is not a tenant table by the `_org_immutable` rule, and this part therefore
/// does not interact with the guard sweep registered last.
///
/// It is a released part now: never edit it. A change is a new part.
pub const CODES_FAMILY_INDEX: SchemaPart = SchemaPart {
    name: "oauth.v2.codes_family_index",
    sql: "CREATE INDEX IF NOT EXISTS oauth_codes_family_id ON oauth_codes(family_id);",
};

pub fn schema_parts() -> Vec<SchemaPart> {
    vec![OAUTH_SCHEMA, CODES_FAMILY_INDEX, UI_AUTH_SCHEMA]
}

/// `organization.v1.tools.ui_sessions` (slice M1 of
/// `docs/identity-migration.md`): a Control Center session is a grant, and
/// the grant carries the organization (`docs/organization.md`, Scoping per
/// subsystem), so `ui_sessions` gets `org_id NOT NULL DEFAULT 'default'`
/// with the generated `_org_exists`, `_org_immutable` and no-move triggers.
/// Every existing session is the default organization's (no other
/// organization can sign in to the Control Center today), and the login
/// writer names `'default'`. Reads do not change until M2 chooses a
/// membership at login. Registered by `ua-tools` after the people parts.
pub const UI_SESSIONS_TENANT_PART: ua_store::Procedure =
    ua_store::org::tenant_part("organization.v1.tools.ui_sessions", &["ui_sessions"]);

/// `organization.v2.tools.ui_auth` (slice M1): `user_id` on the four
/// Control Center credential tables, the person (`users.id`) a session,
/// login link, passkey or WebAuthn ceremony is for. Nullable, and written by
/// no writer yet: login binds by the configured label until M2 chooses a
/// membership, and no path creates a user (enrolment stays closed, hub
/// `#2800`). There is no fill trigger and no backfill, by design: a person
/// is never resolved from a name (`docs/organization.md`, *People*: login
/// goes by credential, never by name).
///
/// - A set `user_id` names a `users` row (the foreign key), and on a session
///   a membership of that user in the session's organization
///   (`ui_sessions_user_id_member`, on insert and on any change of the id).
/// - Once set it never changes (`<table>_user_id_immutable`): a credential
///   issued to one person never moves to another. A `NULL` may be set once.
/// - An index per table for M2's revocations (a removed membership revokes
///   that organization's sessions and the user's links).
///
/// **Invariant until M2:** no code path may read `ui_sessions.user_id`
/// before M2's check that a session's `user_id` is the member its `label`
/// names in the session's organization lands. Nothing reads the column
/// today; the first M2 change that logs a person in must add that check in
/// the same change, before any read.
///
/// Needs `organization.v2.people` and [`UI_SESSIONS_TENANT_PART`] first.
/// It is a released part once merged: never edit it. A change is a new part.
pub const UI_AUTH_USERS_PART: SchemaPart = SchemaPart {
    name: "organization.v2.tools.ui_auth",
    sql: "
ALTER TABLE ui_sessions ADD COLUMN user_id TEXT REFERENCES users(id);
ALTER TABLE login_links ADD COLUMN user_id TEXT REFERENCES users(id);
ALTER TABLE passkeys ADD COLUMN user_id TEXT REFERENCES users(id);
ALTER TABLE webauthn_states ADD COLUMN user_id TEXT REFERENCES users(id);
CREATE INDEX idx_ui_sessions_org_user ON ui_sessions (org_id, user_id);
CREATE INDEX idx_login_links_user ON login_links (user_id);
CREATE INDEX idx_passkeys_user ON passkeys (user_id);
CREATE INDEX idx_webauthn_states_user ON webauthn_states (user_id);
CREATE TRIGGER ui_sessions_user_id_member BEFORE INSERT ON ui_sessions
WHEN NEW.user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM org_memberships m
    WHERE m.org_id = NEW.org_id AND m.user_id = NEW.user_id)
BEGIN SELECT RAISE(ABORT, 'ui_sessions.user_id has no membership in the session''s organization'); END;
CREATE TRIGGER ui_sessions_user_id_member_update BEFORE UPDATE OF user_id, org_id ON ui_sessions
WHEN NEW.user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM org_memberships m
    WHERE m.org_id = NEW.org_id AND m.user_id = NEW.user_id)
BEGIN SELECT RAISE(ABORT, 'ui_sessions.user_id has no membership in the session''s organization'); END;
CREATE TRIGGER ui_sessions_user_id_immutable BEFORE UPDATE OF user_id ON ui_sessions
WHEN OLD.user_id IS NOT NULL AND NEW.user_id IS NOT OLD.user_id
BEGIN SELECT RAISE(ABORT, 'a credential''s user_id cannot change'); END;
CREATE TRIGGER login_links_user_id_immutable BEFORE UPDATE OF user_id ON login_links
WHEN OLD.user_id IS NOT NULL AND NEW.user_id IS NOT OLD.user_id
BEGIN SELECT RAISE(ABORT, 'a credential''s user_id cannot change'); END;
CREATE TRIGGER passkeys_user_id_immutable BEFORE UPDATE OF user_id ON passkeys
WHEN OLD.user_id IS NOT NULL AND NEW.user_id IS NOT OLD.user_id
BEGIN SELECT RAISE(ABORT, 'a credential''s user_id cannot change'); END;
CREATE TRIGGER webauthn_states_user_id_immutable BEFORE UPDATE OF user_id ON webauthn_states
WHEN OLD.user_id IS NOT NULL AND NEW.user_id IS NOT OLD.user_id
BEGIN SELECT RAISE(ABORT, 'a credential''s user_id cannot change'); END;
",
};

/// `oauth.v3.grant_approver_user_id` (hub #2909): records the immutable
/// approving person (`users.id`) on `oauth_grants` beside the display-name
/// `approved_by` column so `ua login-revoke --oauth-grants` revokes a person's
/// grants unambiguously across renames and name reuse, even when a label
/// changes hands within the same second.
///
/// Nullable for legacy rows created before this part and for non-human
/// `client_credentials` grants (`approved_by = 'configuration'`). When set,
/// the approver must hold a membership in the grant's organization and the id
/// is immutable once written.
///
/// Needs `organization.v2.people` and `identity.v1.tools.credentials`
/// (`oauth_grants.org_id`) first. Released once merged: never edit it.
pub const OAUTH_GRANT_APPROVER_PART: SchemaPart = SchemaPart {
    name: "oauth.v3.grant_approver_user_id",
    sql: "
ALTER TABLE oauth_grants ADD COLUMN approved_by_user_id TEXT REFERENCES users(id);
CREATE INDEX idx_oauth_grants_approver_user ON oauth_grants (approved_by_user_id);
CREATE TRIGGER oauth_grants_approved_by_user_id_member BEFORE INSERT ON oauth_grants
WHEN NEW.approved_by_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM org_memberships m
    WHERE m.org_id = NEW.org_id AND m.user_id = NEW.approved_by_user_id)
BEGIN SELECT RAISE(ABORT, 'oauth_grants.approved_by_user_id has no membership in the grant''s organization'); END;
CREATE TRIGGER oauth_grants_approved_by_user_id_member_update BEFORE UPDATE OF approved_by_user_id, org_id ON oauth_grants
WHEN NEW.approved_by_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM org_memberships m
    WHERE m.org_id = NEW.org_id AND m.user_id = NEW.approved_by_user_id)
BEGIN SELECT RAISE(ABORT, 'oauth_grants.approved_by_user_id has no membership in the grant''s organization'); END;
CREATE TRIGGER oauth_grants_approved_by_user_id_immutable BEFORE UPDATE OF approved_by_user_id ON oauth_grants
WHEN OLD.approved_by_user_id IS NOT NULL AND NEW.approved_by_user_id IS NOT OLD.approved_by_user_id
BEGIN SELECT RAISE(ABORT, 'a grant''s approved_by_user_id cannot change'); END;
",
};

/// `oauth.v4.grant_last_used_at` (#3353): records when an OAuth grant last
/// authenticated an API/MCP call or refreshed a token so `oauth_device_manage`
/// and the Control Center can display last use per active sign-in.
///
/// Released once merged: never edit it.
pub const OAUTH_GRANT_LAST_USED_PART: SchemaPart = SchemaPart {
    name: "oauth.v4.grant_last_used_at",
    sql: "ALTER TABLE oauth_grants ADD COLUMN last_used_at TEXT;",
};

/// SHA-256 hex digest: how every credential in this family is stored.
pub fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// What a presented managed token resolves to (slice I7a of
/// `docs/identity-migration.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSubject {
    /// The label the caller acts under: for a token bound by id, the label
    /// its agent holds now, whatever label the token row recorded.
    pub label: String,
    /// The token's organization (`agent_tokens.org_id`), which is its
    /// agent's.
    pub org_id: String,
    /// The agent the token is bound to (`agent_tokens.agent_id`); `None` for
    /// a legacy row whose id is still `NULL`.
    pub agent_id: Option<String>,
    /// The label the token row recorded (`agent_tokens.agent_label`), which
    /// differs from [`Self::label`] once its agent is renamed: label refusals
    /// (retirement) apply to both names.
    pub recorded: String,
}

/// The identity a presented managed token resolves to, when the token is
/// active and unexpired.
///
/// A token bound to an agent id resolves **by that id**: to the agent row
/// holding it, under the label that row holds now, so a renamed agent keeps
/// its tokens. The row must be in the token's own organization; a token
/// whose agent row is gone (forgotten) or in another organization is
/// refused (`None`). A token whose id is still `NULL` (a legacy row I6 could
/// not resolve) resolves by its recorded label, as before, and carries no
/// id: there is no label fallback for the id (open question 15). Either way
/// the caller acts in the token's own organization, whatever another
/// organization holds under the same label, and a token outside the default
/// organization is refused while hub configuration reserves its label
/// ([`crate::families::agents::Reserved::refuses`]).
pub fn resolve_managed_token(
    c: &rusqlite::Connection,
    reserved: &crate::families::agents::Reserved,
    presented: &str,
) -> UaResult<Option<TokenSubject>> {
    let row: Option<(String, String, Option<String>)> = c
        .query_row(
            "SELECT agent_label, org_id, agent_id FROM agent_tokens WHERE token_hash = ?1 AND status = 'active' \
             AND (expires_at IS NULL OR expires_at > ?2)",
            params![digest(presented), ua_core::time::now()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((recorded, org, agent_id)) = row else { return Ok(None) };
    let label = match &agent_id {
        Some(id) => match ua_store::principal_ids::agent_by_id(c, id)? {
            Some(agent) if agent.org_id == org => agent.label,
            Some(_) => {
                tracing::warn!(
                    "a managed token's agent id names another organization's agent; the token is refused"
                );
                return Ok(None);
            }
            None => {
                tracing::warn!("a managed token's agent id names no agent (forgotten); the token is refused");
                return Ok(None);
            }
        },
        None => recorded.clone(),
    };
    if reserved.refuses(&org, &label) {
        tracing::warn!(
            "a managed token outside the default organization names a configuration-reserved label; the token is \
             refused"
        );
        return Ok(None);
    }
    Ok(Some(TokenSubject { label, org_id: org, agent_id, recorded }))
}

/// The agent a static configuration token names: the **default**
/// organization's agent row holding `label` (hub configuration is the
/// default organization's, §6), by its id, or `None` when no default row
/// holds the label yet or the row has no id. Slice I7a: the resolver sets
/// the caller's principal from it, once per request.
pub fn static_token_agent_id(c: &rusqlite::Connection, label: &str) -> UaResult<Option<String>> {
    crate::families::agents::holder_id(c, ua_core::DEFAULT_ORG, label)
}

/// Minimum length of a caller-supplied agent token.
const MIN_TOKEN_LEN: usize = 32;
const STATUSES: &[&str] = &["active", "rotated", "revoked", "expired"];

fn require_human_caller(caller: &ua_core::Caller, tool: &str) -> UaResult<()> {
    if ua_org::authz::human(caller) {
        Ok(())
    } else {
        Err(UaError::denied("human_only", format!("{tool} may only be called by a verified human")))
    }
}

fn require_human(ctx: &ToolCtx, tool: &str) -> UaResult<()> {
    require_human_caller(&ctx.caller, tool)
}

fn require_human_issue(_: &ua_core::Config, caller: &ua_core::Caller, _args: &Value) -> UaResult<()> {
    require_human_caller(caller, "agent_token_issue")
}

fn require_human_rotate(_: &ua_core::Config, caller: &ua_core::Caller, _args: &Value) -> UaResult<()> {
    require_human_caller(caller, "agent_token_rotate")
}

/// Human only, and a positive id: a malformed call is refused before it can
/// park an approval.
fn require_human_revoke(_: &ua_core::Config, caller: &ua_core::Caller, args: &Value) -> UaResult<()> {
    require_human_caller(caller, "agent_token_revoke")?;
    match args.get("token_id").and_then(Value::as_i64) {
        Some(id) => check_token_id(id),
        // A missing or mistyped id is the typed arguments' refusal.
        None => Ok(()),
    }
}

fn check_token_id(token_id: i64) -> UaResult<()> {
    if token_id < 1 {
        return Err(UaError::invalid("token_id must be a positive integer"));
    }
    Ok(())
}

pub fn is_human_label(cfg: &ua_core::Config, label: &str) -> bool {
    ua_org::authz::person_labels(cfg).any(|h| h.eq_ignore_ascii_case(label))
}

fn check_value(value: &str) -> UaResult<()> {
    if value.len() < MIN_TOKEN_LEN {
        return Err(UaError::invalid(format!("token value must be at least {MIN_TOKEN_LEN} characters")));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(UaError::invalid("token value may not contain whitespace"));
    }
    // OAuth tokens and session credentials are recognized by prefix; a
    // managed token must not look like one.
    if value.starts_with("uao_") || value.starts_with("uar_") || value.starts_with("uas_") {
        return Err(UaError::invalid("token value may not start with an OAuth or session credential prefix"));
    }
    Ok(())
}

/// When a managed token issued now with `ttl_days` expires; `None` never does.
/// The one expiry rule: `agent_token_issue`, `agent_token_rotate` and
/// `ua token issue --ttl-days` all use it.
pub fn expires_at(ttl_days: Option<u32>) -> UaResult<Option<String>> {
    match ttl_days {
        None => Ok(None),
        Some(0) => Err(UaError::invalid("ttl_days must be positive")),
        Some(d) => {
            let ts = jiff::Timestamp::now()
                .checked_add(jiff::SignedDuration::from_hours(i64::from(d) * 24))
                .map_err(|e| UaError::invalid(e.to_string()))?;
            Ok(Some(ua_core::time::format_ts(ts)))
        }
    }
}

fn token_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "token_id": r.get::<_, i64>("id")?,
        "agent_label": r.get::<_, String>("agent_label")?,
        "token_hash": r.get::<_, String>("token_hash")?,
        "status": r.get::<_, String>("status")?,
        "issued_at": r.get::<_, String>("issued_at")?,
        "expires_at": r.get::<_, Option<String>>("expires_at")?,
        "rotated_from": r.get::<_, Option<i64>>("rotated_from")?,
        "rotated_at": r.get::<_, Option<String>>("rotated_at")?,
        "revoked_at": r.get::<_, Option<String>>("revoked_at")?,
        "issued_by": r.get::<_, Option<String>>("issued_by")?,
        "note": r.get::<_, Option<String>>("note")?,
    }))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IssueArgs {
    /// Identity the token authenticates as.
    pub agent_label: String,
    /// The token value (at least 32 characters). Only its SHA-256 digest is
    /// stored; it is never returned.
    pub value: String,
    /// Days until the token expires. Omit for no expiry.
    pub ttl_days: Option<u32>,
    /// Free-text note shown in listings.
    pub note: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RotateArgs {
    /// Identity whose newest active token is replaced.
    pub agent_label: String,
    /// The new token value (at least 32 characters). Only its digest is stored.
    pub new_value: String,
    /// Days until the new token expires. Omit for no expiry.
    pub ttl_days: Option<u32>,
    /// Free-text note shown in listings.
    pub note: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeArgs {
    /// The id of the one token to revoke, as `agent_token_issue` and
    /// `agent_token_list` return it.
    #[schemars(range(min = 1))]
    pub token_id: i64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    /// Only tokens of this identity.
    pub agent_label: Option<String>,
    /// Only tokens with this status: active, rotated, revoked or expired.
    pub status: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceArgs {
    /// `list` (read-only) or `revoke` (needs a one-time human approval).
    #[serde(default = "default_action")]
    pub action: String,
    /// Revoke: the session id from `list`.
    pub session_id: Option<String>,
    /// Revoke: every live session of this identity.
    pub identity: Option<String>,
}

/// What an approval of `agent_token_issue` / `agent_token_rotate` binds:
/// every argument except the token value, which is replaced by a keyed
/// fingerprint (see [`config_fingerprint`]) and its length. The value itself
/// never reaches the approvals table.
fn token_gate_payload(value_field: &'static str) -> impl Fn(&ua_core::Config, &Value) -> Value {
    move |cfg, args| {
        let value = args.get(value_field).and_then(Value::as_str).unwrap_or("");
        let mut out = args.as_object().cloned().unwrap_or_default();
        out.remove(value_field);
        out.insert("value_fingerprint".into(), json!(config_fingerprint(cfg, value)));
        out.insert("value_bytes".into(), json!(value.len()));
        Value::Object(out)
    }
}

fn issue_gate_payload(cfg: &ua_core::Config, args: &Value) -> Value {
    token_gate_payload("value")(cfg, args)
}

fn rotate_gate_payload(cfg: &ua_core::Config, args: &Value) -> Value {
    token_gate_payload("new_value")(cfg, args)
}

fn default_action() -> String {
    "list".into()
}

/// Insert a managed token for `label`, an agent of organization `org`. A
/// label hub configuration reserves is refused outside the default
/// organization (`label_reserved`), and a person's label is
/// refused (managed agent tokens never mint a person's credential): a
/// configured human identity (`human_label`) or, read here, a membership's
/// name in `org` (slice M2b), before anything is written.
#[allow(clippy::too_many_arguments)]
fn insert_token(
    tx: &rusqlite::Transaction<'_>,
    cfg: &ua_core::Config,
    reserved: &crate::families::agents::Reserved,
    org: &str,
    label: &str,
    hash: &str,
    expires: Option<&str>,
    by: &str,
    note: Option<&str>,
    rotated_from: Option<i64>,
) -> UaResult<(i64, String)> {
    crate::families::agents::require_org(tx, org)?;
    crate::families::agents::require_label_free(tx, reserved, org, label)?;
    if ua_org::people::reserved_agent_subject(tx, cfg, org, label)? {
        return Err(UaError::denied(
            "human_label_refused",
            format!(
                "agent tokens cannot be issued for human identity {label:?}; use `ua token issue` on the hub host instead"
            ),
        ));
    }
    let now = ua_core::time::now();
    let dup: bool = tx
        .query_row("SELECT 1 FROM agent_tokens WHERE token_hash = ?1", [hash], |_| Ok(true))
        .optional()?
        .unwrap_or(false);
    if dup {
        return Err(UaError::conflict("that token value is already registered; choose a new one"));
    }
    tx.execute(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, expires_at, rotated_from, \
         issued_by, note) VALUES (?8, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![label, hash, now, expires, rotated_from, by, note, org],
    )?;
    Ok((tx.last_insert_rowid(), now))
}

/// Revoke the one managed token `token_id` of organization `org`, recorded as
/// done by `by`. Shared by `agent_token_revoke` and `ua token revoke-id`; each
/// derives `org` and `by` itself, never from the request.
///
/// Returns whether this call revoked it. A token that is missing, another
/// organization's, or already rotated, revoked or expired reads the same
/// (`false`) and records nothing, so neither a retry nor the loser of a race
/// adds a second event. No other token, session credential or OAuth sign-in
/// of the agent is touched.
pub fn revoke_token_by_id(tx: &mut WriteTx<'_>, org: &str, token_id: i64, by: &str) -> UaResult<bool> {
    check_token_id(token_id)?;
    let at = ua_core::time::now();
    let Some(row) = ua_store::principal_ids::revoke_active_token(tx, org, token_id, &at)? else {
        return Ok(false);
    };
    crate::families::agents::emit_for_org(
        tx,
        org,
        "agent.token.revoked",
        json!({
            "agent": row.agent_label,
            "agent_id": row.agent_id,
            "token_ids": [token_id],
            "count": 1,
            "revoked_at": at,
        }),
        by,
        None,
    )?;
    Ok(true)
}

/// Resolve the Control Center browser session fence for credential writes
/// (`agent_token_issue`, `agent_token_rotate`, `agent_token_revoke`). A verified user
/// principal (`PrincipalKind::User`, set only by Control Center cookie
/// sessions) must carry a matching `UiSessionFence`; if the task-local fence
/// is missing or names a different user, fail closed with `Unauthenticated`
/// rather than treating the call as non-cookie.
fn cookie_session_fence(caller: &ua_core::Caller) -> UaResult<Option<crate::people::UiSessionFence>> {
    match (crate::people::current_ui_session(), caller.principal()) {
        (Some(fence), Some((ua_core::PrincipalKind::User, uid))) if uid != fence.user_id => {
            Err(UaError::Unauthenticated("cookie session fence does not match caller principal".into()))
        }
        (Some(fence), _) => Ok(Some(fence)),
        (None, Some((ua_core::PrincipalKind::User, _))) => {
            Err(UaError::Unauthenticated("cookie session fence missing for user credential write".into()))
        }
        (None, _) if caller.principal_kind == Some(ua_core::PrincipalKind::User) => {
            Err(UaError::Unauthenticated("cookie session fence missing for user credential write".into()))
        }
        (None, _) => Ok(None),
    }
}

async fn issue(ctx: ToolCtx, a: IssueArgs) -> UaResult<Value> {
    require_human(&ctx, "agent_token_issue")?;
    let label = a.agent_label.trim().to_string();
    if label.is_empty() {
        return Err(UaError::invalid("agent_label must not be empty"));
    }
    check_value(&a.value)?;
    let hash = digest(&a.value);
    let expires = expires_at(a.ttl_days)?;
    let by = ctx.caller.label.clone();
    let org = ctx.caller.org_id.clone();
    let reserved = crate::families::agents::Reserved::of(ctx.hub.cfg());
    let ui_fence = cookie_session_fence(&ctx.caller)?;
    let hub = ctx.hub.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            if let Some(fence) = &ui_fence {
                crate::people::require_live_hub_owner_session(tx, hub.cfg(), fence)?;
            }
            let (id, issued_at) = insert_token(
                tx,
                hub.cfg(),
                &reserved,
                &org,
                &label,
                &hash,
                expires.as_deref(),
                &by,
                a.note.as_deref(),
                None,
            )?;
            crate::families::agents::emit(
                tx,
                &org,
                "agent.token.issued",
                json!({ "agent": ledger_text(&org, &label), "token_id": id }),
                &by,
                None,
            )?;
            Ok(json!({
                "ok": true,
                "token_id": id,
                "agent_label": label,
                "token_hash": hash,
                "issued_at": issued_at,
                "expires_at": expires,
            }))
        })
        .await
}

async fn rotate(ctx: ToolCtx, a: RotateArgs) -> UaResult<Value> {
    require_human(&ctx, "agent_token_rotate")?;
    let label = a.agent_label.trim().to_string();
    if label.is_empty() {
        return Err(UaError::invalid("agent_label must not be empty"));
    }
    check_value(&a.new_value)?;
    let hash = digest(&a.new_value);
    let expires = expires_at(a.ttl_days)?;
    let by = ctx.caller.label.clone();
    let org = ctx.caller.org_id.clone();
    let reserved = crate::families::agents::Reserved::of(ctx.hub.cfg());
    let ui_fence = cookie_session_fence(&ctx.caller)?;
    let hub = ctx.hub.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            if let Some(fence) = &ui_fence {
                crate::people::require_live_hub_owner_session(tx, hub.cfg(), fence)?;
            }
            let bound_prev = match crate::families::agents::holder_id(tx, &org, &label)? {
                Some(aid) => ua_store::principal_ids::latest_active_token_id_for_agent(tx, &org, &aid)?,
                None => None,
            };
            let previous: Option<i64> = match bound_prev {
                Some(id) => Some(id),
                None => tx
                    .query_row(
                        "SELECT id FROM agent_tokens WHERE org_id = ?2 \
                         AND agent_id IS NULL AND agent_label = ?1 COLLATE NOCASE AND status = 'active' \
                         ORDER BY issued_at DESC, id DESC LIMIT 1",
                        [&label, &org],
                        |r| r.get(0),
                    )
                    .optional()?,
            };
            let (id, issued_at) = insert_token(
                tx,
                hub.cfg(),
                &reserved,
                &org,
                &label,
                &hash,
                expires.as_deref(),
                &by,
                a.note.as_deref(),
                previous,
            )?;
            if let Some(prev) = previous {
                tx.execute(
                    "UPDATE agent_tokens SET status = 'rotated', rotated_at = ?2 WHERE id = ?1 AND org_id = ?3",
                    params![prev, issued_at, org],
                )?;
            }
            crate::families::agents::emit(
                tx,
                &org,
                "agent.token.rotated",
                json!({ "agent": ledger_text(&org, &label), "previous_token_id": previous, "new_token_id": id }),
                &by,
                None,
            )?;
            Ok(json!({
                "ok": true,
                "agent_label": label,
                "previous_token_id": previous,
                "new_token_id": id,
                "new_token_hash": hash,
                "issued_at": issued_at,
                "expires_at": expires,
                "rotated_at": previous.map(|_| issued_at.clone()),
            }))
        })
        .await
}

async fn revoke(ctx: ToolCtx, a: RevokeArgs) -> UaResult<Value> {
    require_human(&ctx, "agent_token_revoke")?;
    let token_id = a.token_id;
    let by = ctx.caller.label.clone();
    let org = ctx.caller.org_id.clone();
    let ui_fence = cookie_session_fence(&ctx.caller)?;
    let hub = ctx.hub.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            if let Some(fence) = &ui_fence {
                crate::people::require_live_hub_owner_session(tx, hub.cfg(), fence)?;
            }
            let revoked = revoke_token_by_id(tx, &org, token_id, &by)?;
            Ok(json!({ "token_id": token_id, "revoked": revoked }))
        })
        .await
}

async fn list(ctx: ToolCtx, a: ListArgs) -> UaResult<Value> {
    if let Some(s) = &a.status
        && !STATUSES.contains(&s.as_str())
    {
        return Err(UaError::invalid(format!("status must be one of {}", STATUSES.join(", "))));
    }
    let org = ctx.caller.org_id.clone();
    ctx.hub
        .db()
        .read_async(move |c| {
            let mut rows: Vec<Value> = if let Some(lbl) = a.agent_label.as_deref()
                && let Some(aid) = crate::families::agents::holder_id(c, &org, lbl)?
            {
                ua_store::principal_ids::list_tokens_by_agent_id(
                    c,
                    &org,
                    &aid,
                    a.status.as_deref(),
                    token_row,
                )?
            } else {
                Vec::new()
            };
            let mut stmt = c.prepare(
                "SELECT * FROM agent_tokens WHERE org_id = ?3 \
                 AND (?1 IS NULL OR (agent_id IS NULL AND agent_label = ?1 COLLATE NOCASE)) \
                 AND (?2 IS NULL OR status = ?2) ORDER BY issued_at DESC, id DESC",
            )?;
            let extra: Vec<Value> = stmt
                .query_map(params![a.agent_label, a.status, org], token_row)?
                .collect::<Result<_, _>>()?;
            if rows.is_empty() {
                rows = extra;
            } else if !extra.is_empty() {
                rows.extend(extra);
                rows.sort_by(|x, y| {
                    let kx = (x["issued_at"].as_str().unwrap_or(""), x["id"].as_i64().unwrap_or(0));
                    let ky = (y["issued_at"].as_str().unwrap_or(""), y["id"].as_i64().unwrap_or(0));
                    ky.cmp(&kx)
                });
            }
            Ok(json!({ "count": rows.len(), "tokens": rows }))
        })
        .await
}

/// Live OAuth sessions (grants with an unexpired, unrevoked token) of
/// organization `org` (`oauth_grants.org_id`, slice I5a). Slice I7a scopes
/// the read: another organization's caller never sees the default
/// organization's sign-ins (every grant is the default's today).
pub fn list_oauth_sessions(c: &rusqlite::Connection, org: &str) -> UaResult<Vec<Value>> {
    let now = ua_core::time::now();
    let mut stmt = c.prepare(
        "SELECT g.family_id, g.client_id, g.client_name, g.subject, g.approved_by, g.grant_type, g.scope, \
                g.resource, g.created_at, MAX(t.expires_at) AS live_until, g.last_used_at \
         FROM oauth_grants g JOIN oauth_tokens t ON t.family_id = g.family_id \
         WHERE g.org_id = ?2 AND g.revoked_at IS NULL AND t.status = 'active' AND t.expires_at > ?1 \
         GROUP BY g.family_id ORDER BY g.created_at DESC",
    )?;
    let rows = stmt
        .query_map(params![now, org], |r| {
            Ok(json!({
                "session_id": r.get::<_, String>(0)?,
                "client_id": r.get::<_, String>(1)?,
                "client_name": r.get::<_, Option<String>>(2)?,
                "identity": r.get::<_, String>(3)?,
                "approved_by": r.get::<_, String>(4)?,
                "grant_type": r.get::<_, String>(5)?,
                "scope": r.get::<_, String>(6)?,
                "resource": r.get::<_, String>(7)?,
                "created_at": r.get::<_, String>(8)?,
                "live_until": r.get::<_, String>(9)?,
                "last_used_at": r.get::<_, Option<String>>(10)?,
            }))
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Revoke one grant family: the grant row, every token in it (marked
/// revoked) and every authorization code of it (removed). Returns the
/// number of tokens revoked.
pub fn revoke_family(tx: &rusqlite::Transaction<'_>, family_id: &str, reason: &str) -> UaResult<usize> {
    let now = ua_core::time::now();
    tx.execute(
        "UPDATE oauth_grants SET revoked_at = ?2, revoked_reason = ?3 WHERE family_id = ?1 AND revoked_at IS NULL",
        params![family_id, now, reason],
    )?;
    let n = tx.execute(
        "UPDATE oauth_tokens SET status = 'revoked', revoked_at = ?2 WHERE family_id = ?1 AND status != 'revoked'",
        params![family_id, now],
    )?;
    // The grant's authorization codes go with it (hub #2850 item 4): an
    // unexchanged code of a revoked grant must not mint tokens into it, and
    // no code keeps naming the grant's family and subject id afterwards.
    ua_store::principal_ids::drop_grant_codes(tx, family_id)?;
    Ok(n)
}

async fn device_manage(ctx: ToolCtx, a: DeviceArgs) -> UaResult<Value> {
    match crate::routes::action_of("oauth_device_manage", Some(&a.action))? {
        "list" => {
            let org = ctx.caller.org_id.clone();
            let sessions = ctx.hub.db().read_async(move |c| list_oauth_sessions(c, &org)).await?;
            Ok(json!({
                "oauth_enabled": ctx.hub.cfg().oauth_enabled,
                "session_count": sessions.len(),
                "sessions": sessions,
            }))
        }
        "revoke" => {
            let session_id = a.session_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let identity = a.identity.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if session_id.is_some() == identity.is_some() {
                return Err(UaError::invalid("revoke needs exactly one of session_id or identity"));
            }
            let payload = json!({ "action": "revoke", "session_id": session_id, "identity": identity });
            let ui_fence = cookie_session_fence(&ctx.caller)?;
            let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
            let actor = ctx.caller.label.clone();
            let org = ctx.caller.org_id.clone();

            enum RevokeOutcome {
                Done(Value),
                Pending(i64),
                Denied(i64, Option<String>),
            }

            let outcome = ctx
                .hub
                .db()
                .write_async(move |tx| {
                    // Verified org operators (hub owners in `default`, active `org_owner`
                    // in another organization) hold the same revoke authority as
                    // `login-revoke` / `approval_resolve` and revoke directly in one
                    // transaction (with live cookie-session fencing for browser sessions).
                    // All other callers pass through the existing one-time approval gate.
                    if ua_org::authz::holds_org_operator(tx, hub.cfg(), &caller, &org)? {
                        if let Some(fence) = &ui_fence {
                            crate::people::require_live_org_operator_session(tx, hub.cfg(), fence)?;
                        }
                    } else {
                        match approvals::gate(tx, hub.cfg(), &caller, "oauth_device_manage", &payload)? {
                            GateOutcome::Pass { .. } => {}
                            GateOutcome::Pending { approval_id } => {
                                return Ok(RevokeOutcome::Pending(approval_id));
                            }
                            GateOutcome::Denied { approval_id, reason } => {
                                return Ok(RevokeOutcome::Denied(approval_id, reason));
                            }
                        }
                    }

                    // Only the caller's own organization's grants (slice I7a).
                    let families: Vec<String> = {
                        let mut stmt = tx.prepare(
                            "SELECT family_id FROM oauth_grants WHERE org_id = ?3 AND revoked_at IS NULL \
                             AND ((?1 IS NOT NULL AND family_id = ?1) OR (?2 IS NOT NULL AND subject = ?2))",
                        )?;
                        stmt.query_map(params![session_id, identity, org], |r| r.get(0))?
                            .collect::<Result<_, _>>()?
                    };
                    let mut tokens = 0;
                    for f in &families {
                        tokens += revoke_family(tx, f, "operator_revoke")?;
                    }
                    ledger::append(
                        tx,
                        EventInput::new(
                            &org,
                            "agent.oauth.sessions_revoked",
                            json!({ "session_id": session_id, "identity": identity, "sessions": families.len() }),
                        )
                        .by(actor.clone()),
                    )?;
                    Ok(RevokeOutcome::Done(json!({
                        "ok": true,
                        "revoked_sessions": families.len(),
                        "revoked_tokens": tokens,
                        "session_ids": families,
                    })))
                })
                .await?;

            match outcome {
                RevokeOutcome::Done(v) => Ok(v),
                RevokeOutcome::Pending(approval_id) => {
                    Err(UaError::ApprovalRequired { tool: "oauth_device_manage".into(), approval_id })
                }
                RevokeOutcome::Denied(approval_id, reason) => Err(UaError::denied(
                    "approval_denied",
                    format!("approval {approval_id} was denied: {}", reason.unwrap_or_default()),
                )),
            }
        }
        other => Err(crate::routes::unhandled("oauth_device_manage", other)),
    }
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "agent_token_issue",
            "Register a bearer token for an agent identity. Human only. The caller supplies the value; the hub \
             stores its SHA-256 digest and returns metadata, never the value. It authenticates from the next request.",
            |ctx: ToolCtx, a: IssueArgs| issue(ctx, a),
        )
        .pre_gate(require_human_issue)
        .gate_payload(issue_gate_payload)
        .secret_args()
        .family("tokens"),
    );
    r.add(
        tool(
            "agent_token_rotate",
            "Replace an identity's newest active token with a new value. Human only. The old token stops \
             authenticating at once; the new row links to it. Returns metadata, never the value.",
            |ctx: ToolCtx, a: RotateArgs| rotate(ctx, a),
        )
        .pre_gate(require_human_rotate)
        .gate_payload(rotate_gate_payload)
        .secret_args()
        .family("tokens"),
    );
    r.add(
        tool(
            "agent_token_revoke",
            "Revoke one managed agent token by its id (from agent_token_issue or agent_token_list). Human only. \
             It stops authenticating from the next request; the agent's other tokens and sign-ins keep working. \
             `revoked` is false when no active token of this organization has that id.",
            |ctx: ToolCtx, a: RevokeArgs| revoke(ctx, a),
        )
        .pre_gate(require_human_revoke)
        .family("tokens"),
    );
    r.add(
        tool(
            "agent_token_list",
            "List managed agent-token metadata (digests, status, dates). Never returns token values.",
            |ctx: ToolCtx, a: ListArgs| list(ctx, a),
        )
        .family("tokens")
        .read_only(),
    );
    r.add(
        tool(
            "oauth_device_manage",
            "List signed-in OAuth sessions (remote MCP clients), or revoke one session (`session_id`) or every \
             session of an identity. Verified organization operators revoke directly; other callers need a \
             one-time human approval (their first call returns an approval id).",
            |ctx: ToolCtx, a: DeviceArgs| device_manage(ctx, a),
        )
        .handler_may_gate(crate::HandlerGate::Actions(&["revoke"]))
        .family("tokens"),
    );
}
