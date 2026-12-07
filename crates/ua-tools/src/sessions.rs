//! Profile bindings per (identity, client session) and the profile tools.

use rusqlite::{OptionalExtension, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Profile, UaError, UaResult};
use ua_store::SchemaPart;

use crate::hub::Hub;
use crate::registry::{Registry, ToolCtx, tool};

pub const SCHEMA: SchemaPart = SchemaPart {
    name: "sessions.v1",
    sql: "
CREATE TABLE IF NOT EXISTS session_profiles (
    identity TEXT NOT NULL,
    session_key TEXT NOT NULL,
    profile TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (identity, session_key)
);
",
};

/// Managed agent tokens, stored as SHA-256 hashes.
pub const TOKENS_SCHEMA: SchemaPart = SchemaPart {
    name: "tokens.v1",
    sql: "
CREATE TABLE IF NOT EXISTS agent_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_label TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    hash_algo TEXT NOT NULL DEFAULT 'sha256',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','rotated','revoked','expired')),
    issued_at TEXT NOT NULL,
    expires_at TEXT,
    rotated_from INTEGER REFERENCES agent_tokens(id) ON DELETE SET NULL,
    rotated_at TEXT,
    revoked_at TEXT,
    issued_by TEXT,
    note TEXT
);
CREATE INDEX IF NOT EXISTS idx_agent_tokens_label ON agent_tokens(agent_label, status);
",
};

/// The profile an identity of organization `org` gets when nothing is
/// activated. The hub configuration's `[profiles]` map is the default
/// organization's (`docs/organization.md`, Profiles); another
/// organization's agent gets `developer` until agents carry a default
/// profile of their own. A configured profile no identity may hold
/// (`acp-session`; config loading refuses it) resolves to `public`, never to
/// the broad default.
pub fn default_profile(hub: &Hub, org: &str, label: &str) -> Profile {
    if org != ua_core::DEFAULT_ORG {
        return Profile::Developer;
    }
    match hub.cfg().profiles.get(label).and_then(|p| p.parse::<Profile>().ok()) {
        Some(p) if p.assignable() => p,
        Some(_) => Profile::Public,
        None => Profile::Developer,
    }
}

/// The profile that governs agent `label` of organization `org` now: the
/// policy file's `profile_defaults` overlay when it names the label and may
/// apply (never wider than the code default), else [`default_profile`],
/// whatever the overlay's rank. `None` when the policy file cannot be
/// loaded; callers then fail closed.
///
/// The one lookup behind a run credential's tools beyond `acp-session`
/// ([`crate::grant::DISPATCH_RUN_TOOLS`]): the mint and every verify
/// (`node_queue::credentials::run_ceiling`, which also decides what the
/// tool list shows) and the registry's admission all read it, so a demoted
/// agent's run credential loses what the agent itself lost.
pub fn effective_profile(hub: &Hub, org: &str, label: &str) -> Option<Profile> {
    let code_default = default_profile(hub, org, label);
    match hub.cfg().policy_file.as_deref().map(crate::policy::load) {
        None => Some(code_default),
        Some(Ok(p)) => {
            let names = crate::builtin_registry_shared().all().map(|t| t.name);
            Some(crate::policy::overlay_profile(&p, label, code_default, names).unwrap_or(code_default))
        }
        Some(Err(_)) => None,
    }
}

/// The profile currently bound to (identity, session) in organization
/// `org`, else the default. Another organization's binding of the same
/// label and session key is never read.
pub fn resolve_profile(hub: &Hub, org: &str, label: &str, session_key: Option<&str>) -> Profile {
    resolve_profile_for(hub, org, label, None, session_key)
}

/// [`resolve_profile`] for a caller whose credential is bound to agent id
/// `agent_id` (slice I7a): its binding is read **by that id**
/// (`session_profiles.principal_kind` / `principal_id`), so a renamed agent
/// keeps the profile it activated, and a label another principal held
/// before never hands that principal's binding over. A caller with no
/// principal id (a person until memberships exist, an anonymous caller, a
/// legacy credential) reads by label, as before.
pub fn resolve_profile_for(
    hub: &Hub,
    org: &str,
    label: &str,
    agent_id: Option<&str>,
    session_key: Option<&str>,
) -> Profile {
    let bound = session_key.and_then(|key| {
        hub.db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT profile FROM session_profiles WHERE org_id = ?3 AND session_key = ?2 AND CASE \
                     WHEN ?4 IS NULL THEN identity = ?1 ELSE principal_kind = 'agent' AND principal_id = ?4 END \
                     ORDER BY updated_at DESC LIMIT 1",
                    params![label, key, org, agent_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()?)
            })
            .ok()
            .flatten()
    });
    bound
        .and_then(|p| p.parse::<Profile>().ok())
        .filter(|p| p.assignable())
        .unwrap_or_else(|| default_profile(hub, org, label))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActivateArgs {
    /// Profile name, e.g. `research` or `reviewer`. Legacy names are accepted.
    pub profile: String,
}

fn status(ctx: &ToolCtx) -> Value {
    let c: &Caller = &ctx.caller;
    json!({
        "profile": c.profile.as_str(),
        "identity": c.label,
        "kind": c.kind,
        "session_scoped": c.session_key.is_some(),
        "enforced": c.enforce_profile,
        "default_profile": default_profile(&ctx.hub, &c.org_id, &c.label).as_str(),
        "transport": c.transport,
    })
}

async fn bind(ctx: ToolCtx, profile: Option<Profile>) -> UaResult<Value> {
    let Some(key) = ctx.caller.session_key.clone() else {
        return Err(UaError::invalid("profile changes need a client session; this caller has none"));
    };
    let label = ctx.caller.label.clone();
    let org = ctx.caller.org_id.clone();
    if let Some(p) = profile {
        let default = default_profile(&ctx.hub, &org, &label);
        let escalates = p.rank() > default.rank();
        if escalates && ctx.caller.kind != ActorKind::Human {
            return Err(UaError::denied(
                "profile_escalation",
                format!("only a human may activate {p}, which is above the default {default}"),
            ));
        }
    }
    let now = ua_core::time::now();
    let (label2, org2) = (label.clone(), org.clone());
    // A reset clears this principal's bindings for the session by its id
    // (every label it held), as [`resolve_profile_for`] reads them.
    let agent_id = match ctx.caller.principal() {
        Some((ua_core::PrincipalKind::Agent, id)) => Some(id.to_string()),
        _ => None,
    };
    let reserved = crate::families::agents::Reserved::of(ctx.hub.cfg());
    ctx.hub
        .db()
        .write_async(move |tx| {
            let org = org2;
            crate::families::agents::require_org(tx, &org)?;
            crate::families::agents::require_label_free(tx, &reserved, &org, &label2)?;
            // Another organization's binding of this label and key is never
            // changed. The `session_profiles_org_no_move` guard aborts the
            // upsert's insert before its conflict branch can no-op, and a
            // trigger cannot tell `INSERT OR REPLACE` from `ON CONFLICT DO
            // UPDATE`. The abort means the same as the no-op (`n == 0` below),
            // so it answers the same way.
            let n = match profile {
                Some(p) => match tx.execute(
                    "INSERT INTO session_profiles (org_id, identity, session_key, profile, updated_at) \
                     VALUES (?5, ?1, ?2, ?3, ?4) \
                     ON CONFLICT(identity, session_key) DO UPDATE SET profile = excluded.profile, \
                     updated_at = excluded.updated_at WHERE session_profiles.org_id = excluded.org_id",
                    params![label2, key, p.as_str(), now, org],
                ) {
                    Ok(n) => n,
                    Err(e) if crate::families::agents::is_org_no_move(&e) => {
                        return Err(crate::families::agents::label_taken(&label2));
                    }
                    Err(e) => return Err(e.into()),
                },
                None => tx.execute(
                    "DELETE FROM session_profiles WHERE org_id = ?3 AND session_key = ?2 AND CASE \
                     WHEN ?4 IS NULL THEN identity = ?1 ELSE principal_kind = 'agent' AND principal_id = ?4 END",
                    params![label2, key, org, agent_id],
                )?,
            };
            // Another organization's binding of this label and key (a label
            // that organization registered after the binding was made) is
            // never changed: the label is taken.
            if profile.is_some() && n == 0 {
                return Err(crate::families::agents::label_taken(&label2));
            }
            crate::families::agents::emit(
                tx,
                &org,
                "agent.profile.changed",
                json!({
                    "identity": crate::families::plans::ledger_text(&org, &label2),
                    "profile": profile.map(Profile::as_str),
                }),
                &label2,
                None,
            )?;
            Ok(())
        })
        .await?;
    let effective = profile.unwrap_or_else(|| default_profile(&ctx.hub, &org, &label));
    Ok(
        json!({ "ok": true, "profile": effective.as_str(), "note": "applies to calls from this session from now on" }),
    )
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "profile_status",
            "Report the caller's verified identity and active profile.",
            |ctx: ToolCtx, _: NoArgs| async move { Ok(status(&ctx)) },
        )
        .family("profiles")
        .read_only(),
    );
    r.add(
        tool(
            "profile_activate",
            "Switch this session to another profile. Agents may only move to a profile no more privileged than their default.",
            |ctx: ToolCtx, a: ActivateArgs| async move {
                let p: Profile = a.profile.parse().map_err(UaError::invalid)?;
                if !p.assignable() {
                    return Err(UaError::denied(
                        "profile_reserved",
                        format!("profile {p} is reserved for session credentials and cannot be activated"),
                    ));
                }
                bind(ctx, Some(p)).await
            },
        )
        .family("profiles"),
    );
    r.add(
        tool(
            "profile_reset",
            "Return this session to the identity's default profile.",
            |ctx: ToolCtx, _: NoArgs| async move { bind(ctx, None).await },
        )
        .family("profiles"),
    );
}
