//! Profile bindings per (identity, client session) and the profile tools.

use rusqlite::{OptionalExtension, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Profile, UaError, UaResult};
use ua_store::SchemaPart;
use ua_store::session_profiles::{SessionProfilesRead, SessionProfilesWrite, SqliteSessionProfiles};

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

/// Pure in-memory default profile lookup against a preloaded `catalog`
/// (zero SQLite reads; safe inside DB closures and async admission paths).
pub fn default_profile_with_catalog(
    cfg: &ua_core::Config,
    catalog: &ua_core::ProfileCatalog,
    org: &str,
    label: &str,
) -> Profile {
    if org != ua_core::DEFAULT_ORG {
        return Profile::Developer;
    }
    let Some(raw) = cfg.profiles.get(label) else {
        return Profile::Developer;
    };
    if let Some(resolved) = catalog.resolve_name_for_org(org, raw) {
        if resolved.id.assignable() {
            return resolved.id.clone();
        }
        return Profile::Public;
    }
    Profile::Custom(raw.trim().to_string())
}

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
    let Some(raw) = hub.cfg().profiles.get(label) else {
        return Profile::Developer;
    };
    hub.org_profile_catalog(org)
        .map(|catalog| default_profile_with_catalog(hub.cfg(), &catalog, org, label))
        .unwrap_or_else(|_| Profile::Custom(raw.trim().to_string()))
}

/// Pure in-memory counterpart of [`effective_profile`] using a preloaded
/// `catalog` (zero SQLite reads).
pub fn effective_profile_with_catalog(
    cfg: &ua_core::Config,
    catalog: &ua_core::ProfileCatalog,
    org: &str,
    label: &str,
) -> Option<Profile> {
    let code_default = default_profile_with_catalog(cfg, catalog, org, label);
    catalog.resolve_for_org(org, &code_default)?;
    match cfg.policy_file.as_deref().map(crate::policy::load) {
        None => Some(code_default),
        Some(Ok(p)) => match crate::policy::overlay_profile(catalog, org, &p, label, &code_default) {
            Ok(Some(overlay)) => Some(overlay),
            Ok(None) => Some(code_default),
            Err(_) => None,
        },
        Some(Err(_)) => None,
    }
}

/// Pure in-memory counterpart of [`effective_resolved_profile`] using a
/// preloaded `catalog` (zero SQLite reads).
pub fn effective_resolved_profile_with_catalog(
    cfg: &ua_core::Config,
    catalog: &ua_core::ProfileCatalog,
    org: &str,
    label: &str,
) -> Option<ua_core::ResolvedProfile> {
    let id = effective_profile_with_catalog(cfg, catalog, org, label)?;
    catalog.resolve_for_org(org, &id).cloned()
}

/// The profile that governs agent `label` of organization `org` now: the
/// policy file's `profile_defaults` overlay when it names the label and may
/// apply (exact subset of the code default), else [`default_profile`]. `None`
/// when the policy file or org profile catalog cannot be loaded or names an
/// unknown profile; callers then fail closed.
///
/// The one lookup behind a run credential's tools beyond `acp-session`
/// ([`crate::grant::DISPATCH_RUN_TOOLS`]): the mint and every verify
/// (`node_queue::credentials::run_ceiling`, which also decides what the
/// tool list shows) and the registry's admission all read it, so a demoted
/// agent's run credential loses what the agent itself lost.
pub fn effective_profile(hub: &Hub, org: &str, label: &str) -> Option<Profile> {
    let catalog = hub.org_profile_catalog(org).ok()?;
    effective_profile_with_catalog(hub.cfg(), &catalog, org, label)
}

/// Resolved capability set for [`effective_profile`].
pub fn effective_resolved_profile(hub: &Hub, org: &str, label: &str) -> Option<ua_core::ResolvedProfile> {
    let catalog = hub.org_profile_catalog(org).ok()?;
    effective_resolved_profile_with_catalog(hub.cfg(), &catalog, org, label)
}

/// The profile currently bound to (identity, session) in organization
/// `org`, else the default. Another organization's binding of the same
/// label and session key is never read.
pub fn resolve_profile(hub: &Hub, org: &str, label: &str, session_key: Option<&str>) -> Profile {
    resolve_profile_for(hub, org, label, None, session_key)
}

const SELECT_BY_IDENTITY: &str = "SELECT profile FROM session_profiles \
    WHERE identity = ?1 AND session_key = ?2 AND org_id = ?3";

const DELETE_BY_IDENTITY: &str = "DELETE FROM session_profiles \
    WHERE identity = ?1 AND session_key = ?2 AND org_id = ?3";

fn read_bound_profile(
    c: &rusqlite::Connection,
    org: &str,
    label: &str,
    agent_id: Option<&str>,
    key: &str,
) -> UaResult<Option<String>> {
    match agent_id {
        Some(aid) => SqliteSessionProfiles::new(c).find_session_profile_by_agent_id(org, aid, key),
        None => Ok(c
            .query_row(SELECT_BY_IDENTITY, params![label, key, org], |r| r.get::<_, String>(0))
            .optional()?),
    }
}

/// Parse an explicit session profile binding against `catalog` and the
/// organization's `orgs.allowed_profiles` admission list.
///
/// **Fail closed on broken or disallowed bound profiles:** when `bound` is
/// `Some(raw)` and `raw` no longer resolves in `catalog`, or is no longer in
/// `orgs.allowed_profiles`, keep an unresolvable profile id so admission denies
/// (`UnknownProfile`) rather than silently falling back to the wider
/// `default_profile`.
fn parse_bound_profile_with_catalog(
    cfg: &ua_core::Config,
    catalog: &ua_core::ProfileCatalog,
    org: &str,
    label: &str,
    bound: Option<String>,
    allowed: Option<&[String]>,
) -> Profile {
    match bound {
        None => default_profile_with_catalog(cfg, catalog, org, label),
        Some(raw) => {
            let trimmed = raw.trim();
            if let Ok(resolved) = catalog.resolve_assignable_for_org(org, trimmed) {
                let admitted = allowed.is_some_and(|list| list.iter().any(|a| a == resolved.id.as_str()));
                if admitted { resolved.id.clone() } else { Profile::Custom("__profile_not_allowed".into()) }
            } else {
                Profile::parse_id(trimmed).unwrap_or_else(|_| Profile::Custom(trimmed.to_string()))
            }
        }
    }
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
    let Ok((bound, allowed, catalog)) = hub.db().read(|c| {
        let bound = match session_key {
            Some(key) => read_bound_profile(c, org, label, agent_id, key)?,
            None => None,
        };
        let allowed = match bound.as_deref() {
            Some(_) => {
                Some(ua_store::org::OrgRead::allowed_profiles(&mut ua_store::org::SqliteOrg::new(c), org)?)
            }
            None => None,
        };
        let catalog = hub.org_profile_catalog_on_conn(c, org)?;
        Ok((bound, allowed, catalog))
    }) else {
        return Profile::Custom("__profile_catalog_unavailable".into());
    };
    parse_bound_profile_with_catalog(hub.cfg(), &catalog, org, label, bound, allowed.as_deref())
}

/// Async counterpart of [`resolve_profile_for`] so async request paths run the
/// SQLite lookup (binding, `orgs.allowed_profiles`, and org profile catalog on
/// one connection) on the blocking pool instead of a Tokio worker thread.
pub async fn resolve_profile_for_async(
    hub: &Hub,
    org: &str,
    label: &str,
    agent_id: Option<&str>,
    session_key: Option<&str>,
) -> Profile {
    let hub_c = hub.clone();
    let org_c = org.to_string();
    let label_c = label.to_string();
    let agent_id_c = agent_id.map(str::to_string);
    let key_c = session_key.map(str::to_string);
    let Ok((bound, allowed, catalog)) = hub
        .db()
        .read_async(move |c| {
            let bound = match key_c.as_deref() {
                Some(key) => read_bound_profile(c, &org_c, &label_c, agent_id_c.as_deref(), key)?,
                None => None,
            };
            let allowed = match bound.as_deref() {
                Some(_) => Some(ua_store::org::OrgRead::allowed_profiles(
                    &mut ua_store::org::SqliteOrg::new(c),
                    &org_c,
                )?),
                None => None,
            };
            let catalog = hub_c.org_profile_catalog_on_conn(c, &org_c)?;
            Ok((bound, allowed, catalog))
        })
        .await
    else {
        return Profile::Custom("__profile_catalog_unavailable".into());
    };
    parse_bound_profile_with_catalog(hub.cfg(), &catalog, org, label, bound, allowed.as_deref())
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
    let default = if ua_org::authz::ordinary_person(c) {
        c.profile.clone()
    } else {
        default_profile(&ctx.hub, &c.org_id, &c.label)
    };
    json!({
        "profile": c.profile.as_str(),
        "identity": c.label,
        "kind": c.kind,
        "session_scoped": c.session_key.is_some(),
        "enforced": c.enforce_profile,
        "default_profile": default.as_str(),
        "transport": c.transport,
    })
}

async fn bind(ctx: ToolCtx, target: Option<Profile>) -> UaResult<Value> {
    if ua_org::authz::ordinary_person(&ctx.caller) {
        return Err(UaError::denied(
            "profile_not_bindable",
            "organization members' profiles come from their role and cannot be changed or reset with profile tools",
        ));
    }
    let Some(key) = ctx.caller.session_key.clone() else {
        return Err(UaError::invalid("profile changes need a client session; this caller has none"));
    };
    let label = ctx.caller.label.clone();
    let org = ctx.caller.org_id.clone();
    let is_human = ctx.caller.kind == ActorKind::Human;
    let now = ua_core::time::now();
    let (label2, org2) = (label.clone(), org.clone());
    // A reset clears this principal's bindings for the session by its id
    // (every label it held), as [`resolve_profile_for`] reads them.
    let agent_id = match ctx.caller.principal() {
        Some((ua_core::PrincipalKind::Agent, id)) => Some(id.to_string()),
        _ => None,
    };
    let reserved = crate::families::agents::Reserved::of(ctx.hub.cfg());
    let target_for_tx = target.clone();
    let hub_for_tx = ctx.hub.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            let org = org2;
            crate::families::agents::require_org(tx, &org)?;
            crate::families::agents::require_label_free(tx, &reserved, &org, &label2)?;
            if let Some(p) = target_for_tx.as_ref() {
                if !p.assignable() {
                    return Err(UaError::denied(
                        "profile_reserved",
                        format!("profile {p} is reserved for session credentials and cannot be activated"),
                    ));
                }
                let allowed =
                    ua_store::org::OrgRead::allowed_profiles(&mut ua_store::org::SqliteOrg::new(tx), &org)?;
                if !allowed.iter().any(|a| a == p.as_str()) {
                    return Err(UaError::denied(
                        "profile_not_allowed",
                        format!("profile {p} is not admitted in organization {org}'s allowed_profiles"),
                    ));
                }
                let catalog = hub_for_tx.org_profile_catalog_on_conn(tx, &org)?;
                if catalog.resolve_for_org(&org, p).is_none() {
                    return Err(UaError::invalid(format!("unknown profile {:?}", p.as_str())));
                }
                let default = default_profile_with_catalog(hub_for_tx.cfg(), &catalog, &org, &label2);
                let escalates = !catalog.is_subset_of_for_org(&org, p, &default);
                if escalates && !is_human {
                    return Err(UaError::denied(
                        "profile_escalation",
                        format!(
                            "only a human may activate {p}, which is not a capability subset of the default {default}"
                        ),
                    ));
                }
            }
            // Another organization's binding of this label and key is never
            // changed. The `session_profiles_org_no_move` guard aborts the
            // upsert's insert before its conflict branch can no-op, and a
            // trigger cannot tell `INSERT OR REPLACE` from `ON CONFLICT DO
            // UPDATE`. The abort means the same as the no-op (`n == 0` below),
            // so it answers the same way.
            let n = match target_for_tx.as_ref() {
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
                None => match agent_id.as_deref() {
                    Some(aid) => tx.delete_session_profile_by_agent_id(&org, aid, &key)?,
                    None => tx.execute(DELETE_BY_IDENTITY, params![label2, key, org])?,
                },
            };
            // Another organization's binding of this label and key (a label
            // that organization registered after the binding was made) is
            // never changed: the label is taken.
            if target_for_tx.is_some() && n == 0 {
                return Err(crate::families::agents::label_taken(&label2));
            }
            crate::families::agents::emit(
                tx,
                &org,
                "agent.profile.changed",
                json!({
                    "identity": crate::families::plans::ledger_text(&org, &label2),
                    "profile": target_for_tx.as_ref().map(Profile::as_str),
                }),
                &label2,
                None,
            )?;
            Ok(())
        })
        .await?;
    let effective = target.unwrap_or_else(|| default_profile(&ctx.hub, &org, &label));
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
            "Switch this session to another profile. Agents may only move to a profile whose capabilities are a subset of their default.",
            |ctx: ToolCtx, a: ActivateArgs| async move {
                let p = Profile::parse_id(a.profile.trim()).map_err(UaError::invalid)?;
                if !p.assignable() {
                    return Err(UaError::denied(
                        "profile_reserved",
                        format!("profile {p} is reserved for session credentials and cannot be activated"),
                    ));
                }
                let catalog = ctx.hub.org_profile_catalog_async(&ctx.caller.org_id).await?;
                let Some(resolved) = catalog.resolve_for_org(&ctx.caller.org_id, &p) else {
                    return Err(UaError::invalid(format!("unknown profile {:?}", a.profile)));
                };
                let id = resolved.id.clone();
                bind(ctx, Some(id)).await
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

#[cfg(test)]
mod tests {
    use super::*;
    use ua_core::{Config, PrincipalKind, identity::Transport};

    fn explain(hub: &Hub, sql: &str, args: &[&dyn rusqlite::ToSql]) -> String {
        hub.db()
            .read(|c| {
                let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let rows = stmt.query_map(args, |r| r.get::<_, String>(3))?.collect::<Result<Vec<_>, _>>()?;
                Ok(rows.join(" | "))
            })
            .unwrap()
    }

    #[tokio::test]
    async fn resolve_and_delete_split_branches_use_expected_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path());
        cfg.human_identities = vec!["operator".into()];
        let hub = Hub::in_memory(cfg).unwrap();
        let reg = crate::builtin_registry();
        let org = ua_core::DEFAULT_ORG;

        // Verify EXPLAIN QUERY PLAN (without ANALYZE) for both SELECT and DELETE branches.
        let sel_none = explain(&hub, SELECT_BY_IDENTITY, &[&"operator", &"s1", &org]);
        assert!(
            sel_none.contains("sqlite_autoindex_session_profiles_1")
                && sel_none.contains("identity=?")
                && sel_none.contains("session_key=?"),
            "None SELECT branch must seek PRIMARY KEY (identity, session_key): {sel_none}"
        );
        assert!(
            !sel_none.contains("TEMP B-TREE"),
            "None SELECT branch must not sort with a temp B-tree: {sel_none}"
        );

        let sel_some =
            explain(&hub, ua_store::session_profiles::SELECT_BY_AGENT_ID, &[&org, &"agent-id-1", &"s1"]);
        assert!(
            sel_some.contains("idx_session_profiles_org_principal_id")
                && sel_some.contains("org_id=?")
                && sel_some.contains("principal_kind=?")
                && sel_some.contains("principal_id=?"),
            "Some SELECT branch must bind idx_session_profiles_org_principal_id: {sel_some}"
        );

        let del_none = explain(&hub, DELETE_BY_IDENTITY, &[&"operator", &"s1", &org]);
        assert!(
            del_none.contains("sqlite_autoindex_session_profiles_1")
                && del_none.contains("identity=?")
                && del_none.contains("session_key=?"),
            "None DELETE branch must seek PRIMARY KEY (identity, session_key): {del_none}"
        );

        let del_some =
            explain(&hub, ua_store::session_profiles::DELETE_BY_AGENT_ID, &[&org, &"agent-id-1", &"s1"]);
        assert!(
            del_some.contains("idx_session_profiles_org_principal_id")
                && del_some.contains("org_id=?")
                && del_some.contains("principal_kind=?")
                && del_some.contains("principal_id=?"),
            "Some DELETE branch must bind idx_session_profiles_org_principal_id: {del_some}"
        );

        // Functional verification of the None branch (human caller without agent_id).
        let human = Caller {
            label: "operator".into(),
            kind: ActorKind::Human,
            profile: Profile::Coordinator,
            enforce_profile: true,
            session_key: Some("s-human".into()),
            transport: Transport::Mcp,
            org_id: org.into(),
            principal_kind: None,
            principal_id: None,
        };
        reg.call(&hub, &human, "profile_activate", json!({ "profile": "research" })).await.unwrap();
        assert_eq!(resolve_profile_for(&hub, org, "operator", None, Some("s-human")), Profile::Research);
        assert_eq!(
            resolve_profile_for_async(&hub, org, "operator", None, Some("s-human")).await,
            Profile::Research
        );
        assert_eq!(resolve_profile_for_async(&hub, org, "operator", None, None).await, Profile::Developer);
        reg.call(&hub, &human, "profile_reset", json!({})).await.unwrap();
        assert_eq!(
            resolve_profile_for_async(&hub, org, "operator", None, Some("s-human")).await,
            Profile::Developer
        );

        // Functional verification of the Some(agent_id) branch, including rename and reset.
        let agent_id = hub
            .db()
            .write(|tx| {
                let now = ua_core::time::now();
                let id = "ag-test-1";
                tx.execute(
                    "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                     VALUES (?1, 'builder-1', ?3, ?3, ?2)",
                    params![org, id, now],
                )?;
                Ok(id.to_string())
            })
            .unwrap();
        let agent = Caller {
            label: "builder-1".into(),
            kind: ActorKind::Agent,
            profile: Profile::Coordinator,
            enforce_profile: true,
            session_key: Some("s-agent".into()),
            transport: Transport::Mcp,
            org_id: org.into(),
            principal_kind: Some(PrincipalKind::Agent),
            principal_id: Some(agent_id.clone()),
        };
        reg.call(&hub, &agent, "profile_activate", json!({ "profile": "research" })).await.unwrap();
        assert_eq!(
            resolve_profile_for(&hub, org, "builder-1", Some(&agent_id), Some("s-agent")),
            Profile::Research
        );
        assert_eq!(
            resolve_profile_for_async(&hub, org, "builder-1", Some(&agent_id), Some("s-agent")).await,
            Profile::Research
        );
        // Cross-org isolation: another org must not observe this org's agent_id binding.
        assert_eq!(
            resolve_profile_for_async(&hub, "org-b", "builder-1", Some(&agent_id), Some("s-agent")).await,
            Profile::Developer
        );
        // After a rename, agent_id still resolves the binding while the new label alone does not.
        hub.db()
            .write({
                let aid = agent_id.clone();
                move |tx| {
                    tx.execute("UPDATE agents SET label = 'builder-1-new' WHERE agent_id = ?1", [&aid])?;
                    Ok(())
                }
            })
            .unwrap();
        assert_eq!(
            resolve_profile_for_async(&hub, org, "builder-1-new", Some(&agent_id), Some("s-agent")).await,
            Profile::Research
        );
        assert_eq!(
            resolve_profile_for_async(&hub, org, "builder-1-new", None, Some("s-agent")).await,
            Profile::Developer
        );
        // Reset by agent_id removes the row written under the old label.
        let renamed_agent = Caller { label: "builder-1-new".into(), ..agent };
        reg.call(&hub, &renamed_agent, "profile_reset", json!({})).await.unwrap();
        assert_eq!(
            resolve_profile_for_async(&hub, org, "builder-1-new", Some(&agent_id), Some("s-agent")).await,
            Profile::Developer
        );
        let remaining: i64 = hub
            .db()
            .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM session_profiles", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(remaining, 0);
    }
}
