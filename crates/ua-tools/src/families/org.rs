//! Organization registry and settings tools. Argument structs and the call into `ua-org`.
//!
//! Tools: `org_registry_read`, `org_office_register`, `org_role_register`,
//! `org_seat_register`, `org_service_register`, `org_settings_update`.
//!
//! The organization is the caller's, never a tool argument: a request that
//! names `org_id` is refused with the other unknown fields. Every read and
//! write is scoped to `ctx.caller.org_id`. Registry writes require a hub owner
//! in the default organization or a person session holding at least `org_admin`
//! in `ctx.caller.org_id` (`org_owner` for `org_settings_update`) via
//! `ua_org::authz::require_org_operator`; `org_role_register` and
//! `org_settings_update` are always gated, so changing roles or remote-embedder
//! egress policy needs a one-time human approval. Registering grants no profile
//! and no approval.
//!
//! A role grant and a seat are bound to the agent their label names when they
//! are written (slice I7d of `docs/identity-migration.md`): [`holder`] reads
//! the id of the agent of the caller's organization that holds the label now,
//! once, the lookup a lifecycle action makes (slice I7b), and the row records
//! it as its `('agent', id)` subject pair. A configured person's label is never
//! bound (a person who heartbeats has an `agents` row; `user` pairs arrive with
//! M1). The reads then match a bound row by its id only (`ua_org::holds`), so a
//! forgotten agent's grant or seat is not its label's next holder's until an
//! operator grants it again.

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{Config, UaResult};
use ua_org::authz::{OrgRole, require_org_operator};
use ua_org::{RegisterOffice, RegisterRole, RegisterSeat, RegisterService, UpdateOrgSettings};
use ua_store::SchemaPart;
use ua_store::org::SqliteOrg;

use crate::registry::{Registry, ToolCtx, tool};

pub fn schema_parts() -> Vec<SchemaPart> {
    ua_org::schema_parts()
}

/// The people parts of `ua-org` (`organization.v2.people` and its tenant
/// triggers; slice M1 of `docs/identity-migration.md`). Registered by
/// [`crate::schema_parts`] after the identity backfill, not with
/// [`schema_parts`], because a membership writes the name timeline.
pub fn people_parts() -> Vec<ua_store::Part> {
    ua_org::people_parts()
}

/// `organization.v1.registry.tenant`: the generated `_org_exists` and
/// `_org_immutable` triggers of the four registry tables. They already carry
/// `org_id NOT NULL`, so this part adds no column and backfills nothing.
/// Applied after `organization.registry.v1` (see `ua_tools::schema_parts`).
pub const TENANT_PART: ua_store::Procedure = ua_store::org::tenant_part(
    "organization.v1.registry.tenant",
    &["offices", "org_role_grants", "org_seats", "org_service_identities"],
);

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReadArgs {
    /// Closed identity roster. Omit when every well-formed label is admitted.
    /// An empty list admits nobody.
    agent_labels: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct OfficeArgs {
    /// Stable id: lowercase words and digits, separated by single hyphens.
    slug: String,
    /// Display name. Not an authority.
    name: String,
    /// Profiles a seat in this office may hold. At least one. A legacy profile
    /// name is stored under its current name.
    profiles: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RoleArgs {
    /// Identity label the role is granted to.
    label: String,
    /// `org_owner`, `org_admin`, `team_lead`, `member` or `auditor`.
    role: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SeatArgs {
    /// Agent label. One seat per label.
    label: String,
    /// Office slug or display name.
    office: String,
    /// Profile this seat holds. Must be one of the office's profiles.
    profile: String,
    /// `local` or `cloud`. Defaults to `local`.
    agent_kind: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ServiceArgs {
    /// Label that sends as a service. It holds no office, seat or role.
    label: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SettingsUpdateArgs {
    /// Whether this organization permits sending memory notes and queries to a
    /// non-loopback embedding endpoint. Omit to leave it unchanged; defaults to
    /// false when the organization has never set it.
    #[serde(default)]
    allow_remote_embedder: Option<bool>,
    /// Roles whose membership in this organization may resolve its approvals
    /// (task #3102): any of `org_owner`, `org_admin`, `team_lead`, `member`
    /// (an `auditor` cannot approve). Omit to leave the setting unchanged; a
    /// new organization defaults to `["org_owner"]`.
    #[serde(default)]
    approval_roles: Option<Vec<String>>,
    /// Whether this organization opts into model-assisted KG extraction (task #3149).
    /// Requires `org_owner` authority (and hub `[kg.extract]` configuration).
    #[serde(default)]
    kg_model_extraction: Option<bool>,
    /// Optional organization-specific confidence threshold for auto-accepting
    /// model-extracted facts on `auto_accept` predicates (`org_admin` authority;
    /// may only raise above the hub default `[kg.extract].accept_threshold`).
    #[serde(default)]
    kg_accept_threshold: Option<f64>,
    /// Opt in to built-in `idle_watchdog` nudge steering for this organization
    /// (default false; `org_owner` authority, human-approval gated).
    #[serde(default)]
    steering_idle_watchdog: Option<bool>,
    /// Idle window in seconds before `idle_watchdog` nudges a claimed worker
    /// (60..=86400; default 900; `org_owner` authority).
    #[serde(default)]
    steering_idle_window_secs: Option<i64>,
    /// Opt in to built-in `publish_nudge` steering for this organization
    /// (default false; `org_owner` authority, human-approval gated).
    #[serde(default)]
    steering_publish_nudge: Option<bool>,
    /// Maximum nudges per worker per rule while the same claim is held
    /// (1..=20; default 3; `org_owner` authority).
    #[serde(default)]
    steering_max_nudges_per_claim: Option<i64>,
    /// Opt in to `silence_watchdog` steering rule (default false; `org_owner`
    /// authority, human-approval gated).
    #[serde(default)]
    steering_silence_watchdog: Option<bool>,
    /// Per-organization allow-list of tools eligible for reusable approval passes
    /// (`#3185` Slice 1). Must be a subset of the hub's compiled opt-in eligible
    /// set (`board_post`, `computation_execute`, `git_worktree_add`,
    /// `python_lint_and_format`, `task_add`, `task_comment`, `vault_journal`).
    /// Defaults to empty `[]`. Requires `org_owner` authority.
    #[serde(default)]
    approval_reusable_pass_tools: Option<Vec<String>>,
    /// Silence window in seconds before `silence_watchdog` warns/escalates
    /// (300..=86400; default 1800; `org_owner` authority).
    #[serde(default)]
    steering_silence_window_secs: Option<i64>,
    /// Opt in to `duplicate_claim_guard` steering rule (default false;
    /// `org_owner` authority, human-approval gated).
    #[serde(default)]
    steering_duplicate_claim_guard: Option<bool>,
    /// Steering halt rule execution mode (`"warn"` or `"enforce"`; default
    /// `"warn"`; `org_owner` authority).
    #[serde(default)]
    steering_halt_mode: Option<String>,
    /// Hourly circuit breaker cap on non-warn halt attempts (1..=20; default 3;
    /// `org_owner` authority).
    #[serde(default)]
    steering_max_halts_per_hour: Option<i64>,
    /// Profiles sessions, offices, seats, and memberships in this organization
    /// may hold (`#2743` Slice 2; `org_owner` authority, always human-approval
    /// gated). Custom slugs must already exist in `org_profiles` (or
    /// `config.toml` for `default`). Removing a profile while referenced or
    /// narrowing below an active non-default custom profile's ceiling is refused.
    #[serde(default)]
    allowed_profiles: Option<Vec<String>>,
}

/// The organization's non-retired agents, with their ids, for the registry
/// findings (`org_registry_read` and `registry_health`). Retired rows stay in
/// `agents` so their label remains held until `agent_unretire`, so excluding
/// `agent_lifecycle.state = 'retired'` keeps retired identities from failing
/// `active_identity_without_office` (#3348).
fn active_agents(c: &Connection, org: &str) -> UaResult<Vec<ua_org::Active>> {
    let mut stmt = c.prepare(
        "SELECT a.label, a.agent_id \
         FROM agents a \
         WHERE a.org_id = ?1 \
           AND NOT EXISTS ( \
               SELECT 1 FROM agent_lifecycle l \
               WHERE l.org_id = a.org_id \
                 AND l.state = 'retired' \
                 AND ((a.agent_id IS NOT NULL AND l.agent_id = a.agent_id) \
                      OR (l.agent_id IS NULL AND l.agent = a.label COLLATE NOCASE)) \
           )",
    )?;
    let rows = stmt.query_map([org], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(ua_core::UaError::from)
}

/// The agent a grant or seat for `label` is bound to: the id of the agent row
/// of `org` that holds the label now (`agents::holder_id`, one lookup), or
/// `None` for a reserved human identity of `org`, a label no agent of `org`
/// holds, and an agent row without an id. The registry's verified subject
/// source (open question 14): an agent row in the caller's organization, never
/// a request argument and never a person.
fn holder(c: &Connection, cfg: &Config, org: &str, label: &str) -> UaResult<Option<String>> {
    if ua_org::people::reserved_agent_subject(c, cfg, org, label)? {
        return Ok(None);
    }
    super::agents::holder_id(c, org, label.trim())
}

pub(crate) fn registry_health(c: &Connection, org: &str) -> UaResult<ua_org::Health> {
    let mut repo = SqliteOrg::new(c);
    let active = active_agents(c, org)?;
    let registry = ua_org::load(&mut repo, org, None, &active)?;
    Ok(ua_org::health(&registry))
}

async fn read(ctx: ToolCtx, args: ReadArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let roster = args.agent_labels;
    ctx.hub
        .db()
        .read_async(move |c| {
            let mut repo = SqliteOrg::new(c);
            let active = active_agents(c, &org)?;
            let registry = ua_org::load(&mut repo, &org, roster.as_deref(), &active)?;
            Ok(serde_json::to_value(&registry)?)
        })
        .await
}

async fn office(ctx: ToolCtx, args: OfficeArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let input = RegisterOffice { slug: args.slug, name: args.name, profiles: args.profiles };
    let outcome = ctx
        .hub
        .db()
        .write_async(move |tx| {
            require_org_operator(tx, hub.cfg(), &caller, OrgRole::OrgAdmin, &org)?;
            ua_org::register_office(tx, &org, input, &caller.label)
        })
        .await?;
    Ok(json!({ "changed": outcome.changed, "office": outcome.value }))
}

async fn role(ctx: ToolCtx, args: RoleArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    // The actor's verified pair (slice I7a, condition D1), passed with
    // `added_by` in the same statement on insert and on re-grant.
    let (kind, id) = caller.actor_pair(&caller.label);
    let id = id.map(str::to_string);
    let input = RegisterRole { label: args.label, role: args.role };
    let outcome = ctx
        .hub
        .db()
        .write_async(move |tx| {
            require_org_operator(tx, hub.cfg(), &caller, OrgRole::OrgAdmin, &org)?;
            let held = holder(tx, hub.cfg(), &org, &input.label)?;
            ua_org::register_role_by(tx, &org, input, held.as_deref(), &caller.label, (kind, id.as_deref()))
        })
        .await?;
    Ok(json!({ "changed": outcome.changed, "role": outcome.value }))
}

async fn seat(ctx: ToolCtx, args: SeatArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let input = RegisterSeat {
        label: args.label,
        office: args.office,
        profile: args.profile,
        agent_kind: args.agent_kind,
    };
    let outcome = ctx
        .hub
        .db()
        .write_async(move |tx| {
            require_org_operator(tx, hub.cfg(), &caller, OrgRole::OrgAdmin, &org)?;
            let held = holder(tx, hub.cfg(), &org, &input.label)?;
            ua_org::register_seat_by(tx, &org, input, held.as_deref(), &caller.label)
        })
        .await?;
    Ok(json!({ "changed": outcome.changed, "seat": outcome.value }))
}

async fn service(ctx: ToolCtx, args: ServiceArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let input = RegisterService { label: args.label };
    let outcome = ctx
        .hub
        .db()
        .write_async(move |tx| {
            require_org_operator(tx, hub.cfg(), &caller, OrgRole::OrgAdmin, &org)?;
            ua_org::register_service(tx, &org, input, &caller.label)
        })
        .await?;
    Ok(json!({ "changed": outcome.changed, "service_identity": outcome.value }))
}

async fn settings_update(ctx: ToolCtx, args: SettingsUpdateArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let hub_threshold = hub.cfg().kg.extract.accept_threshold;
    if let Some(t) = args.kg_accept_threshold {
        if !t.is_finite() || !(0.0..=1.0).contains(&t) {
            return Err(ua_core::UaError::invalid(
                "kg_accept_threshold must be a finite number between 0.0 and 1.0",
            ));
        }
        if t < hub_threshold {
            return Err(ua_core::UaError::invalid(format!(
                "kg_accept_threshold ({t}) cannot be lower than the hub default ({hub_threshold})"
            )));
        }
    }
    // `kg_accept_threshold` alone needs `org_admin`; toggling remote egress
    // (`allow_remote_embedder`, `kg_model_extraction`), `approval_roles`, or
    // any steering rule requires `org_owner`.
    let required_role = if args.allow_remote_embedder.is_some()
        || args.approval_roles.is_some()
        || args.kg_model_extraction.is_some()
        || args.steering_idle_watchdog.is_some()
        || args.steering_idle_window_secs.is_some()
        || args.steering_publish_nudge.is_some()
        || args.steering_max_nudges_per_claim.is_some()
        || args.steering_silence_watchdog.is_some()
        || args.steering_silence_window_secs.is_some()
        || args.steering_duplicate_claim_guard.is_some()
        || args.steering_halt_mode.is_some()
        || args.steering_max_halts_per_hour.is_some()
        || args.approval_reusable_pass_tools.is_some()
        || args.allowed_profiles.is_some()
        || args.kg_accept_threshold.is_none()
    {
        OrgRole::OrgOwner
    } else {
        OrgRole::OrgAdmin
    };
    let requested_allowed = args.allowed_profiles.clone();
    let requested_roles = args.approval_roles.clone();
    let input = UpdateOrgSettings {
        allow_remote_embedder: args.allow_remote_embedder,
        approval_roles: args.approval_roles,
        kg_model_extraction: args.kg_model_extraction,
        kg_accept_threshold: args.kg_accept_threshold,
        steering_idle_watchdog: args.steering_idle_watchdog,
        steering_idle_window_secs: args.steering_idle_window_secs,
        steering_publish_nudge: args.steering_publish_nudge,
        steering_max_nudges_per_claim: args.steering_max_nudges_per_claim,
        steering_silence_watchdog: args.steering_silence_watchdog,
        steering_silence_window_secs: args.steering_silence_window_secs,
        steering_duplicate_claim_guard: args.steering_duplicate_claim_guard,
        steering_halt_mode: args.steering_halt_mode,
        steering_max_halts_per_hour: args.steering_max_halts_per_hour,
        approval_reusable_pass_tools: args.approval_reusable_pass_tools,
        allowed_profiles: args.allowed_profiles,
    };
    let org_for_cache = org.clone();
    let hub_for_cache = hub.clone();
    let outcome = ctx
        .hub
        .db()
        .write_async(move |tx| {
            require_org_operator(tx, hub.cfg(), &caller, required_role, &org)?;
            if let Some(ref raw_allowed) = requested_allowed {
                let old_allowed = ua_store::org::OrgRead::allowed_profiles(&mut SqliteOrg::new(tx), &org)?;
                let validated_requested = ua_org::validate_allowed_profiles(raw_allowed)?;
                let new_allowed = ua_org::resolve_updated_allowed_profiles(&org, &old_allowed, raw_allowed)?;
                let loaded_defs = ua_store::profiles::load_org_defs(tx, &org)?;
                for name in &validated_requested {
                    let parsed = ua_core::Profile::parse_org_assignable_id(name)
                        .map_err(ua_core::UaError::invalid)?;
                    if !parsed.is_builtin() {
                        let exists = loaded_defs.defs.contains_key(name)
                            || hub.profile_catalog().has_config_def_for_org(&org, name);
                        if !exists {
                            return Err(ua_core::UaError::invalid(format!(
                                "allowed_profiles: custom profile {name:?} is not defined in organization {org:?}"
                            )));
                        }
                    }
                }
                for removed in &old_allowed {
                    if !new_allowed.iter().any(|p| p == removed) {
                        let refs = ua_store::profiles::find_profile_references(tx, &org, removed, false)?;
                        if !refs.is_empty() {
                            return Err(ua_core::UaError::conflict_code(
                                "profile_in_use",
                                format!(
                                    "cannot remove profile {removed:?} from allowed_profiles while referenced by: {}",
                                    refs.join(", ")
                                ),
                            ));
                        }
                    }
                }
                if !loaded_defs.defs.is_empty() || !loaded_defs.corrupt.is_empty() {
                    hub.profile_catalog()
                        .validate_org_allowed_profiles_change(
                            &org,
                            &loaded_defs.defs,
                            &loaded_defs.corrupt,
                            &old_allowed,
                            &new_allowed,
                        )
                        .map_err(|e| {
                            ua_core::UaError::conflict_code(
                                "profile_ceiling_violation",
                                format!(
                                    "cannot update allowed_profiles because an active or newly admitted org profile fails validation against the new ceiling: {e}"
                                ),
                            )
                        })?;
                }
            }
            if requested_allowed.is_some() || requested_roles.is_some() {
                ua_org::require_a_decider(
                    tx,
                    hub.profile_catalog(),
                    &org,
                    requested_allowed.as_deref(),
                    requested_roles.as_deref(),
                )?;
            }
            ua_org::update_settings(tx, &org, input, &caller.label)
        })
        .await?;
    if outcome.changed {
        hub_for_cache.invalidate_org_profile_cache(&org_for_cache);
    }
    Ok(json!({ "changed": outcome.changed, "settings": outcome.value }))
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "org_registry_read",
            "Read the organization registry: offices (capability scopes), role grants, agent seats and \
             service identities, plus validation findings. Active identities are the agent rows. Pass \
             agent_labels to check a closed roster; omit it for an open roster. Does not grant anything. \
             The organization is the caller's, never an argument.",
            read,
        )
        .family("org")
        .read_only(),
    );
    r.add(
        tool(
            "org_office_register",
            "Register an office: a slug, a display name and the profiles its seats may hold. The slug is \
             lowercase words and digits separated by hyphens. A legacy profile name is stored under its \
             current name. An office grants no authority. Returns {changed, office}.",
            office,
        )
        .family("org"),
    );
    r.add(
        tool(
            "org_role_register",
            "Grant a role to an identity label: org_owner, org_admin, team_lead, member or auditor. \
             The same label cannot also be a seat or a service identity. The last org_owner cannot be \
             demoted. Granting a role records the grant; it does not by itself change what the label \
             can do. Always needs a one-time human approval. Returns {changed, role}.",
            role,
        )
        .family("org")
        .always_gated(),
    );
    r.add(
        tool(
            "org_seat_register",
            "Seat an agent label in one office with one profile and a kind of local or cloud (default \
             local). The profile must be one of the office's profiles. One seat per label; seating it \
             again moves it. A seat is not a role and not a service identity. Returns {changed, seat}.",
            seat,
        )
        .family("org"),
    );
    r.add(
        tool(
            "org_service_register",
            "Declare a service identity: a label that may send as itself and holds no office, seat or \
             role. Declaring it grants nothing. Returns {changed, service_identity}.",
            service,
        )
        .family("org"),
    );
    r.add(
        tool(
            "org_settings_update",
            "Update organization settings for the caller's organization: allow_remote_embedder, \
             approval_roles (default [\"org_owner\"]), kg_model_extraction, kg_accept_threshold, \
             built-in nudge steering rules (steering_idle_watchdog, steering_idle_window_secs, \
             steering_publish_nudge, steering_max_nudges_per_claim; default off, max nudges 3), \
             and built-in steering halt/warn rules (steering_silence_watchdog, \
             steering_silence_window_secs [300..=86400, default 1800], \
             steering_duplicate_claim_guard, steering_halt_mode [\"warn\" only in Slice 1], \
             steering_max_halts_per_hour [1..=20, default 3]; all off by default), \
             and approval_reusable_pass_tools (per-org subset of the 7 compiled opt-in tools \
             eligible for reusable approval passes; default []). Requires \
             a verified owner of the organization (hub owner in default, or an org_owner person \
             session; org_admin suffices for kg_accept_threshold alone) and always needs a \
             one-time human approval. Appends an agent.org.settings ledger event with old and new \
             values. The organization is the caller's, never an argument. Returns {changed, settings}.",
            settings_update,
        )
        .family("org")
        .always_gated(),
    );
}
