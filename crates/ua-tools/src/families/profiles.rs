//! Tenant-scoped organization session profile administration tools
//! (`docs/profiles.md` §5, task `#2743` Slice 2).
//!
//! All SQL lives in `ua_store::profiles` (zero raw SQL here). All writes
//! require verified `OrgOwner` authority (checked before gating and again
//! inside the commit transaction), unconditional one-time human approval
//! bound to `{org_id, name, op, prev_sha256, definition_sha256}` (even when
//! `approval_tools` is empty, `reusable_pass_allowed = false`), and strict
//! separation of duties (self-approval refused even for non-default
//! `org_owner`).

use std::collections::BTreeMap;

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::profiles::{
    Profile, ProfileCatalog, ProfileConstraintsPatch, ProfileDef, ProfileDiff, ProfileMode, ResolvedProfile,
    VaultWriteScope,
};
use ua_core::{Caller, Config, DEFAULT_ORG, UaError, UaResult};
use ua_org::authz::{OrgRole, require_org_operator};
use ua_store::WriteTx;
use ua_store::org::{OrgRead, SqliteOrg};
use ua_store::profiles::{
    DeleteOrgProfile, PutOrgProfile, RollbackOrgProfile, canonical_definition, delete_org_profile,
    find_profile_references, get_org_profile, get_revision, list_org_profiles, list_revisions, load_org_defs,
    put_org_profile, rollback_org_profile,
};

use crate::approvals::{self, GateOutcome};
use crate::registry::{Registry, ToolCtx, tool};

pub const LIST_TOOL: &str = "profile_definition_list";
pub const GET_TOOL: &str = "profile_definition_get";
pub const PUT_TOOL: &str = "profile_definition_put";
pub const DELETE_TOOL: &str = "profile_definition_delete";
pub const ROLLBACK_TOOL: &str = "profile_definition_rollback";

/// Whether `tool` is one of the org profile write tools, which enforce strict
/// separation of duties (even non-default `org_owner` cannot self-approve).
pub fn is_profile_definition_write_tool(tool: &str) -> bool {
    matches!(tool, PUT_TOOL | DELETE_TOOL | ROLLBACK_TOOL)
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    /// Include the 11 compiled built-in profiles in the listing (default `true`).
    #[serde(default = "default_true")]
    include_builtins: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GetArgs {
    /// Profile name (built-in or organization-defined slug).
    name: String,
    /// Include append-only revision history for this profile (default `true`).
    #[serde(default = "default_true")]
    include_revisions: bool,
    /// Maximum number of revisions to return (1..=200, default 20).
    #[serde(default)]
    revision_limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProfileConstraintsArg {
    /// Vault write confinement: `"curated_only"` or `"unrestricted"`.
    #[serde(default)]
    vault_write_scope: Option<String>,
    /// Whether `vault_ingest_status` may mark notes ingested.
    #[serde(default)]
    vault_ingest_mark: Option<bool>,
    /// Whether `task_update` may edit tasks claimed by another agent.
    #[serde(default)]
    task_edit_other_claims: Option<bool>,
    /// Restrict the profile strictly to read-only tools.
    #[serde(default)]
    read_only_only: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProfileDefArg {
    /// Human-readable description (up to 500 chars).
    #[serde(default)]
    description: Option<String>,
    /// Parent profile name to inherit from (mutually exclusive with `mode`).
    #[serde(default)]
    extends: Option<String>,
    /// Base tool selection mode: `"allow_list"`, `"deny_list"`, or `"allow_all"`
    /// (`"allow_all"` is forbidden for non-default organizations).
    #[serde(default)]
    mode: Option<String>,
    /// Tools added to the profile.
    #[serde(default)]
    allow_tools: Vec<String>,
    /// Tools explicitly removed from the profile (`deny_tools` always wins).
    #[serde(default)]
    deny_tools: Vec<String>,
    /// Per-manager action allow-lists (`{ manager_tool: [action, ...] }`).
    #[serde(default)]
    allow_actions: BTreeMap<String, Vec<String>>,
    /// Declarative behavioral constraint overrides.
    #[serde(default)]
    constraints: ProfileConstraintsArg,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PutArgs {
    /// Profile slug (`^[a-z][a-z0-9-]{1,47}$`; cannot be `acp-session`, `operator`, or a legacy alias).
    name: String,
    /// Declarative profile definition.
    definition: ProfileDefArg,
    /// Optional optimistic lock: must match the current stored `definition_sha256`.
    #[serde(default)]
    expected_sha256: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DeleteArgs {
    /// Organization-defined profile name to delete.
    name: String,
    /// Optional optimistic lock: must match the current stored `definition_sha256`.
    #[serde(default)]
    expected_sha256: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RollbackArgs {
    /// Organization-defined profile name to roll back.
    name: String,
    /// Revision number to restore (must not be a `'delete'` tombstone).
    target_version: i64,
    /// Optional optimistic lock: must match the current stored `definition_sha256`.
    #[serde(default)]
    expected_sha256: Option<String>,
}

impl ProfileDefArg {
    fn into_core(self) -> UaResult<ProfileDef> {
        if let Some(ref desc) = self.description
            && desc.len() > 500
        {
            return Err(UaError::invalid("profile description must be at most 500 bytes"));
        }
        let mode = match self.mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some("allow_list") => Some(ProfileMode::AllowList),
            Some("deny_list") => Some(ProfileMode::DenyList),
            Some("allow_all") => Some(ProfileMode::AllowAll),
            Some(other) => {
                return Err(UaError::invalid(format!(
                    "mode must be \"allow_list\", \"deny_list\", or \"allow_all\", got {other:?}"
                )));
            }
        };
        let vault_write_scope = match self
            .constraints
            .vault_write_scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => None,
            Some("curated_only") => Some(VaultWriteScope::CuratedOnly),
            Some("unrestricted") => Some(VaultWriteScope::Unrestricted),
            Some(other) => {
                return Err(UaError::invalid(format!(
                    "constraints.vault_write_scope must be \"curated_only\" or \"unrestricted\", got {other:?}"
                )));
            }
        };
        Ok(ProfileDef {
            description: self.description,
            extends: self.extends.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            mode,
            allow_tools: self.allow_tools,
            deny_tools: self.deny_tools,
            allow_actions: self.allow_actions,
            constraints: ProfileConstraintsPatch {
                vault_write_scope,
                vault_ingest_mark: self.constraints.vault_ingest_mark,
                task_edit_other_claims: self.constraints.task_edit_other_claims,
                read_only_only: self.constraints.read_only_only,
            },
        })
    }
}

fn clean_org_profile_name(raw: &str) -> UaResult<String> {
    let name = raw.trim();
    Profile::validate_slug(name).map_err(UaError::invalid)?;
    if name == "acp-session" || name == "operator" {
        return Err(UaError::invalid(format!(
            "profile {name:?} is reserved and cannot be defined, modified, or deleted in org_profiles"
        )));
    }
    if Profile::is_legacy_alias_name(name) {
        return Err(UaError::invalid(format!(
            "profile {name:?} is a reserved legacy alias and cannot be defined in org_profiles"
        )));
    }
    if let Some(v) = ua_store::evidence_bundle::egress::find_forbidden_in_text(name) {
        return Err(UaError::invalid(format!(
            "profile name {name:?} matches an evidence-egress credential/token shape ({}) and cannot be used",
            v.class
        )));
    }
    Ok(name.to_string())
}

/// Unconditional approval gate for org profile writes (never checks
/// `cfg.approval_tools`, never enables reusable passes).
fn gate_profile_write(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    tool: &str,
    bound_payload: &Value,
) -> UaResult<Result<i64, UaError>> {
    match approvals::gate(tx, cfg, caller, tool, bound_payload)? {
        GateOutcome::Pass { approval_id } => Ok(Ok(approval_id)),
        GateOutcome::Pending { approval_id } => {
            Ok(Err(UaError::ApprovalRequired { tool: tool.into(), approval_id }))
        }
        GateOutcome::Denied { approval_id, reason } => Ok(Err(UaError::denied(
            "approval_denied",
            format!("approval {approval_id} was denied: {}", reason.unwrap_or_default()),
        ))),
    }
}

struct ComputedApprovalDiff {
    diff_text: String,
    lines_added: usize,
    lines_removed: usize,
    structured_diff: ProfileDiff,
    affected_children: Vec<(String, ProfileDiff)>,
}

/// Display-only context shown beside a pending/historical profile definition
/// approval in `ApprovalRow::display` (never affects the bound payload hash).
///
/// Produces:
/// - `diff`: a readable unified-style text diff (with `lines_added` /
///   `lines_removed`) suitable for `ApprovalView` in `/ui/inbox` and
///   `/ui/approvals/{id}`, covering both the target profile and every child
///   profile whose effective capabilities change because it extends `name`.
/// - `structured_diff`: the structured [`ProfileDiff`] for `name`.
/// - `affected_children`: list of `{ name, diff }` for every inheriting profile
///   whose effective tools, actions, or constraints change.
/// - `note`: always populated whenever `diff` is `null` (for example, when
///   `cfg` is absent for the default organization so `config.toml` definitions
///   cannot be loaded) or when `stale` is `true`.
pub fn approval_display(
    c: &Connection,
    cfg: Option<&Config>,
    org_id: &str,
    payload: &Value,
) -> UaResult<Option<Value>> {
    let Some(name) = payload.get("name").and_then(Value::as_str) else {
        return Ok(None);
    };
    let op = payload.get("op").and_then(Value::as_str).unwrap_or("unknown");
    let prev_sha = payload.get("prev_sha256").and_then(Value::as_str);
    let def_sha = payload.get("definition_sha256").and_then(Value::as_str);
    let target_version = payload.get("target_version").and_then(Value::as_i64);
    let current = get_org_profile(c, org_id, name)?;
    let current_sha = current.as_ref().map(|r| r.definition_sha256.as_str());
    let stale = prev_sha != current_sha;

    let computed: Result<ComputedApprovalDiff, String> = (|| {
        let is_default = org_id == DEFAULT_ORG;
        if is_default && cfg.is_none() {
            return Err(
                "profile diff unavailable without hub config (default organization may define config.toml profiles)"
                    .into(),
            );
        }
        let id = Profile::parse_id(name)
            .map_err(|e| format!("profile diff unavailable: invalid profile name {name:?}: {e}"))?;
        let config_defs = cfg.map(|c| c.profile_definitions.clone()).unwrap_or_default();
        let base_catalog =
            ProfileCatalog::compile(&config_defs, crate::tool_universe(crate::builtin_registry_shared()))
                .map_err(|e| format!("profile diff unavailable: failed to compile base catalog: {e}"))?;
        let loaded = load_org_defs(c, org_id)
            .map_err(|e| format!("profile diff unavailable: failed to read organization profiles: {e}"))?;
        let allowed = SqliteOrg::new(c).allowed_profiles(org_id).unwrap_or_default();
        let current_cat = base_catalog.with_org_overlay(org_id, &loaded.defs, &loaded.corrupt, &allowed);
        let before = current_cat.resolve_for_org(org_id, &id);

        let mut after_defs = loaded.defs.clone();
        let mut after_corrupt = loaded.corrupt.clone();
        after_corrupt.remove(name);
        match op {
            "create" | "update" | "rollback" => {
                let Some(def_val) = payload.get("definition") else {
                    return Err(
                        "profile diff unavailable: approval payload does not carry the proposed definition"
                            .into(),
                    );
                };
                let proposed_def: ProfileDef = serde_json::from_value(def_val.clone()).map_err(|e| {
                    format!("profile diff unavailable: could not parse proposed definition: {e}")
                })?;
                after_defs.insert(name.to_string(), proposed_def);
            }
            "delete" => {
                after_defs.remove(name);
            }
            other => {
                return Err(format!("profile diff unavailable: unrecognized operation {other:?}"));
            }
        }
        let after_cat = base_catalog.with_org_overlay(org_id, &after_defs, &after_corrupt, &allowed);
        let after = after_cat.resolve_for_org(org_id, &id);
        let target_diff = ResolvedProfile::diff(before, after);

        // Identify every other profile whose effective capabilities change
        // (direct children and multi-level descendants extending `name`).
        let mut candidate_children: std::collections::BTreeSet<String> =
            loaded.defs.keys().cloned().collect();
        if is_default {
            candidate_children.extend(base_catalog.config_defs().keys().cloned());
        }
        candidate_children.remove(name);
        let mut affected_children = Vec::new();
        for child_name in candidate_children {
            let Ok(child_id) = Profile::parse_id(&child_name) else { continue };
            let c_before = current_cat.resolve_for_org(org_id, &child_id);
            let c_after = after_cat.resolve_for_org(org_id, &child_id);
            let c_diff = ResolvedProfile::diff(c_before, c_after);
            if !c_diff.is_empty() {
                affected_children.push((child_name, c_diff));
            }
        }

        let mut lines = vec![format!("--- profile: {name} ({op}) [org: {org_id}]")];
        if target_diff.is_empty() {
            lines.push("(no effective tool, action, or constraint changes)".to_string());
        } else {
            target_diff.render_lines(&mut lines);
        }
        for (child_name, c_diff) in &affected_children {
            lines.push(format!("--- affected child profile: {child_name}"));
            c_diff.render_lines(&mut lines);
        }
        let lines_added = lines.iter().filter(|l| l.starts_with("+ ")).count();
        let lines_removed = lines.iter().filter(|l| l.starts_with("- ")).count();
        Ok(ComputedApprovalDiff {
            diff_text: lines.join("\n"),
            lines_added,
            lines_removed,
            structured_diff: target_diff,
            affected_children,
        })
    })();

    let mut out = json!({
        "org_id": org_id,
        "name": name,
        "op": op,
        "prev_sha256": prev_sha,
        "definition_sha256": def_sha,
        "target_version": target_version,
        "current_version": current.as_ref().map(|r| r.version),
        "current_definition_sha256": current_sha,
        "stale": stale,
        "definition": payload.get("definition"),
    });
    match computed {
        Ok(ComputedApprovalDiff {
            diff_text,
            lines_added,
            lines_removed,
            structured_diff,
            affected_children,
        }) => {
            out["diff"] = json!(diff_text);
            out["lines_added"] = json!(lines_added);
            out["lines_removed"] = json!(lines_removed);
            out["structured_diff"] = serde_json::to_value(structured_diff).unwrap_or(Value::Null);
            out["affected_children"] = json!(
                affected_children
                    .into_iter()
                    .map(|(child, d)| json!({ "name": child, "diff": d }))
                    .collect::<Vec<_>>()
            );
            if stale {
                out["note"] = json!(
                    "profile has changed since this approval was requested (prev_sha256 no longer matches current definition)"
                );
            }
        }
        Err(reason) => {
            out["diff"] = Value::Null;
            out["structured_diff"] = Value::Null;
            out["affected_children"] = json!([]);
            out["note"] = json!(reason);
        }
    }
    Ok(Some(out))
}

fn check_expected_lock(current_sha: Option<&str>, expected: Option<&str>, name: &str) -> UaResult<()> {
    let Some(exp) = expected else { return Ok(()) };
    let exp_norm = exp.trim().to_ascii_lowercase();
    match current_sha {
        Some(cur) if cur.eq_ignore_ascii_case(&exp_norm) => Ok(()),
        Some(cur) => Err(UaError::conflict_code(
            "profile_revision_conflict",
            format!("profile {name:?} has current sha256 {cur}, not expected {exp_norm}"),
        )),
        None => Err(UaError::conflict_code(
            "profile_revision_conflict",
            format!("profile {name:?} does not exist, cannot match expected_sha256 {exp_norm}"),
        )),
    }
}

async fn list(ctx: ToolCtx, args: ListArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let base_catalog = ctx.hub.profile_catalog().clone();
    let live_catalog = ctx.hub.org_profile_catalog_async(&org).await?;
    let include_builtins = args.include_builtins;
    let (rows, allowed) = ctx
        .hub
        .db()
        .read_async(move |c| {
            let rows = list_org_profiles(c, &org)?;
            let allowed = SqliteOrg::new(c).allowed_profiles(&org)?;
            Ok((rows, allowed))
        })
        .await?;

    let org_map: BTreeMap<String, _> = rows.into_iter().map(|r| (r.name.clone(), r)).collect();
    let config_defs = base_catalog.config_defs();
    let is_default = ctx.caller.org_id == DEFAULT_ORG;

    let mut names: std::collections::BTreeSet<String> = org_map.keys().cloned().collect();
    if is_default {
        names.extend(config_defs.keys().cloned());
    }
    if include_builtins {
        for p in Profile::ALL {
            names.insert(p.as_str().to_string());
        }
    }

    let mut entries = Vec::new();
    for name in names {
        let Ok(id) = Profile::parse_id(&name) else { continue };
        let resolved = live_catalog.resolve_for_org(&ctx.caller.org_id, &id);
        let org_row = org_map.get(&name);
        let source = if org_row.is_some() {
            "org"
        } else if is_default && config_defs.contains_key(&name) {
            "config"
        } else {
            "builtin"
        };
        let in_allowed = allowed.iter().any(|p| p == &name);
        entries.push(json!({
            "name": name,
            "source": source,
            "builtin": id.is_builtin(),
            "active_in_catalog": resolved.is_some(),
            "in_allowed_profiles": in_allowed,
            "version": org_row.map(|r| r.version),
            "definition_sha256": org_row.map(|r| r.definition_sha256.as_str()),
            "description": resolved.and_then(|r| r.description.as_deref()),
            "effective_tool_count": resolved.map(|r| r.effective_tools.len()),
            "constraints": resolved.map(|r| r.constraints),
            "updated_by": org_row.map(|r| r.updated_by.as_str()),
            "updated_at": org_row.map(|r| r.updated_at.as_str()),
        }));
    }

    let mut resp = json!({
        "org_id": ctx.caller.org_id,
        "allowed_profiles": allowed,
        "profiles": entries,
    });
    if !is_default {
        let ceiling_builtins: Vec<String> = allowed
            .iter()
            .filter_map(|p| p.parse::<Profile>().ok())
            .filter(Profile::is_non_default_ceiling_builtin)
            .map(|p| p.as_str().to_string())
            .collect();
        resp["non_default_ceiling_builtins"] = json!(ceiling_builtins);
    }
    Ok(resp)
}

async fn get(ctx: ToolCtx, args: GetArgs) -> UaResult<Value> {
    let raw = args.name.trim();
    let id = Profile::parse_id(raw).map_err(UaError::invalid)?;
    let name = id.as_str().to_string();
    let org = ctx.caller.org_id.clone();
    let live_catalog = ctx.hub.org_profile_catalog_async(&org).await?;
    let base_catalog = ctx.hub.profile_catalog().clone();
    let include_revisions = args.include_revisions;
    let rev_limit = args.revision_limit.unwrap_or(20);

    let name_db = name.clone();
    let org_db = org.clone();
    let (org_row, revisions, allowed, references) = ctx
        .hub
        .db()
        .read_async(move |c| {
            let org_row = get_org_profile(c, &org_db, &name_db)?;
            let revisions =
                if include_revisions { list_revisions(c, &org_db, &name_db, rev_limit)? } else { Vec::new() };
            let allowed = SqliteOrg::new(c).allowed_profiles(&org_db)?;
            let references = find_profile_references(c, &org_db, &name_db, true)?;
            Ok((org_row, revisions, allowed, references))
        })
        .await?;

    let resolved = live_catalog.resolve_for_org(&org, &id);
    if org_row.is_none() && resolved.is_none() {
        return Err(UaError::not_found(format!("unknown profile {name:?} in organization {org:?}")));
    }

    let is_default = org == DEFAULT_ORG;
    let source = if org_row.is_some() {
        "org"
    } else if is_default && base_catalog.config_defs().contains_key(&name) {
        "config"
    } else {
        "builtin"
    };
    let parsed_def: Option<Value> =
        org_row.as_ref().and_then(|r| serde_json::from_str::<Value>(&r.definition_json).ok()).or_else(|| {
            if is_default {
                base_catalog.config_defs().get(&name).and_then(|d| serde_json::to_value(d).ok())
            } else {
                None
            }
        });

    Ok(json!({
        "org_id": org,
        "name": name,
        "source": source,
        "builtin": id.is_builtin(),
        "active_in_catalog": resolved.is_some(),
        "in_allowed_profiles": allowed.iter().any(|p| p == &name),
        "version": org_row.as_ref().map(|r| r.version),
        "definition_sha256": org_row.as_ref().map(|r| r.definition_sha256.as_str()),
        "definition": parsed_def,
        "effective_tools": resolved.map(|r| r.effective_tools.iter().cloned().collect::<Vec<_>>()),
        "manager_actions": resolved.map(|r| &r.manager_actions),
        "constraints": resolved.map(|r| r.constraints),
        "references": references,
        "updated_by": org_row.as_ref().map(|r| r.updated_by.as_str()),
        "updated_at": org_row.as_ref().map(|r| r.updated_at.as_str()),
        "revisions": revisions,
    }))
}

async fn put(ctx: ToolCtx, args: PutArgs) -> UaResult<Value> {
    let name = clean_org_profile_name(&args.name)?;
    let def = args.definition.into_core()?;
    let (canon_json, def_sha) = canonical_definition(&def)?;
    let canon_def_val: Value =
        serde_json::from_str(&canon_json).map_err(|e| UaError::internal(e.to_string()))?;
    let org = ctx.caller.org_id.clone();
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let expected_sha = args.expected_sha256.clone();

    let (actor_kind, actor_id) = caller.actor_pair(&caller.label);
    let actor_kind = actor_kind.unwrap_or("system").to_string();
    let actor_id = actor_id.map(str::to_string);
    let actor_label = caller.label.clone();

    let org_for_tx = org.clone();
    let hub_for_tx = hub.clone();
    let outcome: Result<Value, UaError> = hub
        .db()
        .write_async(move |tx| {
            // Authority check BEFORE parking an approval and inside the commit tx.
            require_org_operator(tx, hub_for_tx.cfg(), &caller, OrgRole::OrgOwner, &org_for_tx)?;

            let existing = get_org_profile(tx, &org_for_tx, &name)?;
            let prev_sha = existing.as_ref().map(|r| r.definition_sha256.clone());
            check_expected_lock(prev_sha.as_deref(), expected_sha.as_deref(), &name)?;

            let allowed = SqliteOrg::new(tx).allowed_profiles(&org_for_tx)?;
            let loaded = load_org_defs(tx, &org_for_tx)?;
            hub_for_tx
                .profile_catalog()
                .validate_org_profile_change(
                    &org_for_tx,
                    &name,
                    Some(&def),
                    &loaded.defs,
                    &loaded.corrupt,
                    &allowed,
                )
                .map_err(UaError::invalid)?;

            // Task #3458 (Q1 = Option 1A): verify the resulting overlay still
            // leaves at least one active decider before parking an approval and
            // inside the commit transaction.
            let mut after_defs = loaded.defs.clone();
            after_defs.insert(name.clone(), def.clone());
            let mut after_corrupt = loaded.corrupt.clone();
            after_corrupt.remove(&name);
            let roles = SqliteOrg::new(tx).approval_roles(&org_for_tx)?;
            let holders = ua_org::active_decider_holders(tx, &org_for_tx)?;
            ua_org::require_a_decider_with_defs(
                hub_for_tx.profile_catalog(),
                &org_for_tx,
                &allowed,
                &roles,
                &holders,
                &after_defs,
                &after_corrupt,
            )?;

            let op = if existing.is_some() { "update" } else { "create" };
            let bound_payload = json!({
                "org_id": org_for_tx,
                "name": name,
                "op": op,
                "prev_sha256": prev_sha,
                "definition_sha256": def_sha,
                "definition": canon_def_val,
            });
            let gated = gate_profile_write(tx, hub_for_tx.cfg(), &caller, PUT_TOOL, &bound_payload)?;
            let approval_id = match gated {
                Ok(id) => id,
                Err(pending_or_denied) => return Ok(Err(pending_or_denied)),
            };

            let (row, rev) = put_org_profile(
                tx,
                PutOrgProfile {
                    org_id: &org_for_tx,
                    name: &name,
                    def: &def,
                    expected_sha256: prev_sha.as_deref(),
                    actor_kind: &actor_kind,
                    actor_id: actor_id.as_deref(),
                    actor_label: &actor_label,
                    approval_id,
                },
            )?;
            let admitted = allowed.iter().any(|p| p == &name);
            Ok(Ok(json!({
                "status": "committed",
                "profile": row,
                "revision": rev,
                "approval_id": approval_id,
                "admitted_in_allowed_profiles": admitted,
            })))
        })
        .await?;

    let val = outcome?;
    hub.invalidate_org_profile_cache(&org);
    Ok(val)
}

async fn delete(ctx: ToolCtx, args: DeleteArgs) -> UaResult<Value> {
    let name = clean_org_profile_name(&args.name)?;
    let org = ctx.caller.org_id.clone();
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let expected_sha = args.expected_sha256.clone();

    let (actor_kind, actor_id) = caller.actor_pair(&caller.label);
    let actor_kind = actor_kind.unwrap_or("system").to_string();
    let actor_id = actor_id.map(str::to_string);
    let actor_label = caller.label.clone();

    let org_for_tx = org.clone();
    let hub_for_tx = hub.clone();
    let outcome: Result<Value, UaError> = hub
        .db()
        .write_async(move |tx| {
            require_org_operator(tx, hub_for_tx.cfg(), &caller, OrgRole::OrgOwner, &org_for_tx)?;

            let Some(existing) = get_org_profile(tx, &org_for_tx, &name)? else {
                return Err(UaError::not_found(format!(
                    "profile {name:?} is not defined in organization {org_for_tx:?}"
                )));
            };
            check_expected_lock(Some(&existing.definition_sha256), expected_sha.as_deref(), &name)?;

            let fallback_remains = Profile::parse_id(&name).is_ok_and(|p| p.is_builtin())
                || (org_for_tx == DEFAULT_ORG
                    && hub_for_tx.profile_catalog().config_defs().contains_key(&name));
            if !fallback_remains {
                let refs = find_profile_references(tx, &org_for_tx, &name, true)?;
                if !refs.is_empty() {
                    return Err(UaError::conflict_code(
                        "profile_in_use",
                        format!("cannot delete profile {name:?} while referenced by: {}", refs.join(", ")),
                    ));
                }
            } else {
                // Deleting an override reverts `name` to its built-in or
                // config.toml definition; reject only if doing so newly breaks
                // a currently resolving profile (already broken unrelated rows
                // must not block repair/cleanup).
                let allowed = SqliteOrg::new(tx).allowed_profiles(&org_for_tx)?;
                let loaded = load_org_defs(tx, &org_for_tx)?;
                hub_for_tx
                    .profile_catalog()
                    .validate_org_profile_change(
                        &org_for_tx,
                        &name,
                        None,
                        &loaded.defs,
                        &loaded.corrupt,
                        &allowed,
                    )
                    .map_err(UaError::invalid)?;
            }

            let bound_payload = json!({
                "org_id": org_for_tx,
                "name": name,
                "op": "delete",
                "prev_sha256": existing.definition_sha256,
                "definition_sha256": Value::Null,
            });
            let gated = gate_profile_write(tx, hub_for_tx.cfg(), &caller, DELETE_TOOL, &bound_payload)?;
            let approval_id = match gated {
                Ok(id) => id,
                Err(pending_or_denied) => return Ok(Err(pending_or_denied)),
            };

            let rev = delete_org_profile(
                tx,
                DeleteOrgProfile {
                    org_id: &org_for_tx,
                    name: &name,
                    expected_sha256: Some(&existing.definition_sha256),
                    actor_kind: &actor_kind,
                    actor_id: actor_id.as_deref(),
                    actor_label: &actor_label,
                    approval_id,
                },
            )?;
            Ok(Ok(json!({
                "status": "deleted",
                "revision": rev,
                "approval_id": approval_id,
            })))
        })
        .await?;

    let val = outcome?;
    hub.invalidate_org_profile_cache(&org);
    Ok(val)
}

async fn rollback(ctx: ToolCtx, args: RollbackArgs) -> UaResult<Value> {
    let name = clean_org_profile_name(&args.name)?;
    if args.target_version < 1 {
        return Err(UaError::invalid("target_version must be >= 1"));
    }
    let target_version = args.target_version;
    let org = ctx.caller.org_id.clone();
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let expected_sha = args.expected_sha256.clone();

    let (actor_kind, actor_id) = caller.actor_pair(&caller.label);
    let actor_kind = actor_kind.unwrap_or("system").to_string();
    let actor_id = actor_id.map(str::to_string);
    let actor_label = caller.label.clone();

    let org_for_tx = org.clone();
    let hub_for_tx = hub.clone();
    let outcome: Result<Value, UaError> = hub
        .db()
        .write_async(move |tx| {
            require_org_operator(tx, hub_for_tx.cfg(), &caller, OrgRole::OrgOwner, &org_for_tx)?;

            let Some(target) = get_revision(tx, &org_for_tx, &name, target_version)? else {
                return Err(UaError::not_found(format!(
                    "profile {name:?} has no revision {target_version} in organization {org_for_tx:?}"
                )));
            };
            let (Some(target_json), Some(target_sha)) = (target.definition_json, target.definition_sha256)
            else {
                return Err(UaError::invalid(format!(
                    "revision {target_version} of profile {name:?} is a delete tombstone; use {DELETE_TOOL} instead"
                )));
            };
            let target_def: ProfileDef = serde_json::from_str(&target_json)
                .map_err(|e| UaError::internal(format!("stored profile revision is corrupt: {e}")))?;
            let target_def_val: Value = serde_json::from_str(&target_json)
                .map_err(|e| UaError::internal(format!("stored profile revision is corrupt: {e}")))?;

            let existing = get_org_profile(tx, &org_for_tx, &name)?;
            let prev_sha = existing.as_ref().map(|r| r.definition_sha256.clone());
            check_expected_lock(prev_sha.as_deref(), expected_sha.as_deref(), &name)?;

            let allowed = SqliteOrg::new(tx).allowed_profiles(&org_for_tx)?;
            let loaded = load_org_defs(tx, &org_for_tx)?;
            hub_for_tx
                .profile_catalog()
                .validate_org_profile_change(
                    &org_for_tx,
                    &name,
                    Some(&target_def),
                    &loaded.defs,
                    &loaded.corrupt,
                    &allowed,
                )
                .map_err(UaError::invalid)?;

            // Task #3458 (Q1 = Option 1A): verify the resulting overlay still
            // leaves at least one active decider before parking an approval and
            // inside the commit transaction.
            let mut after_defs = loaded.defs.clone();
            after_defs.insert(name.clone(), target_def.clone());
            let mut after_corrupt = loaded.corrupt.clone();
            after_corrupt.remove(&name);
            let roles = SqliteOrg::new(tx).approval_roles(&org_for_tx)?;
            let holders = ua_org::active_decider_holders(tx, &org_for_tx)?;
            ua_org::require_a_decider_with_defs(
                hub_for_tx.profile_catalog(),
                &org_for_tx,
                &allowed,
                &roles,
                &holders,
                &after_defs,
                &after_corrupt,
            )?;

            let bound_payload = json!({
                "org_id": org_for_tx,
                "name": name,
                "op": "rollback",
                "target_version": target_version,
                "prev_sha256": prev_sha,
                "definition_sha256": target_sha,
                "definition": target_def_val,
            });
            let gated =
                gate_profile_write(tx, hub_for_tx.cfg(), &caller, ROLLBACK_TOOL, &bound_payload)?;
            let approval_id = match gated {
                Ok(id) => id,
                Err(pending_or_denied) => return Ok(Err(pending_or_denied)),
            };

            let (row, rev) = rollback_org_profile(
                tx,
                RollbackOrgProfile {
                    org_id: &org_for_tx,
                    name: &name,
                    target_version,
                    expected_sha256: prev_sha.as_deref(),
                    actor_kind: &actor_kind,
                    actor_id: actor_id.as_deref(),
                    actor_label: &actor_label,
                    approval_id,
                },
            )?;
            Ok(Ok(json!({
                "status": "rolled_back",
                "profile": row,
                "revision": rev,
                "approval_id": approval_id,
            })))
        })
        .await?;

    let val = outcome?;
    hub.invalidate_org_profile_cache(&org);
    Ok(val)
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            LIST_TOOL,
            "List session profile definitions visible in the caller's organization (built-ins, \
             default-org config definitions, and tenant-scoped org_profiles) with admission \
             status and non-default ceiling summary.",
            list,
        )
        .family("profiles")
        .read_only(),
    );
    r.add(
        tool(
            GET_TOOL,
            "Inspect one session profile definition in the caller's organization: effective tools, \
             manager actions, constraints, live references, and append-only revision history.",
            get,
        )
        .family("profiles")
        .read_only(),
    );
    r.add(
        tool(
            PUT_TOOL,
            "Create or update an organization-scoped session profile definition in org_profiles. \
             Requires org_owner authority and an unconditional one-time human approval from an \
             independent approver bound to {org_id, name, op, prev_sha256, definition_sha256}. \
             Non-default organizations are capped to the explicit union of their allowed \
             non-coordinator built-in profiles and cannot use mode = allow_all. Creating a profile \
             does not auto-admit it to orgs.allowed_profiles (use org_settings_update).",
            put,
        )
        .family("profiles")
        .always_gated()
        .gates_in_handler(),
    );
    r.add(
        tool(
            DELETE_TOOL,
            "Delete an organization-scoped session profile definition from org_profiles (recording \
             an append-only delete tombstone revision). For a custom profile with no built-in or \
             default-org config fallback, refuses while referenced by orgs.allowed_profiles, \
             offices, seats, memberships, session_profiles, skill_assignments, mcp_servers, or \
             another profile's extends. For an override of a built-in (or default-org config.toml) \
             profile, removes the override and reverts to the underlying definition (refusing only \
             if reverting newly breaks a currently resolving profile). Requires org_owner authority \
             and an unconditional independent human approval.",
            delete,
        )
        .family("profiles")
        .always_gated()
        .gates_in_handler(),
    );
    r.add(
        tool(
            ROLLBACK_TOOL,
            "Roll back an organization-scoped session profile definition to a prior non-delete \
             revision (re-validated against the current catalog and organization ceiling). \
             Requires org_owner authority and an unconditional independent human approval.",
            rollback,
        )
        .family("profiles")
        .always_gated()
        .gates_in_handler(),
    );
}
