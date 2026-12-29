//! Load, validate and register the organization chart.
//!
//! The chart is rows, not a file. Lookups and the validation findings follow
//! the original registry: an office resolves by slug or display name, a label's
//! office is the office of its seat, and the findings are the same four issue
//! codes. Identity labels compare case-insensitively, which is the
//! organization rule for the shared label namespace.
//!
//! **Who holds a grant or a seat** (slice I7d of `docs/identity-migration.md`).
//! A role grant and a seat bound to an agent's id (`principal_id`, written by
//! the tools for a label an agent of the organization holds) are that agent's,
//! whatever label it holds now, and never another's under the same label; a
//! row with no id (a person's, a label no agent held when it was written, a
//! legacy row) is matched by its label. That is [`holds`]: `<id> = ? OR (<id>
//! IS NULL AND <label> = ?)`, so a grant of a forgotten agent is not its
//! label's next holder's. No id is read from a label (open question 15), so
//! an unbound legacy grant or seat is label-matched and passes to the label's
//! next holder until it is granted again. An authority check that consults
//! grants or seats calls [`holds`] with the caller's verified id, never a
//! comparison of labels.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use serde::Serialize;
use serde_json::json;
use ua_core::names::{self, NameKind};
use ua_core::{Profile, UaError, UaResult};
use ua_store::org::{ActorPair, NewSeat, OfficeRow, OrgRead, OrgWrite, RoleRow, SqliteOrg};

use crate::authz::OrgRole;

/// Ledger channel for a registry change. The payload's `kind` says which.
pub const CHANNEL: &str = "agent.org.registry";

/// Ledger channel for an organization settings change (`docs/organization.md`).
pub const SETTINGS_CHANNEL: &str = "agent.org.settings";

/// The organization id of the default organization, the only one that exists
/// until tenancy lands. It is [`ua_core::DEFAULT_ORG`] under a registry-local
/// name; a caller's registry row belongs to the caller's organization, never
/// to this constant.
pub const DEFAULT_ORG_ID: &str = ua_core::DEFAULT_ORG;

pub const ISSUE_MEMBER_NOT_IN_ROSTER: &str = "member_not_in_agent_labels";
pub const ISSUE_ACTIVE_WITHOUT_OFFICE: &str = "active_identity_without_office";
pub const ISSUE_SERVICE_NOT_IN_ROSTER: &str = "service_identity_not_in_agent_labels";
pub const ISSUE_SERVICE_IN_OFFICE: &str = "service_identity_in_office";

const ROLES: [&str; 5] = ["org_owner", "org_admin", "team_lead", "member", "auditor"];
const SLUG_MAX: usize = 64;
const NAME_MAX: usize = 200;

/// An office as callers read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Office {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub profiles: Vec<String>,
    pub created_at: String,
}

/// A role grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoleGrant {
    pub label: String,
    pub role: String,
    pub added_by: String,
    pub added_at: String,
    /// The agent the grant is bound to; not in the reply (reads stay the
    /// same width).
    #[serde(skip)]
    pub principal_id: Option<String>,
}

/// An agent seat. `office` is the office slug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Seat {
    pub label: String,
    pub office: String,
    pub profile: String,
    pub agent_kind: String,
    pub created_at: String,
    /// The agent the seat is bound to; not in the reply.
    #[serde(skip)]
    pub principal_id: Option<String>,
}

/// One validation finding. `office` is the office slug, when the identity has one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub identity: String,
    pub office: Option<String>,
    pub issue: String,
}

/// The registry projection, in charter order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Registry {
    pub org_id: String,
    pub offices: Vec<Office>,
    pub roles: Vec<RoleGrant>,
    pub seats: Vec<Seat>,
    pub service_identities: Vec<String>,
    pub findings: Vec<Finding>,
}

/// What a register call did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outcome<T> {
    pub changed: bool,
    pub value: T,
}

/// Doctor view of [`Registry::findings`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    pub live: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct RegisterOffice {
    pub slug: String,
    pub name: String,
    pub profiles: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RegisterRole {
    pub label: String,
    pub role: String,
}

#[derive(Debug, Clone)]
pub struct RegisterSeat {
    pub label: String,
    pub office: String,
    pub profile: String,
    pub agent_kind: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegisterService {
    pub label: String,
}

/// An active identity: an agent row's label and its id (`agents.agent_id`,
/// `None` for a row without one).
pub type Active = (String, Option<String>);

/// The registry for `org_id`, with findings against the `active` agents.
///
/// `roster` is the closed identity roster. `None` is an open roster: every
/// label counts as admitted, so the two "not in the roster" findings stay quiet.
pub fn load(
    repo: &mut impl OrgRead,
    org_id: &str,
    roster: Option<&[String]>,
    active: &[Active],
) -> UaResult<Registry> {
    let offices: Vec<Office> = repo.offices(org_id)?.into_iter().map(office_view).collect();
    let roles: Vec<RoleGrant> = repo.roles(org_id)?.into_iter().map(role_view).collect();
    let seat_rows = repo.seats(org_id)?;
    let seats = seat_rows.iter().map(seat_view).collect::<Vec<_>>();
    let service_identities = repo.services(org_id)?;
    let findings = validate(&offices, &seats, &service_identities, roster, active);
    Ok(Registry { org_id: org_id.to_string(), offices, roles, seats, service_identities, findings })
}

/// Resolve an office by slug or by display name, case-insensitively.
/// Slug wins when a slug and another office's name fold to the same token.
pub fn find_office<'a>(registry: &'a Registry, query: &str) -> Option<&'a Office> {
    let token = query.trim();
    if token.is_empty() {
        return None;
    }
    registry
        .offices
        .iter()
        .find(|o| o.slug.eq_ignore_ascii_case(token))
        .or_else(|| registry.offices.iter().find(|o| o.name.eq_ignore_ascii_case(token)))
}

/// Whether a row naming `row_label`, bound to `row_id`, is held by the
/// identity `label` with the verified agent id `id`: a bound row by its id
/// only, an unbound row by its label (see the module docs). An identity
/// with no id holds no bound row, whatever label it gives. An unbound legacy
/// row is label-matched, so it passes to the label's next holder after a
/// forget until it is granted again. `id` is the caller's verified id
/// (`Caller::principal()`), never one derived from `label`.
pub fn holds(row_label: &str, row_id: Option<&str>, label: &str, id: Option<&str>) -> bool {
    match row_id {
        Some(bound) => id == Some(bound),
        None => row_label.eq_ignore_ascii_case(label.trim()),
    }
}

/// Office slugs that seat the identity `label` with agent id `id` (`None`
/// for an identity that has none: a person, an unverified caller), in charter
/// order. A seat bound to another id is not this identity's, even under its
/// label.
pub fn offices_for_identity(registry: &Registry, label: &str, id: Option<&str>) -> Vec<String> {
    registry
        .seats
        .iter()
        .filter(|s| holds(&s.label, s.principal_id.as_deref(), label, id))
        .map(|s| s.office.clone())
        .collect()
}

/// The first office that seats the identity, as [`offices_for_identity`].
pub fn office_for_identity(registry: &Registry, label: &str, id: Option<&str>) -> Option<String> {
    offices_for_identity(registry, label, id).into_iter().next()
}

/// The role granted to the identity `label` with agent id `id`, matched as
/// [`offices_for_identity`] matches seats.
pub fn role_for_identity<'a>(registry: &'a Registry, label: &str, id: Option<&str>) -> Option<&'a str> {
    registry
        .roles
        .iter()
        .find(|r| holds(&r.label, r.principal_id.as_deref(), label, id))
        .map(|r| r.role.as_str())
}

/// Findings in the original order: services, then seated members, then active
/// agents that have no office and are not service identities. An active
/// agent's office is a seat it [`holds`]: a seat bound to another agent's id
/// does not seat it, even under its label.
pub fn validate(
    offices: &[Office],
    seats: &[Seat],
    services: &[String],
    roster: Option<&[String]>,
    active: &[Active],
) -> Vec<Finding> {
    let mut services_sorted = services.to_vec();
    services_sorted.sort_by(|a, b| fold(a).cmp(&fold(b)).then(a.cmp(b)));
    let mut findings = Vec::new();
    for label in &services_sorted {
        if let Some(office) = seat_office(seats, label) {
            findings.push(finding(label, Some(office), ISSUE_SERVICE_IN_OFFICE));
        } else if !admitted(roster, label) {
            findings.push(finding(label, None, ISSUE_SERVICE_NOT_IN_ROSTER));
        }
    }
    for office in offices {
        for seat in seats.iter().filter(|s| s.office == office.slug) {
            if !admitted(roster, &seat.label) {
                findings.push(finding(&seat.label, Some(office.slug.clone()), ISSUE_MEMBER_NOT_IN_ROSTER));
            }
        }
    }
    let mut active_sorted = active.to_vec();
    active_sorted.sort_by(|(a, _), (b, _)| fold(a).cmp(&fold(b)).then(a.cmp(b)));
    for (label, id) in active_sorted {
        let seated = seats.iter().any(|s| holds(&s.label, s.principal_id.as_deref(), &label, id.as_deref()));
        let service = services.iter().any(|s| s.eq_ignore_ascii_case(&label));
        if !seated && !service {
            findings.push(finding(&label, None, ISSUE_ACTIVE_WITHOUT_OFFICE));
        }
    }
    findings
}

/// `live` when [`Registry::findings`] is empty.
pub fn health(registry: &Registry) -> Health {
    if registry.findings.is_empty() {
        Health {
            live: true,
            detail: format!(
                "offices {}, seats {}, roles {}, service identities {}",
                registry.offices.len(),
                registry.seats.len(),
                registry.roles.len(),
                registry.service_identities.len()
            ),
        }
    } else {
        let detail = registry
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.identity, f.issue))
            .collect::<Vec<_>>()
            .join("; ");
        Health { live: false, detail }
    }
}

pub fn register_office(
    repo: &mut impl OrgWrite,
    org_id: &str,
    input: RegisterOffice,
    actor: &str,
) -> UaResult<Outcome<Office>> {
    let slug = clean_slug(&input.slug)?;
    let name = clean_name(&input.name)?;
    let allowed = repo.allowed_profiles(org_id)?;
    let profiles = canonical_profiles(&input.profiles, &allowed)?;
    if repo.offices(org_id)?.iter().any(|o| o.slug == slug) {
        return Err(UaError::conflict(format!("office {slug:?} is already registered")));
    }
    let row = OfficeRow {
        id: ulid::Ulid::generate().to_string(),
        org_id: org_id.to_string(),
        slug,
        name,
        profiles,
        created_at: ua_core::time::now(),
    };
    repo.insert_office(&row)?;
    let office = office_view(row);
    repo.record(
        org_id,
        CHANNEL,
        json!({
            "kind": "office.registered",
            "org_id": org_id,
            "id": &office.id,
            "slug": &office.slug,
            "name": &office.name,
            "profiles": &office.profiles,
        }),
        actor,
    )?;
    Ok(Outcome { changed: true, value: office })
}

pub fn register_role(
    repo: &mut impl OrgWrite,
    org_id: &str,
    input: RegisterRole,
    actor: &str,
) -> UaResult<Outcome<RoleGrant>> {
    register_role_by(repo, org_id, input, None, actor, (None, None))
}

/// [`register_role`] recording `actor`'s verified `(kind, id)` pair beside
/// `added_by` (slice I7a of `docs/identity-migration.md`): the caller's own
/// pair from its credential (`Caller::actor_pair`), both halves or neither.
/// A re-grant writes the pair with the new `added_by` in one statement.
///
/// `holder` is the agent id the grant is bound to (slice I7d): the id of the
/// agent of `org_id` that holds the label now, verified by the caller (never
/// a request argument), or `None` to leave it unbound. Granting the same
/// role again to a row bound to another id (a forgotten agent's) rebinds it
/// to `holder` and is a change.
pub fn register_role_by(
    repo: &mut impl OrgWrite,
    org_id: &str,
    input: RegisterRole,
    holder: Option<&str>,
    actor: &str,
    actor_pair: ActorPair<'_>,
) -> UaResult<Outcome<RoleGrant>> {
    let label = clean_label(&input.label)?;
    let role = clean_role(&input.role)?;
    refuse_service(repo, org_id, &label)?;
    refuse_seat(repo, org_id, &label, "an identity label is a seat or a role, not both")?;
    let existing = repo.roles(org_id)?;
    if let Some(prev) = existing.iter().find(|r| r.label.eq_ignore_ascii_case(&label)) {
        if prev.role == role && prev.principal_id.as_deref() == holder {
            return Ok(Outcome { changed: false, value: role_view(prev.clone()) });
        }
        if prev.role == "org_owner"
            && role != "org_owner"
            && existing.iter().filter(|r| r.role == "org_owner").count() == 1
        {
            return Err(UaError::conflict("the last org_owner cannot be demoted"));
        }
        let row = RoleRow {
            org_id: org_id.to_string(),
            label: prev.label.clone(),
            role: role.to_string(),
            added_by: actor.to_string(),
            added_at: ua_core::time::now(),
            principal_id: holder.map(str::to_string),
        };
        repo.update_role(&row, actor_pair)?;
        let value = role_view(row);
        repo.record(
            org_id,
            CHANNEL,
            json!({
                "kind": "role.updated",
                "org_id": org_id,
                "label": &value.label,
                "role": &value.role,
                "previous": &prev.role,
                "principal_id": value.principal_id.as_deref(),
                "previous_principal_id": prev.principal_id.as_deref(),
            }),
            actor,
        )?;
        return Ok(Outcome { changed: true, value });
    }
    let row = RoleRow {
        org_id: org_id.to_string(),
        label,
        role: role.to_string(),
        added_by: actor.to_string(),
        added_at: ua_core::time::now(),
        principal_id: holder.map(str::to_string),
    };
    repo.insert_role(&row, actor_pair)?;
    let value = role_view(row);
    repo.record(
        org_id,
        CHANNEL,
        json!({
            "kind": "role.registered",
            "org_id": org_id,
            "label": &value.label,
            "role": &value.role,
        }),
        actor,
    )?;
    Ok(Outcome { changed: true, value })
}

pub fn register_seat(
    repo: &mut impl OrgWrite,
    org_id: &str,
    input: RegisterSeat,
    actor: &str,
) -> UaResult<Outcome<Seat>> {
    register_seat_by(repo, org_id, input, None, actor)
}

/// [`register_seat`] binding the seat to `holder`, as [`register_role_by`]
/// binds a grant: seating a label again with the same office, profile and
/// kind on a row bound to another id rebinds it and is a change.
pub fn register_seat_by(
    repo: &mut impl OrgWrite,
    org_id: &str,
    input: RegisterSeat,
    holder: Option<&str>,
    actor: &str,
) -> UaResult<Outcome<Seat>> {
    let label = clean_label(&input.label)?;
    let kind = clean_kind(input.agent_kind.as_deref())?;
    let office_query = input.office.trim();
    let offices = repo.offices(org_id)?;
    let office = offices
        .iter()
        .find(|o| o.slug.eq_ignore_ascii_case(office_query))
        .or_else(|| offices.iter().find(|o| o.name.eq_ignore_ascii_case(office_query)))
        .ok_or_else(|| UaError::not_found(format!("unknown office {office_query:?}")))?;
    let allowed = repo.allowed_profiles(org_id)?;
    let profile = one_profile(&input.profile, &allowed)?;
    if !office.profiles.iter().any(|p| p == profile) {
        return Err(UaError::invalid(format!("profile {profile:?} is not in office {:?}", office.slug)));
    }
    refuse_service(repo, org_id, &label)?;
    refuse_role(repo, org_id, &label, "an identity label is a seat or a role, not both")?;
    let existing = repo.seats(org_id)?;
    if let Some(prev) = existing.iter().find(|s| s.label.eq_ignore_ascii_case(&label)) {
        if prev.office_id == office.id
            && prev.profile == profile
            && prev.agent_kind == kind
            && prev.principal_id.as_deref() == holder
        {
            return Ok(Outcome { changed: false, value: seat_view(prev) });
        }
        let row = NewSeat {
            org_id: org_id.to_string(),
            label: prev.label.clone(),
            office_id: office.id.clone(),
            profile: profile.to_string(),
            agent_kind: kind.to_string(),
            created_at: prev.created_at.clone(),
            principal_id: holder.map(str::to_string),
        };
        repo.update_seat(&row)?;
        let value = Seat {
            label: prev.label.clone(),
            office: office.slug.clone(),
            profile: profile.to_string(),
            agent_kind: kind.to_string(),
            created_at: prev.created_at.clone(),
            principal_id: holder.map(str::to_string),
        };
        repo.record(
            org_id,
            CHANNEL,
            json!({
                "kind": "seat.updated",
                "org_id": org_id,
                "label": &value.label,
                "office": &value.office,
                "profile": &value.profile,
                "agent_kind": &value.agent_kind,
                "previous_office": &prev.office_slug,
                "principal_id": value.principal_id.as_deref(),
                "previous_principal_id": prev.principal_id.as_deref(),
            }),
            actor,
        )?;
        return Ok(Outcome { changed: true, value });
    }
    let created_at = ua_core::time::now();
    let row = NewSeat {
        org_id: org_id.to_string(),
        label: label.clone(),
        office_id: office.id.clone(),
        profile: profile.to_string(),
        agent_kind: kind.to_string(),
        created_at: created_at.clone(),
        principal_id: holder.map(str::to_string),
    };
    repo.insert_seat(&row)?;
    let value = Seat {
        label,
        office: office.slug.clone(),
        profile: profile.to_string(),
        agent_kind: kind.to_string(),
        created_at,
        principal_id: holder.map(str::to_string),
    };
    repo.record(
        org_id,
        CHANNEL,
        json!({
            "kind": "seat.registered",
            "org_id": org_id,
            "label": &value.label,
            "office": &value.office,
            "profile": &value.profile,
            "agent_kind": &value.agent_kind,
        }),
        actor,
    )?;
    Ok(Outcome { changed: true, value })
}

pub fn register_service(
    repo: &mut impl OrgWrite,
    org_id: &str,
    input: RegisterService,
    actor: &str,
) -> UaResult<Outcome<String>> {
    let label = clean_label(&input.label)?;
    if let Some(kept) = repo.services(org_id)?.into_iter().find(|s| s.eq_ignore_ascii_case(&label)) {
        return Ok(Outcome { changed: false, value: kept });
    }
    refuse_seat(repo, org_id, &label, "a service identity holds no office")?;
    refuse_role(repo, org_id, &label, "a service identity holds no role")?;
    repo.insert_service(org_id, &label)?;
    repo.record(
        org_id,
        CHANNEL,
        json!({ "kind": "service.registered", "org_id": org_id, "label": &label }),
        actor,
    )?;
    Ok(Outcome { changed: true, value: label })
}

/// Organization settings returned by [`update_settings`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OrgSettings {
    pub allow_remote_embedder: bool,
    /// Roles whose membership in this organization may resolve approvals
    /// there (task #3102). Default `["org_owner"]`.
    pub approval_roles: Vec<String>,
    /// Whether this organization permits model-assisted KG extraction (task #3149).
    /// Off by default; requires `org_owner` authority to toggle.
    pub kg_model_extraction: bool,
    /// Optional organization-specific confidence threshold for auto-accepting
    /// model-extracted facts on `auto_accept` predicates. `None` inherits the
    /// hub default; when set, must be `>=` the hub default.
    pub kg_accept_threshold: Option<f64>,
    /// Whether `idle_watchdog` nudge steering is enabled for this organization (default false).
    pub steering_idle_watchdog: bool,
    /// Idle window in seconds before `idle_watchdog` nudges a claimed worker (60..=86400; default 900).
    pub steering_idle_window_secs: i64,
    /// Whether `publish_nudge` steering is enabled for this organization (default false).
    pub steering_publish_nudge: bool,
    /// Maximum nudges per worker per rule while the same claim is held (1..=20; default 3).
    pub steering_max_nudges_per_claim: i64,
    /// Whether `silence_watchdog` steering is enabled for this organization (default false).
    pub steering_silence_watchdog: bool,
    /// Silence window in seconds before `silence_watchdog` warns/escalates (300..=86400; default 1800).
    pub steering_silence_window_secs: i64,
    /// Whether `duplicate_claim_guard` steering is enabled for this organization (default false).
    pub steering_duplicate_claim_guard: bool,
    /// Steering halt rule execution mode (`"warn"` or `"enforce"`; default `"warn"`).
    pub steering_halt_mode: String,
    /// Hourly circuit breaker cap on non-warn halt attempts (1..=20; default 3).
    pub steering_max_halts_per_hour: i64,
    /// Per-org opt-in allow-list of tools eligible for reusable approval passes (`#3185`; default `[]`).
    pub approval_reusable_pass_tools: Vec<String>,
    /// Profiles sessions, offices, seats, and memberships in this organization may hold (`#2743` S2).
    pub allowed_profiles: Vec<String>,
}

/// Input for [`update_settings`]. A `None` field leaves that setting as it is.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UpdateOrgSettings {
    pub allow_remote_embedder: Option<bool>,
    pub approval_roles: Option<Vec<String>>,
    pub kg_model_extraction: Option<bool>,
    pub kg_accept_threshold: Option<f64>,
    pub steering_idle_watchdog: Option<bool>,
    pub steering_idle_window_secs: Option<i64>,
    pub steering_publish_nudge: Option<bool>,
    pub steering_max_nudges_per_claim: Option<i64>,
    pub steering_silence_watchdog: Option<bool>,
    pub steering_silence_window_secs: Option<i64>,
    pub steering_duplicate_claim_guard: Option<bool>,
    pub steering_halt_mode: Option<String>,
    pub steering_max_halts_per_hour: Option<i64>,
    pub approval_reusable_pass_tools: Option<Vec<String>>,
    pub allowed_profiles: Option<Vec<String>>,
}

/// Validate and canonicalize `orgs.allowed_profiles`: non-empty, deduplicated,
/// sorted, every entry an org-assignable built-in, legacy alias, or valid
/// custom profile slug (never `acp-session` or `operator`).
pub fn validate_allowed_profiles(profiles: &[String]) -> UaResult<Vec<String>> {
    let mut chosen: Vec<String> = Vec::new();
    for raw in profiles {
        let parsed = Profile::parse_org_assignable_id(raw.trim())
            .map_err(|e| UaError::invalid(format!("allowed_profiles: {e}")))?;
        let name = parsed.as_str().to_string();
        if !chosen.iter().any(|p| p == &name) {
            chosen.push(name);
        }
    }
    if chosen.is_empty() {
        return Err(UaError::invalid("allowed_profiles must name at least one profile"));
    }
    chosen.sort();
    Ok(chosen)
}

/// Validate a requested `orgs.allowed_profiles` update and, for the default
/// organization only, preserve any reserved non-org-assignable built-ins (such
/// as `operator` or `acp-session`) that were already present in `old_allowed`.
/// Callers still cannot pass or add reserved names, and non-default
/// organizations are unchanged.
pub fn resolve_updated_allowed_profiles(
    org_id: &str,
    old_allowed: &[String],
    requested: &[String],
) -> UaResult<Vec<String>> {
    let mut merged = validate_allowed_profiles(requested)?;
    if org_id == ua_core::DEFAULT_ORG {
        for existing in old_allowed {
            if Profile::parse_id(existing).is_ok_and(|p| !p.org_assignable())
                && !merged.iter().any(|p| p == existing)
            {
                merged.push(existing.clone());
            }
        }
        merged.sort();
    }
    Ok(merged)
}

/// Load all active signing-in `(role, explicit_profile)` holders of `org`
/// (tasks `#3456`, `#3458`).
pub fn active_decider_holders(c: &Connection, org: &str) -> UaResult<Vec<(OrgRole, Option<String>)>> {
    let raw = ua_store::people::active_membership_roles(c, org)?;
    let mut out = Vec::with_capacity(raw.len());
    for (role_str, profile) in raw {
        if let Some(role) = OrgRole::parse(&role_str) {
            out.push((role, profile));
        }
    }
    Ok(out)
}

/// Whether at least one active holder in `holders` holds a role in `roles`
/// whose resolved profile (explicit valid membership profile if set, else the
/// role ladder under `allowed`) allows `approval_resolve` under `(org_defs,
/// corrupt)` (tasks `#3456`, `#3458`).
pub fn has_decider_with_defs(
    catalog: &ua_core::ProfileCatalog,
    org: &str,
    allowed: &[String],
    roles: &[String],
    holders: &[(OrgRole, Option<String>)],
    org_defs: &BTreeMap<String, ua_core::ProfileDef>,
    corrupt: &BTreeSet<String>,
) -> bool {
    let overlaid = catalog.with_org_overlay(org, org_defs, corrupt, allowed);
    holders.iter().any(|(role, explicit_profile)| {
        if !roles.iter().any(|r| r == role.as_str()) {
            return false;
        }
        let profile = match explicit_profile.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => match Profile::parse_org_assignable_id(raw) {
                Ok(explicit)
                    if explicit.org_assignable()
                        && allowed.iter().any(|a| {
                            Profile::parse_org_assignable_id(a.trim()).is_ok_and(|a| a == explicit)
                        }) =>
                {
                    explicit
                }
                _ => crate::people::role_profile(*role, allowed),
            },
            None => crate::people::role_profile(*role, allowed),
        };
        overlaid.resolve_for_org(org, &profile).is_some_and(|p| p.allows_tool("approval_resolve"))
    })
}

/// Refuse resulting `(allowed, roles, org_defs, corrupt)` state under which no
/// active member in `org` could decide an approval (tasks `#3456`, `#3458`).
/// In the default organization hub owners decide, whatever these lists say.
pub fn require_a_decider_with_defs(
    catalog: &ua_core::ProfileCatalog,
    org: &str,
    allowed: &[String],
    roles: &[String],
    holders: &[(OrgRole, Option<String>)],
    org_defs: &BTreeMap<String, ua_core::ProfileDef>,
    corrupt: &BTreeSet<String>,
) -> UaResult<()> {
    if org == ua_core::DEFAULT_ORG {
        return Ok(());
    }
    if has_decider_with_defs(catalog, org, allowed, roles, holders, org_defs, corrupt) {
        return Ok(());
    }
    Err(UaError::conflict_code(
        "no_approver",
        format!(
            "nobody could decide this organization's approvals: under allowed_profiles [{}] no active \
             member holding a role in approval_roles [{}] gets a profile that allows approval_resolve; \
             keep \"approver\" or \"coordinator\" in allowed_profiles and an active holder in \
             approval_roles; nothing was written",
            allowed.join(", "),
            roles.join(", ")
        ),
    ))
}

/// Refuse settings under which nobody in `org` could decide an approval (tasks
/// `#3456`, `#3458`): no active member holding a role in the resulting
/// `approval_roles` gets, under the resulting `allowed_profiles` and org
/// profile definitions, a profile that carries `approval_resolve`. Undoing
/// such a change needs an approval itself. In the default organization the hub
/// owners decide, whatever these lists say.
pub fn require_a_decider(
    c: &Connection,
    catalog: &ua_core::ProfileCatalog,
    org: &str,
    allowed: Option<&[String]>,
    roles: Option<&[String]>,
) -> UaResult<()> {
    if org == ua_core::DEFAULT_ORG {
        return Ok(());
    }
    let allowed = match allowed {
        Some(requested) => validate_allowed_profiles(requested)?,
        None => SqliteOrg::new(c).allowed_profiles(org)?,
    };
    let roles = match roles {
        Some(requested) => validate_approver_roles(requested)?,
        None => SqliteOrg::new(c).approval_roles(org)?,
    };
    let holders = active_decider_holders(c, org)?;
    let defs = ua_store::profiles::load_org_defs(c, org)?;
    require_a_decider_with_defs(catalog, org, &allowed, &roles, &holders, &defs.defs, &defs.corrupt)
}

/// Validate and canonicalize an organization's reusable approval pass tool
/// allow-list: every tool must belong to the compiled low-risk opt-in set
/// (`ua_store::approvals::REUSABLE_PASS_ELIGIBLE_TOOLS`), deduplicated and sorted.
pub fn validate_reusable_pass_tools(tools: &[String]) -> UaResult<Vec<String>> {
    let mut chosen: Vec<String> = Vec::new();
    for raw in tools {
        let name = raw.trim();
        if !ua_store::approvals::REUSABLE_PASS_ELIGIBLE_TOOLS.contains(&name) {
            return Err(UaError::invalid(format!(
                "approval_reusable_pass_tools: tool {raw:?} is not eligible for reusable passes; \
                 allowed tools: {}",
                ua_store::approvals::REUSABLE_PASS_ELIGIBLE_TOOLS.join(", ")
            )));
        }
        if !chosen.iter().any(|t| t == name) {
            chosen.push(name.to_string());
        }
    }
    chosen.sort();
    Ok(chosen)
}

/// Validate and canonicalize an organization's approver roles: at least one,
/// unique, only writer roles (`org_owner`, `org_admin`, `team_lead`,
/// `member`; never an `auditor`), strongest first as [`OrgRole::ALL`].
pub fn validate_approver_roles(roles: &[String]) -> UaResult<Vec<String>> {
    let mut chosen: Vec<OrgRole> = Vec::new();
    for raw in roles {
        let role = OrgRole::parse(raw.trim())
            .ok_or_else(|| UaError::invalid(format!("approval roles: unknown role {raw:?}")))?;
        if role == OrgRole::Auditor {
            return Err(UaError::invalid("approval roles: an auditor reads only and cannot approve"));
        }
        if chosen.contains(&role) {
            return Err(UaError::invalid(format!("approval roles: duplicate role {}", role.as_str())));
        }
        chosen.push(role);
    }
    if chosen.is_empty() {
        return Err(UaError::invalid("approval roles must name at least one role"));
    }
    chosen.sort_by_key(|r| OrgRole::ALL.iter().position(|x| x == r).unwrap_or(usize::MAX));
    Ok(chosen.into_iter().map(|r| r.as_str().to_string()).collect())
}

/// Update organization settings on `orgs` and append an `agent.org.settings`
/// ledger event with old and new values in the same write transaction.
pub fn update_settings(
    repo: &mut impl OrgWrite,
    org_id: &str,
    input: UpdateOrgSettings,
    actor: &str,
) -> UaResult<Outcome<OrgSettings>> {
    if input.allow_remote_embedder.is_none()
        && input.approval_roles.is_none()
        && input.kg_model_extraction.is_none()
        && input.kg_accept_threshold.is_none()
        && input.steering_idle_watchdog.is_none()
        && input.steering_idle_window_secs.is_none()
        && input.steering_publish_nudge.is_none()
        && input.steering_max_nudges_per_claim.is_none()
        && input.steering_silence_watchdog.is_none()
        && input.steering_silence_window_secs.is_none()
        && input.steering_duplicate_claim_guard.is_none()
        && input.steering_halt_mode.is_none()
        && input.steering_max_halts_per_hour.is_none()
        && input.approval_reusable_pass_tools.is_none()
        && input.allowed_profiles.is_none()
    {
        return Err(UaError::invalid(
            "nothing to update: pass allowed_profiles, allow_remote_embedder, approval_roles, \
             approval_reusable_pass_tools, kg_model_extraction, kg_accept_threshold, \
             or a steering_* setting",
        ));
    }
    if let Some(t) = input.kg_accept_threshold
        && (!t.is_finite() || !(0.0..=1.0).contains(&t))
    {
        return Err(UaError::invalid("kg_accept_threshold must be a finite number between 0.0 and 1.0"));
    }
    if let Some(secs) = input.steering_idle_window_secs
        && !(ua_store::steering::MIN_IDLE_WINDOW_SECS..=ua_store::steering::MAX_IDLE_WINDOW_SECS)
            .contains(&secs)
    {
        return Err(UaError::invalid(format!(
            "steering_idle_window_secs must be between {} and {}",
            ua_store::steering::MIN_IDLE_WINDOW_SECS,
            ua_store::steering::MAX_IDLE_WINDOW_SECS
        )));
    }
    if let Some(cap) = input.steering_max_nudges_per_claim
        && !(ua_store::steering::MIN_MAX_NUDGES_PER_CLAIM..=ua_store::steering::MAX_MAX_NUDGES_PER_CLAIM)
            .contains(&cap)
    {
        return Err(UaError::invalid(format!(
            "steering_max_nudges_per_claim must be between {} and {}",
            ua_store::steering::MIN_MAX_NUDGES_PER_CLAIM,
            ua_store::steering::MAX_MAX_NUDGES_PER_CLAIM
        )));
    }
    if let Some(secs) = input.steering_silence_window_secs
        && !(ua_store::steering::MIN_SILENCE_WINDOW_SECS..=ua_store::steering::MAX_SILENCE_WINDOW_SECS)
            .contains(&secs)
    {
        return Err(UaError::invalid(format!(
            "steering_silence_window_secs must be between {} and {}",
            ua_store::steering::MIN_SILENCE_WINDOW_SECS,
            ua_store::steering::MAX_SILENCE_WINDOW_SECS
        )));
    }
    if let Some(cap) = input.steering_max_halts_per_hour
        && !(ua_store::steering::MIN_MAX_HALTS_PER_HOUR..=ua_store::steering::MAX_MAX_HALTS_PER_HOUR)
            .contains(&cap)
    {
        return Err(UaError::invalid(format!(
            "steering_max_halts_per_hour must be between {} and {}",
            ua_store::steering::MIN_MAX_HALTS_PER_HOUR,
            ua_store::steering::MAX_MAX_HALTS_PER_HOUR
        )));
    }
    let parsed_halt_mode = match input.steering_halt_mode.as_deref() {
        Some(raw) => {
            let mode = ua_store::org::SteeringHaltMode::parse(raw).ok_or_else(|| {
                UaError::invalid(format!("steering_halt_mode must be \"warn\" or \"enforce\", got {raw:?}"))
            })?;
            if mode == ua_store::org::SteeringHaltMode::Enforce {
                return Err(UaError::invalid(
                    "steering_halt_mode = \"enforce\" is not available yet (Slice 1 is warn-only; \
                     enforce mode is enabled in Slice 2 so organizations cannot pre-arm automated halts)",
                ));
            }
            Some(mode)
        }
        None => None,
    };
    let old_embedder = repo.allow_remote_embedder(org_id)?;
    let old_roles = repo.approval_roles(org_id)?;
    let old_reusable_tools = repo.approval_reusable_pass_tools(org_id)?;
    let old_allowed_profiles = repo.allowed_profiles(org_id)?;
    let old_kg_extract = repo.kg_model_extraction(org_id)?;
    let old_kg_threshold = repo.kg_accept_threshold(org_id)?;
    let old_steering = repo.steering_settings(org_id)?;
    let new_embedder = input.allow_remote_embedder.unwrap_or(old_embedder);
    let new_roles = match input.approval_roles {
        Some(roles) => validate_approver_roles(&roles)?,
        None => old_roles.clone(),
    };
    let new_reusable_tools = match input.approval_reusable_pass_tools {
        Some(tools) => validate_reusable_pass_tools(&tools)?,
        None => old_reusable_tools.clone(),
    };
    let new_allowed_profiles = match input.allowed_profiles {
        Some(profiles) => resolve_updated_allowed_profiles(org_id, &old_allowed_profiles, &profiles)?,
        None => old_allowed_profiles.clone(),
    };
    let new_kg_extract = input.kg_model_extraction.unwrap_or(old_kg_extract);
    let new_kg_threshold = input.kg_accept_threshold.or(old_kg_threshold);
    let new_steering = ua_store::org::SteeringOrgSettings {
        idle_watchdog: input.steering_idle_watchdog.unwrap_or(old_steering.idle_watchdog),
        idle_window_secs: input.steering_idle_window_secs.unwrap_or(old_steering.idle_window_secs),
        publish_nudge: input.steering_publish_nudge.unwrap_or(old_steering.publish_nudge),
        max_nudges_per_claim: input
            .steering_max_nudges_per_claim
            .unwrap_or(old_steering.max_nudges_per_claim),
        silence_watchdog: input.steering_silence_watchdog.unwrap_or(old_steering.silence_watchdog),
        silence_window_secs: input.steering_silence_window_secs.unwrap_or(old_steering.silence_window_secs),
        duplicate_claim_guard: input
            .steering_duplicate_claim_guard
            .unwrap_or(old_steering.duplicate_claim_guard),
        halt_mode: parsed_halt_mode.unwrap_or(old_steering.halt_mode),
        max_halts_per_hour: input.steering_max_halts_per_hour.unwrap_or(old_steering.max_halts_per_hour),
    };
    if old_embedder == new_embedder
        && old_roles == new_roles
        && old_reusable_tools == new_reusable_tools
        && old_allowed_profiles == new_allowed_profiles
        && old_kg_extract == new_kg_extract
        && old_kg_threshold == new_kg_threshold
        && old_steering == new_steering
    {
        return Ok(Outcome {
            changed: false,
            value: OrgSettings {
                allow_remote_embedder: old_embedder,
                approval_roles: old_roles,
                kg_model_extraction: old_kg_extract,
                kg_accept_threshold: old_kg_threshold,
                steering_idle_watchdog: old_steering.idle_watchdog,
                steering_idle_window_secs: old_steering.idle_window_secs,
                steering_publish_nudge: old_steering.publish_nudge,
                steering_max_nudges_per_claim: old_steering.max_nudges_per_claim,
                steering_silence_watchdog: old_steering.silence_watchdog,
                steering_silence_window_secs: old_steering.silence_window_secs,
                steering_duplicate_claim_guard: old_steering.duplicate_claim_guard,
                steering_halt_mode: old_steering.halt_mode.as_str().to_string(),
                steering_max_halts_per_hour: old_steering.max_halts_per_hour,
                approval_reusable_pass_tools: old_reusable_tools,
                allowed_profiles: old_allowed_profiles,
            },
        });
    }
    if old_embedder != new_embedder {
        repo.set_allow_remote_embedder(org_id, new_embedder)?;
    }
    if old_roles != new_roles {
        repo.set_approval_roles(org_id, &new_roles)?;
    }
    if old_reusable_tools != new_reusable_tools {
        repo.set_approval_reusable_pass_tools(org_id, &new_reusable_tools)?;
    }
    if old_allowed_profiles != new_allowed_profiles {
        repo.set_allowed_profiles(org_id, &new_allowed_profiles)?;
    }
    if old_kg_extract != new_kg_extract {
        repo.set_kg_model_extraction(org_id, new_kg_extract)?;
    }
    if old_kg_threshold != new_kg_threshold {
        repo.set_kg_accept_threshold(org_id, new_kg_threshold)?;
    }
    if old_steering != new_steering {
        repo.set_steering_settings(org_id, new_steering)?;
    }
    repo.record(
        org_id,
        SETTINGS_CHANNEL,
        json!({
            "org_id": org_id,
            "allow_remote_embedder": { "old": old_embedder, "new": new_embedder },
            "approval_roles": { "old": old_roles, "new": new_roles },
            "kg_model_extraction": { "old": old_kg_extract, "new": new_kg_extract },
            "kg_accept_threshold": { "old": old_kg_threshold, "new": new_kg_threshold },
            "steering_idle_watchdog": { "old": old_steering.idle_watchdog, "new": new_steering.idle_watchdog },
            "steering_idle_window_secs": { "old": old_steering.idle_window_secs, "new": new_steering.idle_window_secs },
            "steering_publish_nudge": { "old": old_steering.publish_nudge, "new": new_steering.publish_nudge },
            "steering_max_nudges_per_claim": { "old": old_steering.max_nudges_per_claim, "new": new_steering.max_nudges_per_claim },
            "steering_silence_watchdog": { "old": old_steering.silence_watchdog, "new": new_steering.silence_watchdog },
            "steering_silence_window_secs": { "old": old_steering.silence_window_secs, "new": new_steering.silence_window_secs },
            "steering_duplicate_claim_guard": { "old": old_steering.duplicate_claim_guard, "new": new_steering.duplicate_claim_guard },
            "steering_halt_mode": { "old": old_steering.halt_mode.as_str(), "new": new_steering.halt_mode.as_str() },
            "steering_max_halts_per_hour": { "old": old_steering.max_halts_per_hour, "new": new_steering.max_halts_per_hour },
            "approval_reusable_pass_tools": { "old": old_reusable_tools, "new": new_reusable_tools },
            "allowed_profiles": { "old": old_allowed_profiles, "new": new_allowed_profiles },
        }),
        actor,
    )?;
    Ok(Outcome {
        changed: true,
        value: OrgSettings {
            allow_remote_embedder: new_embedder,
            approval_roles: new_roles,
            kg_model_extraction: new_kg_extract,
            kg_accept_threshold: new_kg_threshold,
            steering_idle_watchdog: new_steering.idle_watchdog,
            steering_idle_window_secs: new_steering.idle_window_secs,
            steering_publish_nudge: new_steering.publish_nudge,
            steering_max_nudges_per_claim: new_steering.max_nudges_per_claim,
            steering_silence_watchdog: new_steering.silence_watchdog,
            steering_silence_window_secs: new_steering.silence_window_secs,
            steering_duplicate_claim_guard: new_steering.duplicate_claim_guard,
            steering_halt_mode: new_steering.halt_mode.as_str().to_string(),
            steering_max_halts_per_hour: new_steering.max_halts_per_hour,
            approval_reusable_pass_tools: new_reusable_tools,
            allowed_profiles: new_allowed_profiles,
        },
    })
}

fn refuse_service(repo: &mut impl OrgRead, org_id: &str, label: &str) -> UaResult<()> {
    if repo.services(org_id)?.iter().any(|s| s.eq_ignore_ascii_case(label)) {
        return Err(UaError::conflict("a service identity holds no office and no role"));
    }
    Ok(())
}

fn refuse_seat(repo: &mut impl OrgRead, org_id: &str, label: &str, message: &str) -> UaResult<()> {
    if repo.seats(org_id)?.iter().any(|s| s.label.eq_ignore_ascii_case(label)) {
        return Err(UaError::conflict(message));
    }
    Ok(())
}

fn refuse_role(repo: &mut impl OrgRead, org_id: &str, label: &str, message: &str) -> UaResult<()> {
    if repo.roles(org_id)?.iter().any(|r| r.label.eq_ignore_ascii_case(label)) {
        return Err(UaError::conflict(message));
    }
    Ok(())
}

fn office_view(row: OfficeRow) -> Office {
    Office { id: row.id, slug: row.slug, name: row.name, profiles: row.profiles, created_at: row.created_at }
}

fn role_view(row: RoleRow) -> RoleGrant {
    RoleGrant {
        label: row.label,
        role: row.role,
        added_by: row.added_by,
        added_at: row.added_at,
        principal_id: row.principal_id,
    }
}

fn seat_view(row: &ua_store::org::SeatRow) -> Seat {
    Seat {
        label: row.label.clone(),
        office: row.office_slug.clone(),
        profile: row.profile.clone(),
        agent_kind: row.agent_kind.clone(),
        created_at: row.created_at.clone(),
        principal_id: row.principal_id.clone(),
    }
}

fn finding(identity: &str, office: Option<String>, issue: &str) -> Finding {
    Finding { identity: identity.to_string(), office, issue: issue.to_string() }
}

fn seat_office(seats: &[Seat], label: &str) -> Option<String> {
    seats.iter().find(|s| s.label.eq_ignore_ascii_case(label)).map(|s| s.office.clone())
}

fn admitted(roster: Option<&[String]>, label: &str) -> bool {
    match roster {
        None => true,
        Some(labels) => labels.iter().any(|l| l.eq_ignore_ascii_case(label)),
    }
}

fn fold(label: &str) -> String {
    label.to_ascii_lowercase()
}

/// A role, seat or service identity label. Registering one creates a grant
/// for it, so it takes the rule for a new name (§3), as before gate 1.
fn clean_label(raw: &str) -> UaResult<String> {
    names::clean_name(NameKind::Agent, "label", raw)
}

fn clean_slug(raw: &str) -> UaResult<String> {
    let slug = raw.trim();
    let ok = (1..=SLUG_MAX).contains(&slug.len())
        && slug.split('-').all(|part| {
            !part.is_empty() && part.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        });
    if !ok {
        return Err(UaError::invalid(format!("invalid office slug {raw:?}")));
    }
    Ok(slug.to_string())
}

fn clean_name(raw: &str) -> UaResult<String> {
    let name = raw.trim();
    if name.is_empty() || name.len() > NAME_MAX || name.chars().any(char::is_control) {
        return Err(UaError::invalid("office name must be 1-200 characters without control characters"));
    }
    Ok(name.to_string())
}

fn clean_role(raw: &str) -> UaResult<&'static str> {
    let role = raw.trim();
    ROLES.into_iter().find(|r| *r == role).ok_or_else(|| UaError::invalid(format!("unknown role {raw:?}")))
}

fn clean_kind(raw: Option<&str>) -> UaResult<&'static str> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok("local"),
        Some("local") => Ok("local"),
        Some("cloud") => Ok("cloud"),
        Some(other) => Err(UaError::invalid(format!("unknown agent kind {other:?}"))),
    }
}

fn one_profile<'a>(name: &str, allowed: &'a [String]) -> UaResult<&'a str> {
    let profile = Profile::parse_org_assignable_id(name.trim()).map_err(UaError::invalid)?;
    allowed.iter().find(|p| p.as_str() == profile.as_str()).map(String::as_str).ok_or_else(|| {
        UaError::invalid(format!("profile {name:?} is outside this organization's allowed profiles"))
    })
}

fn canonical_profiles(names: &[String], allowed: &[String]) -> UaResult<Vec<String>> {
    if names.is_empty() {
        return Err(UaError::invalid("an office needs at least one profile"));
    }
    let mut profiles = Vec::new();
    for name in names {
        let profile = one_profile(name, allowed)?;
        if !profiles.iter().any(|p: &String| p == profile) {
            profiles.push(profile.to_string());
        }
    }
    profiles.sort();
    Ok(profiles)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn office(slug: &str, name: &str) -> Office {
        Office {
            id: slug.into(),
            slug: slug.into(),
            name: name.into(),
            profiles: vec!["developer".into()],
            created_at: String::new(),
        }
    }

    fn seat(label: &str, office: &str) -> Seat {
        Seat {
            label: label.into(),
            office: office.into(),
            profile: "developer".into(),
            agent_kind: "local".into(),
            created_at: String::new(),
            principal_id: None,
        }
    }

    #[test]
    fn validation_matches_the_registry_findings() {
        let offices = vec![office("platform", "Platform")];
        let seats = vec![seat("builder-1", "platform")];
        let missing = validate(&offices, &seats, &[], Some(&["builder-1".into()]), &[]);
        assert!(missing.is_empty());

        let unknown = validate(
            &offices,
            &[seat("Missing-One", "platform"), seat("builder-1", "platform")],
            &[],
            Some(&["builder-1".into()]),
            &[],
        );
        assert_eq!(unknown.len(), 1);
        assert_eq!(unknown[0].identity, "Missing-One");
        assert_eq!(unknown[0].issue, ISSUE_MEMBER_NOT_IN_ROSTER);
        assert_eq!(unknown[0].office.as_deref(), Some("platform"));

        let active = validate(&offices, &seats, &[], None, &[("mystery-agent".into(), None)]);
        assert_eq!(active[0].issue, ISSUE_ACTIVE_WITHOUT_OFFICE);

        let services = vec!["bridge-sender".into()];
        let exempt = validate(
            &offices,
            &seats,
            &services,
            Some(&["builder-1".into(), "bridge-sender".into()]),
            &[("bridge-sender".into(), None), ("mystery-agent".into(), None)],
        );
        assert_eq!(exempt.len(), 1);
        assert_eq!(exempt[0].identity, "mystery-agent");

        let not_listed = validate(&offices, &seats, &services, Some(&["builder-1".into()]), &[]);
        assert_eq!(not_listed[0].issue, ISSUE_SERVICE_NOT_IN_ROSTER);

        let seated = vec![seat("builder-1", "platform")];
        let in_office = validate(&offices, &seated, &["builder-1".into()], Some(&["builder-1".into()]), &[]);
        assert!(
            in_office
                .iter()
                .any(|f| f.issue == ISSUE_SERVICE_IN_OFFICE && f.office.as_deref() == Some("platform"))
        );
    }

    #[test]
    fn an_open_roster_does_not_flag_members() {
        let findings = validate(
            &[office("platform", "Platform")],
            &[seat("builder-1", "platform")],
            &["bridge-sender".into()],
            None,
            &[],
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn office_lookup_is_case_insensitive_and_slug_wins() {
        let registry = Registry {
            org_id: DEFAULT_ORG_ID.into(),
            offices: vec![office("platform", "Review"), office("review", "Platform")],
            roles: vec![],
            seats: vec![seat("builder-1", "platform"), seat("reviewer-1", "review")],
            service_identities: vec![],
            findings: vec![],
        };
        // "Platform" matches the slug `platform` before the other office's name.
        assert_eq!(find_office(&registry, " Platform ").map(|o| o.slug.as_str()), Some("platform"));
        // "Review" matches the slug `review` before the other office's name.
        assert_eq!(find_office(&registry, "Review").map(|o| o.slug.as_str()), Some("review"));
        assert_eq!(offices_for_identity(&registry, "Builder-1", None), vec!["platform".to_string()]);
        assert_eq!(office_for_identity(&registry, "reviewer-1", None).as_deref(), Some("review"));
        assert_eq!(office_for_identity(&registry, "nobody", None), None);
    }

    fn bound(mut s: Seat, id: &str) -> Seat {
        s.principal_id = Some(id.into());
        s
    }

    fn grant(label: &str, role: &str, id: Option<&str>) -> RoleGrant {
        RoleGrant {
            label: label.into(),
            role: role.into(),
            added_by: "operator".into(),
            added_at: String::new(),
            principal_id: id.map(str::to_string),
        }
    }

    /// Slice I7d: a grant or seat bound to an agent's id is that agent's
    /// under any label and never another's under its label; an unbound one
    /// is matched by its label, by an identity with an id or without one.
    #[test]
    fn a_bound_grant_or_seat_is_held_by_its_id_and_an_unbound_one_by_its_label() {
        let registry = Registry {
            org_id: DEFAULT_ORG_ID.into(),
            offices: vec![office("platform", "Platform"), office("review", "Review")],
            roles: vec![grant("agent-1", "member", Some("id-x")), grant("operator", "org_owner", None)],
            seats: vec![bound(seat("agent-1", "platform"), "id-x"), seat("reviewer-1", "review")],
            service_identities: vec![],
            findings: vec![],
        };
        // The bound rows: the agent's id holds them under its label or a new one.
        assert_eq!(role_for_identity(&registry, "agent-1", Some("id-x")), Some("member"));
        assert_eq!(role_for_identity(&registry, "agent-9", Some("id-x")), Some("member"));
        assert_eq!(office_for_identity(&registry, "Agent-1", Some("id-x")).as_deref(), Some("platform"));
        // The label's next holder, and an identity with no id, hold neither.
        for id in [Some("id-y"), None] {
            assert_eq!(role_for_identity(&registry, "agent-1", id), None, "{id:?}");
            assert!(offices_for_identity(&registry, "agent-1", id).is_empty(), "{id:?}");
        }
        // The unbound rows, by label, with an id or without one.
        for id in [Some("id-z"), None] {
            assert_eq!(role_for_identity(&registry, "Operator", id), Some("org_owner"));
            assert_eq!(office_for_identity(&registry, "reviewer-1", id).as_deref(), Some("review"));
        }
        assert!(holds("a", None, " A ", None));
        assert!(!holds("a", Some("x"), "a", None));

        // The findings: a seat bound to another id leaves the label's holder
        // without an office; the bound agent is seated under a new label.
        let seats = registry.seats.clone();
        let offices = registry.offices.clone();
        let next = validate(&offices, &seats, &[], None, &[("agent-1".into(), Some("id-y".into()))]);
        assert_eq!(next.len(), 1);
        assert_eq!(
            (next[0].identity.as_str(), next[0].issue.as_str()),
            ("agent-1", ISSUE_ACTIVE_WITHOUT_OFFICE)
        );
        let renamed = validate(&offices, &seats, &[], None, &[("agent-9".into(), Some("id-x".into()))]);
        assert!(renamed.is_empty(), "{renamed:?}");
        let unbound = validate(&offices, &seats, &[], None, &[("reviewer-1".into(), Some("id-r".into()))]);
        assert!(unbound.is_empty(), "{unbound:?}");
    }

    #[test]
    fn labels_and_slugs_reject_the_malformed_shapes() {
        for label in ["bad label", "bad:label", "bad.label", "9lead", &"a".repeat(65), "bücher"] {
            let e = clean_label(label).unwrap_err();
            assert_eq!(e.reason_code(), Some(ua_core::names::INVALID_LABEL), "{label}");
        }
        assert!(clean_label(&"a".repeat(64)).is_ok());
        assert_eq!(clean_label("  builder-1 ").unwrap(), "builder-1");
        assert!(clean_slug("invalid/office").is_err());
        assert!(clean_slug("Platform").is_err());
        assert!(clean_slug("a--b").is_err());
        assert_eq!(clean_slug("platform-1").unwrap(), "platform-1");
        assert!(clean_role("owner").is_err());
        assert_eq!(clean_role(" org_admin ").unwrap(), "org_admin");
        assert_eq!(clean_kind(None).unwrap(), "local");
        assert!(clean_kind(Some("hosted")).is_err());
    }
}
