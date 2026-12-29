//! Membership administration (slice M3 of `docs/identity-migration.md`;
//! `docs/organization.md`, *Authority is membership plus an explicit grant*,
//! *People*, *Credentials for people*): adding, removing, renaming and
//! re-roling a membership, a hub owner suspending or reactivating a user,
//! and `org_create` while enrolment is closed; and (slice M7) a hub owner
//! suspending or reactivating an organization.
//!
//! Every operation runs in the caller's write transaction and appends one
//! ledger event naming the ids it changed, the old and new values and the
//! actor. A membership change is in the caller's own organization, with one
//! exception: a hub owner may name another organization to grant `org_owner`
//! there ([`set_role`]'s owner repair), because a suspension can leave an
//! organization with no active owner and nobody inside it could grant one.
//! The hub-scoped organization operations, which a hub owner alone may make,
//! name the organization they change.
//!
//! **Who may administer** ([`administrator`]):
//!
//! 1. A **hub owner** (`authz::human`) in the default organization may make
//!    every change, and is exempt from the two-person rule, because a hub
//!    owner already controls the hub's configuration (*Credentials for
//!    people*, exemptions). The exemption is recorded on the event
//!    (`"exempt": "hub_owner"`).
//! 2. A **person session** in any active organization needs `org_admin` for a
//!    membership below owner and `org_owner` for an owner's membership
//!    ([`crate::authz::require_org_role`]). A hub owner acting inside another
//!    organization holds no hub-owner exemption there and is judged by its
//!    membership role in that organization.
//! 3. Anyone else (an agent, the hub, an anonymous caller) is refused
//!    `person_required`. An auditor never gets here: the membership gate
//!    refuses its writes first.
//!
//! **Two-person, before approvals carry a required authority** (slice M5):
//! granting `team_lead`, `org_admin` or `org_owner`, and adding an existing
//! user who holds another membership or is a hub owner, are two-person in
//! the contract. Until an approval can record the authority it needs, such a
//! change is refused `two_person_required` unless a hub owner makes it.
//!
//! **Invariants:** the last owner (an `org_owner` membership of an active
//! user) cannot be removed or demoted (`last_owner`); a hub owner's
//! membership changes only by a hub owner (`hub_owner_required`); a name is
//! a valid person name, not held by another membership, an agent, or
//! another user's bootstrap tombstone (`name_reserved`); the last active hub
//! owner cannot be suspended (`last_hub_owner`). A removed membership's
//! sessions in that organization are revoked in the same transaction; a
//! suspended user's every Control Center credential is.
//!
//! **Owner repair** ([`set_role`] with an organization): a hub owner in the
//! default organization may grant `org_owner` in another organization to an
//! active user who already holds a membership there, and nothing else. It is
//! how an organization that [`suspend_user`] reports in
//! `orgs_without_active_owner` gets an owner back before approvals (M5). The
//! event goes to that organization's ledger with `"exempt": "hub_owner"` and
//! `"repair": true`.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use serde_json::{Value, json};
use ua_core::names::{NameKind, clean_name};
use ua_core::{Caller, Config, DEFAULT_ORG, ProfileCatalog, UaError, UaResult};
use ua_store::org::{OrgRead, OrgWrite, SqliteOrg};
use ua_store::people as store;
use ua_store::{EventInput, WriteTx, ledger};

use crate::authz::{self, OrgRole};
use crate::people;

/// Ledger channel for cross-org hub recovery audit records in `default`
/// (`docs/organization.md`, task `#3458`).
pub const HUB_RECOVERY_CHANNEL: &str = "agent.governance.hub_recovery";

/// Who a membership change is made by (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admin {
    /// A hub owner in the default organization: every change, two-person
    /// exempt.
    HubOwner,
    /// A person session holding this role (at least `org_admin`).
    Role(OrgRole),
}

impl Admin {
    fn exempt(self) -> Value {
        match self {
            Admin::HubOwner => json!("hub_owner"),
            Admin::Role(_) => Value::Null,
        }
    }

    fn holds_owner(self) -> bool {
        matches!(self, Admin::HubOwner | Admin::Role(OrgRole::OrgOwner))
    }
}

/// Whether a stored role is one a grant of which is two-person.
fn elevated(role: OrgRole) -> bool {
    matches!(role, OrgRole::TeamLead | OrgRole::OrgAdmin | OrgRole::OrgOwner)
}

fn parse_role(raw: &str) -> UaResult<OrgRole> {
    OrgRole::parse(raw.trim()).ok_or_else(|| {
        UaError::invalid(format!(
            "unknown role {raw:?}: one of org_owner, org_admin, team_lead, member or auditor"
        ))
    })
}

/// The two-person refusal: names the operation, the authority the contract
/// requires of the second human, and who can make the change today.
fn two_person(what: &str, authority: &str) -> UaError {
    UaError::denied(
        "two_person_required",
        format!(
            "{what} is two-person (required authority {authority}); until approvals record the authority \
             they need (slice M5), only a hub owner makes this change; nothing was written"
        ),
    )
}

/// Who `caller` administers its organization's memberships as, or the
/// refusal (see the module docs). Re-reads the caller's membership.
pub fn administrator(c: &Connection, caller: &Caller) -> UaResult<Admin> {
    if authz::human(caller) && caller.org_id == DEFAULT_ORG {
        return Ok(Admin::HubOwner);
    }
    if !authz::person(caller) {
        return Err(UaError::denied(
            "person_required",
            "memberships are administered by people: a hub owner, or an org_admin or org_owner of the \
             organization; nothing was written",
        ));
    }
    authz::require_org_role(c, caller, OrgRole::OrgAdmin, &caller.org_id)?;
    // `require_org_role` just read it; read the role itself for owner checks.
    let m = authz::caller_membership(c, caller)?.ok_or_else(|| {
        UaError::denied("membership_required", "the membership no longer holds the session")
    })?;
    Ok(Admin::Role(m.role))
}

/// The target membership of `user_id` in `org`, and whether `admin` may
/// change it: a hub owner's membership only by a hub owner, an owner's only
/// by an owner. A user with no membership here is `not_found`, whatever it
/// holds elsewhere.
fn target(
    c: &Connection,
    cfg: &Config,
    admin: Admin,
    org: &str,
    user_id: &str,
) -> UaResult<store::Membership> {
    let m = store::membership_of(c, org, user_id)?.ok_or_else(|| {
        UaError::not_found(format!("no membership of user {user_id:?} in this organization"))
    })?;
    if admin != Admin::HubOwner && people::is_hub_owner(c, cfg, user_id)? {
        return Err(UaError::denied(
            "hub_owner_required",
            "this membership's user is a hub owner; only a hub owner changes it; nothing was written",
        ));
    }
    if m.role == OrgRole::OrgOwner.as_str() && !admin.holds_owner() {
        return Err(UaError::denied(
            "role_required",
            "this membership is an org_owner's; only an org_owner changes it; nothing was written",
        ));
    }
    Ok(m)
}

/// The required authority of the second human for granting `role`
/// (*Credentials for people*): `org_owner` for an owner grant, else
/// `org_admin`.
fn grant_authority(role: OrgRole) -> &'static str {
    if role == OrgRole::OrgOwner { "org_owner" } else { "org_admin" }
}

/// Refuse a change that left `org` without an owner. Called **after** the
/// write, inside the same transaction, when the changed membership `m` was an
/// active user's `org_owner`: the count is of what the transaction would
/// commit, so two concurrent demotions cannot each see the other owner and
/// both commit. The refusal returns an error, which rolls the transaction
/// back.
fn still_owned(c: &Connection, org: &str, m: &store::Membership) -> UaResult<()> {
    if m.role == OrgRole::OrgOwner.as_str() && m.user_active && store::active_owner_count(c, org)? == 0 {
        return Err(UaError::denied(
            "last_owner",
            "this is the organization's last owner; it cannot be removed or demoted; nothing was written",
        ));
    }
    Ok(())
}

/// A valid new person name for `org`, free in it: no other membership holds
/// it, and it is no other user's bootstrap tombstone label. `except` is the
/// membership being renamed, which may keep or re-case its own name.
fn free_name(c: &Connection, org: &str, raw: &str, except: Option<&str>) -> UaResult<String> {
    let name = clean_name(NameKind::Person, "name", raw)?;
    if let Some(m) = store::membership_by_name(c, org, &name)?
        && Some(m.user_id.as_str()) != except
    {
        return Err(UaError::conflict_code(
            "name_taken",
            format!("a membership already holds the name {name:?}"),
        ));
    }
    if org == DEFAULT_ORG
        && store::tombstones(c)?
            .iter()
            .any(|t| t.label.eq_ignore_ascii_case(&name) && Some(t.user_id.as_str()) != except)
    {
        return Err(UaError::denied(
            "name_reserved",
            format!("{name:?} is a hub owner's bootstrap name; another person cannot take it"),
        ));
    }
    Ok(name)
}

/// The arguments of [`add`].
#[derive(Debug, Clone)]
pub struct AddMember {
    /// The person's name in the organization.
    pub name: String,
    pub role: String,
    /// An existing user to add; `None` creates a new user.
    pub user_id: Option<String>,
}

/// Add a membership to the caller's organization: a new user, or an
/// existing one (see the module docs for who may, and when it is
/// two-person).
pub fn add(tx: &mut WriteTx<'_>, _cfg: &Config, caller: &Caller, input: AddMember) -> UaResult<Value> {
    let org = caller.org_id.clone();
    let admin = administrator(tx, caller)?;
    let role = parse_role(&input.role)?;
    if elevated(role) && admin != Admin::HubOwner {
        return Err(two_person(&format!("granting {}", role.as_str()), grant_authority(role)));
    }
    let name = free_name(tx, &org, &input.name, None)?;
    let (user_id, created) = match input.user_id.as_deref().map(str::trim) {
        None => (store::insert_user(tx)?, true),
        Some(id) => {
            if store::membership_of(tx, &org, id)?.is_some() {
                return Err(UaError::conflict_code(
                    "already_member",
                    "the user already holds a membership in this organization",
                ));
            }
            if admin != Admin::HubOwner {
                // Non-hub-owners cannot probe hub-wide `users` state (missing,
                // suspended, foreign-org, hub-owner or unattached): return one
                // indistinguishable refusal without reading outside `org`.
                return Err(two_person("adding an existing user by user_id", "hub_owner"));
            }
            match store::user_status(tx, id)?.as_deref() {
                None => return Err(UaError::not_found(format!("no user {id:?}"))),
                Some("active") => {}
                Some(_) => {
                    return Err(UaError::denied("user_suspended", "a suspended user cannot be added"));
                }
            }
            (id.to_string(), false)
        }
    };
    store::insert_membership(tx, &org, &user_id, &name, role.as_str(), &caller.label)?;
    let event = json!({
        "action": "add", "org_id": org, "user_id": user_id, "name": name, "role": role.as_str(),
        "user_created": created, "by": caller.label, "exempt": admin.exempt(),
    });
    store::record(tx, &org, store::MEMBERSHIP_CHANNEL, event.clone(), &caller.label)?;
    Ok(event)
}

/// Remove `user_id`'s membership of the caller's organization and revoke its
/// sessions there. The last owner cannot be removed.
pub fn remove(tx: &mut WriteTx<'_>, cfg: &Config, caller: &Caller, user_id: &str) -> UaResult<Value> {
    let org = caller.org_id.clone();
    let admin = administrator(tx, caller)?;
    let m = target(tx, cfg, admin, &org, user_id)?;
    store::delete_membership(tx, &org, user_id)?;
    still_owned(tx, &org, &m)?;
    let sessions = store::revoke_membership_sessions(tx, &org, user_id)?;
    let event = json!({
        "action": "remove", "org_id": org, "user_id": user_id, "name": m.name, "role": m.role,
        "sessions_revoked": sessions, "by": caller.label, "exempt": admin.exempt(),
    });
    store::record(tx, &org, store::MEMBERSHIP_CHANNEL, event.clone(), &caller.label)?;
    Ok(event)
}

/// Rename `user_id`'s membership of the caller's organization. Its sessions
/// end on their next request (the membership's generation moves; slice M2a).
pub fn rename(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    user_id: &str,
    name: &str,
) -> UaResult<Value> {
    let org = caller.org_id.clone();
    let admin = administrator(tx, caller)?;
    let m = target(tx, cfg, admin, &org, user_id)?;
    let name = free_name(tx, &org, name, Some(user_id))?;
    if name == m.name {
        return Ok(json!({ "action": "rename", "changed": false, "user_id": user_id, "name": name }));
    }
    store::rename_membership(tx, &org, user_id, &name)?;
    let event = json!({
        "action": "rename", "org_id": org, "user_id": user_id, "old_name": m.name, "name": name,
        "by": caller.label, "exempt": admin.exempt(),
    });
    store::record(tx, &org, store::MEMBERSHIP_CHANNEL, event.clone(), &caller.label)?;
    Ok(event)
}

/// Set the role of `user_id`'s membership of the caller's organization.
/// Granting `team_lead`, `org_admin` or `org_owner` is two-person; the last
/// owner cannot be demoted.
///
/// `org` names another organization only for the owner repair (see the
/// module docs): the caller must be a hub owner in the default organization
/// (`hub_owner_required`), the role `org_owner` (`owner_repair_only`), and
/// the target an active user (`user_suspended`) with a membership there
/// (`not_found`). `None`, or the caller's own organization, is the ordinary
/// change.
pub fn set_role(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    user_id: &str,
    role: &str,
    org: Option<&str>,
) -> UaResult<Value> {
    let admin = administrator(tx, caller)?;
    let role = parse_role(role)?;
    let org = match org.map(str::trim).filter(|o| !o.is_empty()) {
        Some(o) if caller.org_id != o => {
            if admin != Admin::HubOwner {
                return Err(UaError::denied(
                    "hub_owner_required",
                    "only a hub owner changes a membership of another organization; nothing was written",
                ));
            }
            if role != OrgRole::OrgOwner {
                return Err(UaError::denied(
                    "owner_repair_only",
                    "in another organization a hub owner only grants org_owner (the owner repair); every \
                     other change is that organization's own; nothing was written",
                ));
            }
            o.to_string()
        }
        _ => caller.org_id.clone(),
    };
    let repair = org != caller.org_id;
    let m = target(tx, cfg, admin, &org, user_id)?;
    if repair && !m.user_active {
        return Err(UaError::denied(
            "user_suspended",
            "a suspended user cannot be made an owner; reactivate it first; nothing was written",
        ));
    }
    if m.role == role.as_str() {
        return Ok(json!({ "action": "set_role", "changed": false, "user_id": user_id, "role": m.role }));
    }
    if elevated(role) && admin != Admin::HubOwner {
        return Err(two_person(&format!("granting {}", role.as_str()), grant_authority(role)));
    }
    store::set_membership_role(tx, &org, user_id, role.as_str())?;
    still_owned(tx, &org, &m)?;
    let mut event = json!({
        "action": "set_role", "org_id": org, "user_id": user_id, "name": m.name, "old_role": m.role,
        "role": role.as_str(), "by": caller.label, "exempt": admin.exempt(),
    });
    if repair {
        event["repair"] = json!(true);
    }
    store::record(tx, &org, store::MEMBERSHIP_CHANNEL, event.clone(), &caller.label)?;
    Ok(event)
}

/// Every membership of the caller's organization. Any person of it reads it,
/// whatever its role (a `member` and an auditor see the roster too), and a
/// hub owner in the default organization; an agent is refused
/// `person_required`.
pub fn list(c: &Connection, caller: &Caller) -> UaResult<Vec<store::RosterRow>> {
    if !authz::person(caller) {
        return Err(UaError::denied("person_required", "the membership roster is read by people only"));
    }
    if authz::human(caller) && caller.org_id == DEFAULT_ORG {
        return store::roster(c, &caller.org_id);
    }
    let Some(m) = authz::caller_membership(c, caller)? else {
        return Err(UaError::denied(
            "membership_required",
            format!(
                "{:?} holds no membership that signs in to organization {:?}",
                caller.label, caller.org_id
            ),
        ));
    };
    if !m.org_active && !matches!(m.role, OrgRole::OrgOwner | OrgRole::Auditor) {
        return Err(UaError::denied(
            "organization_suspended",
            format!("organization {:?} is suspended", caller.org_id),
        ));
    }
    store::roster(c, &caller.org_id)
}

fn require_hub_owner(caller: &Caller, what: &str) -> UaResult<()> {
    if authz::human(caller) {
        return authz::require_same_org(caller, DEFAULT_ORG);
    }
    Err(UaError::denied("hub_owner_required", format!("{what} is a hub owner's; nothing was written")))
}

/// Hub owners who are active now, by user id: every bootstrap tombstone's
/// user that [`people::is_hub_owner`] admits.
fn active_hub_owners(c: &Connection, cfg: &Config) -> UaResult<Vec<String>> {
    let mut out = Vec::new();
    for t in store::tombstones(c)? {
        if !out.contains(&t.user_id) && people::is_hub_owner(c, cfg, &t.user_id)? {
            out.push(t.user_id);
        }
    }
    Ok(out)
}

/// Suspend a user, hub-wide (a hub owner only: the row is global). Every
/// Control Center credential of the user ends in the same transaction
/// (`ua_store::people::revoke_user_credentials`, passkeys kept), and it
/// signs in nowhere until reactivated. The last active hub owner cannot be
/// suspended. An organization the suspension leaves with no active owner is
/// reported, not refused: suspension is how a hub owner stops a compromised
/// account.
pub fn suspend_user(tx: &mut WriteTx<'_>, cfg: &Config, caller: &Caller, user_id: &str) -> UaResult<Value> {
    require_hub_owner(caller, "suspending a user")?;
    match store::user_status(tx, user_id)?.as_deref() {
        None => return Err(UaError::not_found(format!("no user {user_id:?}"))),
        Some("suspended") => {
            return Ok(json!({ "changed": false, "user_id": user_id, "status": "suspended" }));
        }
        Some(_) => {}
    }
    let owners = active_hub_owners(tx, cfg)?;
    if owners.len() == 1 && owners[0] == user_id {
        return Err(UaError::denied(
            "last_hub_owner",
            "this is the hub's last active hub owner; it cannot be suspended; nothing was written",
        ));
    }
    store::set_user_status(tx, user_id, "suspended")?;
    let revoked = store::revoke_user_credentials(tx, user_id, false)?;
    let mut unowned = Vec::new();
    for m in store::memberships_of(tx, user_id)? {
        if m.role == OrgRole::OrgOwner.as_str() && store::active_owner_count(tx, &m.org_id)? == 0 {
            unowned.push(m.org_id);
        }
    }
    let event = json!({
        "action": "suspend", "user_id": user_id, "sessions_revoked": revoked.sessions,
        "login_links_expired": revoked.login_links, "orgs_without_active_owner": unowned, "by": caller.label,
    });
    store::record(tx, DEFAULT_ORG, store::USER_STATUS_CHANNEL, event.clone(), &caller.label)?;
    Ok(event)
}

/// Reactivate a suspended user (a hub owner only). No credential comes back:
/// the person signs in again with a new login link.
pub fn reactivate_user(tx: &mut WriteTx<'_>, caller: &Caller, user_id: &str) -> UaResult<Value> {
    require_hub_owner(caller, "reactivating a user")?;
    match store::user_status(tx, user_id)?.as_deref() {
        None => return Err(UaError::not_found(format!("no user {user_id:?}"))),
        Some("active") => return Ok(json!({ "changed": false, "user_id": user_id, "status": "active" })),
        Some(_) => {}
    }
    store::set_user_status(tx, user_id, "active")?;
    let event = json!({ "action": "reactivate", "user_id": user_id, "by": caller.label });
    store::record(tx, DEFAULT_ORG, store::USER_STATUS_CHANNEL, event.clone(), &caller.label)?;
    Ok(event)
}

/// The arguments of [`create_org`].
#[derive(Debug, Clone)]
pub struct CreateOrg {
    pub slug: String,
    pub display_name: String,
    /// The existing user who becomes the first `org_owner`.
    pub owner_user_id: String,
    /// That person's name in the new organization.
    pub owner_name: String,
    /// The profiles sessions of the organization may hold; `None` keeps the
    /// schema's default.
    pub allowed_profiles: Option<Vec<String>>,
}

fn slug_ok(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.split('-')
            .all(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()))
}

/// Create an organization (`docs/organization.md`, *The first owner*): a hub
/// owner only, and refused `enrollment_closed` unless the store carries the
/// rehearsal marker (enrolment stays closed until #2800). The organization
/// and its first `org_owner`, an existing active user, are inserted in one
/// transaction; the creator gets no membership.
pub fn create_org(
    tx: &mut WriteTx<'_>,
    catalog: &ProfileCatalog,
    caller: &Caller,
    input: CreateOrg,
) -> UaResult<Value> {
    require_hub_owner(caller, "creating an organization")?;
    let rehearsal = ua_store::identity::is_rehearsal(tx).map_err(|e| UaError::internal(e.to_string()))?;
    if !rehearsal {
        return Err(UaError::denied(
            "enrollment_closed",
            "enrolment of a second organization is closed until #2800 opens it; only a rehearsal store \
             (`ua org rehearsal-create`) creates one; nothing was written",
        ));
    }
    let slug = input.slug.trim().to_string();
    if !slug_ok(&slug) {
        return Err(UaError::invalid("slug must be 1-48 lowercase letters or digits in words joined by '-'"));
    }
    let display_name = input.display_name.trim().to_string();
    if display_name.is_empty() || display_name.len() > 128 {
        return Err(UaError::invalid("display_name must be 1-128 characters"));
    }
    let id = store::mint_org_id();
    let profiles = match input.allowed_profiles {
        None => None,
        Some(list) => {
            let mut out: Vec<String> = Vec::new();
            for p in &list {
                let parsed = ua_core::Profile::parse_org_assignable(p.trim())
                    .map_err(|e| UaError::invalid(format!("allowed_profiles: {e}")))?;
                let name = parsed.as_str().to_string();
                if !out.iter().any(|existing| existing == &name) {
                    out.push(name);
                }
            }
            if out.is_empty() {
                return Err(UaError::invalid("allowed_profiles must name at least one profile"));
            }
            out.sort();
            crate::registry::require_a_decider_with_defs(
                catalog,
                &id,
                &out,
                &[OrgRole::OrgOwner.as_str().to_string()],
                &[(OrgRole::OrgOwner, None)],
                &BTreeMap::new(),
                &BTreeSet::new(),
            )?;
            Some(serde_json::to_string(&out)?)
        }
    };
    let owner = input.owner_user_id.trim().to_string();
    match store::user_status(tx, &owner)?.as_deref() {
        None => return Err(UaError::not_found(format!("no user {owner:?}"))),
        Some("active") => {}
        Some(_) => {
            return Err(UaError::denied("user_suspended", "a suspended user cannot own an organization"));
        }
    }
    if store::org_taken(tx, &id, &slug)? {
        return Err(UaError::conflict_code(
            "org_taken",
            format!("an organization already holds slug {slug:?}"),
        ));
    }
    store::insert_org(tx, &id, &slug, &display_name, profiles.as_deref())?;
    let name = free_name(tx, &id, &input.owner_name, None)?;
    store::insert_membership(tx, &id, &owner, &name, OrgRole::OrgOwner.as_str(), &caller.label)?;
    let event = json!({
        "action": "create", "org_id": id, "slug": slug, "display_name": display_name,
        "owner_user_id": owner, "owner_name": name, "by": caller.label, "rehearsal": true,
    });
    store::record(tx, &id, store::ORG_CREATED_CHANNEL, event.clone(), &caller.label)?;
    Ok(event)
}

/// The longest reason a suspension or reactivation records.
const REASON_MAX: usize = 500;

fn clean_reason(reason: Option<String>) -> UaResult<Option<String>> {
    let r = reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty());
    if r.as_ref().is_some_and(|r| r.chars().count() > REASON_MAX) {
        return Err(UaError::invalid(format!("reason must be at most {REASON_MAX} characters")));
    }
    Ok(r)
}

/// The organization a hub-scoped operation names: present, and not the
/// default organization, which holds the hub's own authority (open question
/// 12: recovering the hub itself is a restore, not a reactivation).
fn named_org(tx: &WriteTx<'_>, org_id: &str, what: &str) -> UaResult<(String, String)> {
    let org = org_id.trim().to_string();
    if org == DEFAULT_ORG {
        return Err(UaError::denied(
            "default_organization",
            format!(
                "the default organization holds the hub's own authority; {what} it is refused; nothing was written"
            ),
        ));
    }
    match ua_store::org::org_status(tx, &org)? {
        None => Err(UaError::not_found(format!("no organization {org:?}"))),
        Some(status) => Ok((org, status)),
    }
}

/// Suspend an organization (slice M7; a hub owner only, hub scope). Every
/// caller of it is refused `organization_suspended` from its next call, at
/// the registry, except that its owners and auditors make read calls
/// (`ua_org::authz::membership_gate`); its open event streams re-check at
/// once and close; the hub's scheduled work skips it (routines, node
/// commands, GitHub polls and webhooks, memory backfill). Nothing is
/// revoked: its sessions and agent tokens stay, refused, so reactivation
/// restores them, and the event reports how many there are. The default
/// organization cannot be suspended. Its live dispatch runs are stopped
/// after this commits, by the `org_suspend` tool
/// (`dispatch::stop_runs_of_suspended_org`), because a run cannot be
/// cancelled inside this transaction.
pub fn suspend_org(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    org_id: &str,
    reason: Option<String>,
) -> UaResult<Value> {
    require_hub_owner(caller, "suspending an organization")?;
    let reason = clean_reason(reason)?;
    let (org, status) = named_org(tx, org_id, "suspending")?;
    if status == "suspended" {
        return Ok(json!({ "changed": false, "org_id": org, "status": "suspended" }));
    }
    store::set_org_status(tx, &org, "suspended")?;
    let (sessions, tokens) = store::org_live_credentials(tx, &org, &cfg.clock.now())?;
    let event = json!({
        "action": "suspend", "org_id": org, "old_status": status, "status": "suspended", "reason": reason,
        "sessions_kept": sessions, "agent_tokens_kept": tokens, "by": caller.label,
    });
    store::record(tx, &org, store::ORG_STATUS_CHANNEL, event.clone(), &caller.label)?;
    Ok(event)
}

/// Reactivate a suspended organization (slice M7; a hub owner only, hub
/// scope). Its sessions and agent tokens that were kept work again from
/// their next call.
pub fn reactivate_org(
    tx: &mut WriteTx<'_>,
    caller: &Caller,
    org_id: &str,
    reason: Option<String>,
) -> UaResult<Value> {
    require_hub_owner(caller, "reactivating an organization")?;
    let reason = clean_reason(reason)?;
    let (org, status) = named_org(tx, org_id, "reactivating")?;
    if status == "active" {
        return Ok(json!({ "changed": false, "org_id": org, "status": "active" }));
    }
    store::set_org_status(tx, &org, "active")?;
    let event = json!({
        "action": "reactivate", "org_id": org, "old_status": status, "status": "active", "reason": reason,
        "by": caller.label,
    });
    store::record(tx, &org, store::ORG_STATUS_CHANNEL, event.clone(), &caller.label)?;
    Ok(event)
}

/// Input for [`recover_org_approvers`] (task `#3458`).
#[derive(Debug, Clone)]
pub struct RecoverOrgApprovers {
    pub org_id: String,
    pub allowed_profiles: Option<Vec<String>>,
    pub approval_roles: Option<Vec<String>>,
}

/// Narrow hub-owner recovery for a non-default organization locked out of
/// approvals (task `#3458`, Part (b) of `#3456`).
///
/// Refuses unless the caller is a verified hub owner in `default`, the target
/// is a non-default organization currently without any active decider
/// (`not_locked_out`), every requested list edit is strictly additive
/// (`old ⊆ new`), and the resulting state has at least one active decider
/// (`no_approver`). Records `agent.org.settings` in the target organization
/// with `originator = "system"` (no hub-owner label or free text) and an
/// IDs-only `agent.governance.hub_recovery` audit event in `default`.
///
/// Returns `(ids_only_reply, allowed_profiles_changed)`.
pub fn recover_org_approvers(
    tx: &mut WriteTx<'_>,
    catalog: &ProfileCatalog,
    caller: &Caller,
    input: RecoverOrgApprovers,
) -> UaResult<(Value, bool)> {
    require_hub_owner(caller, "recovering an organization's approver settings")?;
    if input.allowed_profiles.is_none() && input.approval_roles.is_none() {
        return Err(UaError::invalid(
            "nothing to recover: pass allowed_profiles and/or approval_roles; nothing was written",
        ));
    }
    let (org, _status) = named_org(tx, &input.org_id, "recovering approver settings for")?;

    let old_allowed = SqliteOrg::new(tx).allowed_profiles(&org)?;
    let old_roles = SqliteOrg::new(tx).approval_roles(&org)?;
    let holders = crate::registry::active_decider_holders(tx, &org)?;
    let loaded = ua_store::profiles::load_org_defs(tx, &org)?;

    if crate::registry::has_decider_with_defs(
        catalog,
        &org,
        &old_allowed,
        &old_roles,
        &holders,
        &loaded.defs,
        &loaded.corrupt,
    ) {
        return Err(UaError::conflict_code(
            "not_locked_out",
            format!(
                "organization {org:?} already has an active member who can decide approvals; \
                 hub recovery is refused while an approver exists; nothing was written"
            ),
        ));
    }

    let new_allowed = match input.allowed_profiles {
        Some(requested) => {
            let validated = crate::registry::validate_allowed_profiles(&requested)?;
            for existing in &old_allowed {
                if !validated.iter().any(|p| p == existing) {
                    return Err(UaError::invalid(format!(
                        "org_approver_recover is additive-only and cannot remove {existing:?} from \
                         allowed_profiles; nothing was written"
                    )));
                }
            }
            if !loaded.defs.is_empty() || !loaded.corrupt.is_empty() {
                catalog
                    .validate_org_allowed_profiles_change(
                        &org,
                        &loaded.defs,
                        &loaded.corrupt,
                        &old_allowed,
                        &validated,
                    )
                    .map_err(|e| {
                        UaError::conflict_code(
                            "profile_ceiling_violation",
                            format!(
                                "cannot update allowed_profiles because an active or newly admitted org \
                                 profile fails validation against the new ceiling: {e}"
                            ),
                        )
                    })?;
            }
            validated
        }
        None => old_allowed.clone(),
    };

    let new_roles = match input.approval_roles {
        Some(requested) => {
            let validated = crate::registry::validate_approver_roles(&requested)?;
            for existing in &old_roles {
                if !validated.iter().any(|r| r == existing) {
                    return Err(UaError::invalid(format!(
                        "org_approver_recover is additive-only and cannot remove {existing:?} from \
                         approval_roles; nothing was written"
                    )));
                }
            }
            validated
        }
        None => old_roles.clone(),
    };

    let allowed_changed = new_allowed != old_allowed;
    let roles_changed = new_roles != old_roles;
    if !allowed_changed && !roles_changed {
        return Err(UaError::invalid(
            "nothing to change: recovery must add at least one profile or approval role; nothing was written",
        ));
    }

    crate::registry::require_a_decider_with_defs(
        catalog,
        &org,
        &new_allowed,
        &new_roles,
        &holders,
        &loaded.defs,
        &loaded.corrupt,
    )?;

    if allowed_changed {
        tx.set_allowed_profiles(&org, &new_allowed)?;
    }
    if roles_changed {
        tx.set_approval_roles(&org, &new_roles)?;
    }

    let target_event = ledger::append(
        tx,
        EventInput::new(
            &org,
            crate::registry::SETTINGS_CHANNEL,
            json!({
                "org_id": &org,
                "hub_recovery": true,
                "allowed_profiles": { "old": old_allowed, "new": new_allowed },
                "approval_roles": { "old": old_roles, "new": new_roles },
            }),
        )
        .by("system"),
    )?;
    let target_event_ulid = target_event.as_ref().map(|ev| ev.ulid.clone());

    ledger::append(
        tx,
        EventInput::new(
            DEFAULT_ORG,
            HUB_RECOVERY_CHANNEL,
            json!({
                "kind": "hub_recovery",
                "verb": "org_approver_recover",
                "actor_label": &caller.label,
                "target_org_id": &org,
                "target_id": &org,
                "target_event_ulid": target_event_ulid,
            }),
        )
        .by(&caller.label),
    )?;

    Ok((json!({ "org_id": org, "changed": true, "hub_recovery": true }), allowed_changed))
}
