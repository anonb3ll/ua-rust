//! People (slice M2 of `docs/identity-migration.md`; `docs/organization.md`,
//! *People*, *Hub owners*, *Bootstrap and single-operator parity*): the
//! once-only bootstrap, hub owners by id, and the membership a Control
//! Center session or login holds.
//!
//! - **The bootstrap** creates each configured `human_identities` label once:
//!   a `users` row with `bootstrap = 1`, an `org_owner` membership in the
//!   default organization under that name, and the `org_bootstrap`
//!   tombstone, in one transaction with one ledger event. The tombstone is
//!   never changed or deleted, so a later removal of the membership survives
//!   a restart, and a second bootstrap of the label is refused. A
//!   default-organization membership the bootstrap did not create is never
//!   adopted (reported as a conflict). It runs on the hub host only, from
//!   configuration; no tool runs it and it opens no enrolment.
//! - **A hub owner** is a `users.id`: an active user the bootstrap created
//!   whose tombstone label, or whose id, the configuration lists now.
//!   Renaming its membership does not move the authority; removing the label
//!   from the configuration removes it, not the membership.
//! - **A session holds a membership.** Its `user_id` must be the member its
//!   organization and label name (the M1 invariant: this check comes before
//!   any read of `ui_sessions.user_id`), the user and the organization must
//!   be active (an owner or auditor of a suspended organization signs in to
//!   read only), and the role must be one this build knows
//!   ([`SIGN_IN_ROLES`]: every role, since slice M2c).
//!   The session also carries the membership's **generation** from when it
//!   opened ([`membership_generation`]): a counter that every rename and
//!   every removal and re-add advances, never a timestamp, so a removed or
//!   renamed membership ends the session on its next request even when the
//!   change is undone within the same second.
//! - **Hub authority is the user's, by id** ([`session_actor_kind`]): a
//!   session acts as a human (hub authority: every human check,
//!   [`crate::authz::human`]) only while its user is a hub owner. A bearer
//!   token, a mapped Slack user and a local CLI caller are judged the same
//!   way, by [`hub_owner_label`] (slice M2b). Any other person, such as a
//!   hub owner removed from the configuration whose membership stays, signs
//!   in as an [`ActorKind::Person`], which no human, agent or local-trust
//!   check admits.
//! - **What a person may do inside its organization is its role**, re-read
//!   from the membership on every call (slice M2c): the registry's
//!   [`crate::authz::membership_gate`] (an auditor, and an owner of a
//!   suspended organization, read only) and [`crate::authz::holds_org_role`].
//!   A role never grants hub authority.
//!
//! The SQL is `ua_store::people`'s; nothing here resolves a person from a
//! name outside the one organization a caller already names.

use rusqlite::Connection;
use ua_core::{ActorKind, Config, DEFAULT_ORG, Profile, UaResult, UserId};
use ua_store::WriteTx;
use ua_store::org::{OrgRead, SqliteOrg};
use ua_store::people::{self as store, Bootstrapped};

pub use ua_store::people::Membership;

/// The roles a Control Center session may hold: every role (slice M2c).
/// Signing in grants no hub authority, which stays a hub owner's by id
/// ([`session_actor_kind`]); inside the organization a session holds what
/// its role allows, re-read on every call ([`crate::authz::membership_gate`],
/// [`crate::authz::holds_org_role`]). A stored role this build does not know
/// does not sign in.
pub const SIGN_IN_ROLES: &[&str] = &["org_owner", "org_admin", "team_lead", "member", "auditor"];

/// The roles that still sign in to a **suspended** organization, to read
/// only (`docs/organization.md`, *Who is a human*).
pub const SUSPENDED_SIGN_IN_ROLES: &[&str] = &["org_owner", "auditor"];

/// What one run of [`bootstrap`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BootstrapReport {
    /// `(label, user_id)` for each label bootstrapped now.
    pub created: Vec<(String, String)>,
    /// Labels a default-organization membership already holds that the
    /// bootstrap did not create: not adopted, so not hub owners.
    pub conflicts: Vec<String>,
}

/// The configured names to bootstrap: `human_identities`, trimmed, without
/// empty entries and without entries that are user ids (an id names an
/// existing user; it creates nothing).
fn configured(cfg: &Config) -> impl Iterator<Item = &str> {
    cfg.human_identities.iter().map(|h| h.trim()).filter(|h| !h.is_empty() && h.parse::<UserId>().is_err())
}

/// Run the bootstrap for every configured label inside `tx` (see the module
/// docs). Idempotent: a label with a tombstone is skipped.
pub fn bootstrap(tx: &mut WriteTx<'_>, cfg: &Config) -> UaResult<BootstrapReport> {
    let mut report = BootstrapReport::default();
    for label in configured(cfg) {
        match store::bootstrap(tx, label)? {
            Bootstrapped::Created { user_id } => report.created.push((label.to_string(), user_id)),
            Bootstrapped::Tombstoned => {}
            Bootstrapped::Conflict => report.conflicts.push(label.to_string()),
        }
    }
    Ok(report)
}

/// Whether `user_id` is a hub owner: an active user the bootstrap created
/// (`users.bootstrap = 1`) whose tombstone label (case-insensitively, as the
/// tombstone compares) or whose id the configuration lists. Decided by the
/// id: a membership's name, and any row an organization created, play no
/// part.
pub fn is_hub_owner(c: &Connection, cfg: &Config, user_id: &str) -> UaResult<bool> {
    if !store::is_active_bootstrap_user(c, user_id)? {
        return Ok(false);
    }
    let Some(t) = store::tombstones(c)?.into_iter().find(|t| t.user_id == user_id) else {
        return Ok(false);
    };
    Ok(cfg
        .human_identities
        .iter()
        .map(|h| h.trim())
        .any(|h| h == user_id || h.eq_ignore_ascii_case(&t.label)))
}

/// Whether a credential presented under `label` acts for a hub owner (slice
/// M2b): the label is a bootstrap tombstone's (compared case-insensitively,
/// as the tombstone compares) and that tombstone's user is a hub owner
/// ([`is_hub_owner`]): active, created by the bootstrap, and still listed by
/// the configuration. This is what a static or managed bearer token, a
/// mapped Slack user and a local CLI `--label` caller are judged by, in
/// place of the configuration list alone: a suspended user, a label the
/// bootstrap never created (a store that has not started `ua serve` or `ua
/// login-link` yet) and a label the configuration no longer lists all hold
/// no human authority. Only the default organization has hub owners; the
/// caller checks the credential's organization.
pub fn hub_owner_label(c: &Connection, cfg: &Config, label: &str) -> UaResult<bool> {
    let label = label.trim();
    if label.is_empty() {
        return Ok(false);
    }
    let Some(t) = store::tombstones(c)?.into_iter().find(|t| t.label.eq_ignore_ascii_case(label)) else {
        return Ok(false);
    };
    is_hub_owner(c, cfg, &t.user_id)
}

/// Whether `label` currently holds operator authority in `org_id` at spend
/// time:
/// - In [`DEFAULT_ORG`]: [`hub_owner_label`] (an active bootstrapped hub owner
///   still listed in `cfg.human_identities`).
/// - In any other organization: an active user holding an `org_owner`
///   membership under `label` in an active `org_id` (re-read from the store;
///   demoting, removing, renaming, or suspending either the user or the
///   organization revokes authority).
pub fn org_operator_label(c: &Connection, cfg: &Config, org_id: &str, label: &str) -> UaResult<bool> {
    if org_id == DEFAULT_ORG {
        return hub_owner_label(c, cfg, label);
    }
    let label = label.trim();
    if label.is_empty() {
        return Ok(false);
    }
    Ok(store::membership_by_name(c, org_id, label)?.is_some_and(|m| {
        m.user_active
            && m.org_active
            && crate::authz::OrgRole::parse(&m.role) == Some(crate::authz::OrgRole::OrgOwner)
    }))
}

/// Whether an agent credential subject is reserved for a configured human
/// identity or a bootstrap tombstone in the default organization.
pub fn reserved_agent_subject(c: &Connection, cfg: &Config, org_id: &str, label: &str) -> UaResult<bool> {
    let label = label.trim();
    Ok(org_id == DEFAULT_ORG
        && !label.is_empty()
        && (cfg.human_identities.iter().any(|h| h.trim().eq_ignore_ascii_case(label))
            || store::tombstones(c)?.iter().any(|t| t.label.eq_ignore_ascii_case(label))))
}

/// Whether a label names a membership in this organization or a reserved
/// human identity. This lookup grants no authority.
pub fn is_person_label(c: &Connection, cfg: &Config, org_id: &str, label: &str) -> UaResult<bool> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    if reserved_agent_subject(c, cfg, org_id, trimmed)? {
        return Ok(true);
    }
    Ok(store::membership_by_name(c, org_id, trimmed)?.is_some())
}

fn signs_in(m: &Membership) -> bool {
    let role = m.role.as_str();
    m.user_active
        && SIGN_IN_ROLES.contains(&role)
        && crate::authz::OrgRole::parse(role).is_some()
        && (m.org_active || SUSPENDED_SIGN_IN_ROLES.contains(&role))
}

/// The membership a stored session holds, or `None` (the session does not
/// resolve). `user_id` must be the member that `org_id` and `label` name,
/// under exactly that name, and the membership must still be at the
/// `generation` the session opened under ([`membership_generation`]): a
/// session opened before M2 (no user), a membership removed or renamed since
/// login (even if renamed back or added again under the same name, in the
/// same second or later), or a name another user holds now all answer
/// `None`, the same as a missing session. The generation only grows, so a
/// session that stops resolving this way never resolves again.
pub fn session_member(
    c: &Connection,
    org_id: &str,
    label: &str,
    user_id: Option<&str>,
    generation: i64,
) -> UaResult<Option<Membership>> {
    let Some(user_id) = user_id else { return Ok(None) };
    let Some(m) = store::membership_by_name(c, org_id, label)? else { return Ok(None) };
    if m.user_id != user_id || m.name != label || !signs_in(&m) {
        return Ok(None);
    }
    Ok((membership_generation(c, org_id, user_id)? == Some(generation)).then_some(m))
}

/// The generation of user `user_id`'s membership of `org_id`, or `None` when
/// it has none: a counter (`principal_names.seq` of the membership's open
/// name interval) that a rename, a removal and a re-add each advance and
/// that is never reused. A session records it when it opens.
pub fn membership_generation(c: &Connection, org_id: &str, user_id: &str) -> UaResult<Option<i64>> {
    store::member_generation(c, org_id, user_id)
}

/// The actor kind a Control Center session acts as, decided by its user's
/// id ([`is_hub_owner`]) on every request: [`ActorKind::Human`] for a hub
/// owner, else [`ActorKind::Person`]. Every human check
/// ([`crate::authz::human`]) is hub authority, so a person who is not a hub
/// owner, such as a hub owner removed from the configuration whose
/// membership stays, is refused at every one of them, by id, whatever its
/// label or role; its role is read separately ([`crate::authz`]).
pub fn session_actor_kind(hub_owner: bool) -> ActorKind {
    if hub_owner { ActorKind::Human } else { ActorKind::Person }
}

/// Whether a person's session runs under the profile the hub configuration
/// gives its name (`[profiles]`): only a hub owner's session in the default
/// organization. Any other person (another organization, or a
/// default-organization membership that is no hub owner) resolves its profile
/// from its membership row ([`resolve_person_profile`]), bounded by
/// `orgs.allowed_profiles`, never from a profile configured for the same name.
pub fn person_keeps_configured_profile(kind: ActorKind, org_id: &str) -> bool {
    kind == ActorKind::Human && org_id == DEFAULT_ORG
}

/// Resolve the session profile for a verified person membership in `org_id`
/// (tasks #3084, #3096):
///
/// 1. If `org_memberships.profile` is set, org-assignable (never `acp-session`
///    or hub-owner-only `operator`), and in `orgs.allowed_profiles`, use it.
/// 2. Otherwise, pick the first org-assignable profile in the role-appropriate
///    default ladder that is in `orgs.allowed_profiles`:
///    - `org_owner`: `coordinator`, `approver`, `lead`, `developer`,
///      `reviewer`, `public`
///    - `org_admin`: `coordinator`, `lead`, `developer`, `reviewer`, `public`
///    - `team_lead`: `lead`, `developer`, `reviewer`, `public`
///    - `member`: `developer`, `reviewer`, `public`
///    - `auditor`: `reviewer`, `public`
/// 3. If the membership cannot be resolved or `orgs.allowed_profiles` admits
///    none of the ladder (e.g. an empty set or only non-org-assignable
///    profiles), fail narrow to `reviewer` when no membership/role exists or
///    `public` when `allowed_profiles` excludes every role-default candidate.
///
/// A profile is only a capability ceiling; in-handler authority checks
/// (`ua_org::authz`) remain the authority boundary.
pub fn resolve_person_profile(c: &Connection, org_id: &str, user_id: &str) -> UaResult<Profile> {
    let Some(m) = store::membership_of(c, org_id, user_id)?.filter(signs_in) else {
        return Ok(Profile::Reviewer);
    };
    let Some(role) = crate::authz::OrgRole::parse(&m.role) else {
        return Ok(Profile::Reviewer);
    };
    let allowed = SqliteOrg::new(c).allowed_profiles(org_id)?;
    if let Some(raw) = m.profile.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && let Ok(explicit) = Profile::parse_org_assignable_id(raw)
        && admits(&allowed, &explicit)
    {
        return Ok(explicit);
    }
    Ok(role_profile(role, &allowed))
}

/// Whether an organization's `allowed_profiles` admit `p` for a membership.
fn admits(allowed: &[String], p: &Profile) -> bool {
    p.org_assignable()
        && allowed.iter().any(|a| Profile::parse_org_assignable_id(a.trim()).is_ok_and(|a| a == *p))
}

/// The profile a membership holding `role` gets when it names none: step 2 of
/// [`resolve_person_profile`], under the organization's `allowed_profiles`.
pub fn role_profile(role: crate::authz::OrgRole, allowed: &[String]) -> Profile {
    let ladder: &[Profile] = match role {
        crate::authz::OrgRole::OrgOwner => &[
            Profile::Coordinator,
            Profile::Approver,
            Profile::Lead,
            Profile::Developer,
            Profile::Reviewer,
            Profile::Public,
        ],
        crate::authz::OrgRole::OrgAdmin => {
            &[Profile::Coordinator, Profile::Lead, Profile::Developer, Profile::Reviewer, Profile::Public]
        }
        crate::authz::OrgRole::TeamLead => {
            &[Profile::Lead, Profile::Developer, Profile::Reviewer, Profile::Public]
        }
        crate::authz::OrgRole::Member => &[Profile::Developer, Profile::Reviewer, Profile::Public],
        crate::authz::OrgRole::Auditor => &[Profile::Reviewer, Profile::Public],
    };
    ladder.iter().find(|p| admits(allowed, p)).cloned().unwrap_or(Profile::Public)
}

/// User `user_id`'s membership in `org_id`, if it signs in: what a login or
/// an organization switch chooses. Chosen by the user's id, never by name.
pub fn login_member(c: &Connection, org_id: &str, user_id: &str) -> UaResult<Option<Membership>> {
    Ok(store::membership_of(c, org_id, user_id)?.filter(signs_in))
}

/// The membership named `name` in `org_id`, if it signs in. A sign-in form's
/// name is only a hint to find the person's passkeys; the credential decides
/// who signs in.
pub fn named_member(c: &Connection, org_id: &str, name: &str) -> UaResult<Option<Membership>> {
    Ok(store::membership_by_name(c, org_id, name)?.filter(signs_in))
}

/// The default-organization membership named `name` whose user is a hub
/// owner: the only target of a login link minted on the hub host. A
/// credential for any other person needs the two-person rule (M3).
pub fn hub_owner_member(c: &Connection, cfg: &Config, name: &str) -> UaResult<Option<Membership>> {
    let Some(m) = named_member(c, DEFAULT_ORG, name)? else { return Ok(None) };
    Ok(is_hub_owner(c, cfg, &m.user_id)?.then_some(m))
}

/// Every membership of user `user_id` that signs in: the organizations a
/// session may switch to, shown to that person only.
pub fn sign_in_memberships(c: &Connection, user_id: &str) -> UaResult<Vec<Membership>> {
    Ok(store::memberships_of(c, user_id)?.into_iter().filter(signs_in).collect())
}
