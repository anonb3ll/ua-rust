//! The one place authority is decided (`docs/organization.md`, Authority
//! checks).
//!
//! The design's API is `require(caller, need, target_org)` over
//! `HubOwner`, `LifecycleOperator`, `OrgRole`, `TeamLead` and `Requester`.
//! Hub authority still comes from the hub configuration and the bootstrap
//! (`human_identities`, `lifecycle_operators`, hub owners by id), so [`Authz`]
//! carries the [`Config`], and each authority below names the design
//! authority that replaces it. A membership's **role** (slice M2c of
//! `docs/identity-migration.md`) is read from the membership row on every
//! call, never carried on the [`Caller`]: [`membership_gate`] (what a role may
//! call at all: an auditor, and an owner of a suspended organization, read
//! only) and [`holds_org_role`] (`OrgRole { min }`). Teams and approval
//! routing do not exist yet, so `TeamLead` and `Requester` are not here, and
//! a `team_lead` holds nothing a `member` does not.
//!
//! **A profile never grants authority.** A profile is a permission set: it
//! decides which tools a session sees. Who may act on another agent's work,
//! read every mailbox, or see the hub's boundaries comes from identity only.

use rusqlite::Connection;
use ua_core::names::PrincipalKind;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, UaError, UaResult};

/// One authority a caller may hold (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authority {
    /// Operator authority: a **verified caller of kind human** (a configured
    /// human identity that authenticated as itself: bearer token, browser
    /// session, Slack, or a local CLI `--label` after confirmation), and
    /// nothing else. An agent-kind caller is never an operator, even under a
    /// human's label: that is how an unattended routine owned by a human runs,
    /// precisely so that it carries no human authority. A label listed in
    /// `lifecycle_operators` is never an operator either.
    ///
    /// Replaced by `OrgRole { min: OrgAdmin }` (and `HubOwner` for hub-scoped
    /// rows) once users and memberships exist (`organization.v2`). Exception:
    /// `org_settings_update` (`allow_remote_embedder`) must map to
    /// `OrgRole { min: OrgOwner }`, not `OrgAdmin` (`docs/organization.md`).
    Operator,
    /// A configured lifecycle operator, verified. A separate, explicitly
    /// named grant. It holds for a human whose label is in
    /// `lifecycle_operators` (or, when that list is unset, for any human: the
    /// list then defaults to `human_identities`), and for an agent whose label
    /// is **explicitly** listed in `lifecycle_operators` and is not a human
    /// identity. The unset-list fallback grants nothing to a non-human
    /// caller, and an agent-kind caller under a human's label (an unattended
    /// routine) never holds it.
    /// **not** operator authority: it never satisfies a requirement for
    /// [`Authority::Operator`]. It holds at the design's agent and node
    /// lifecycle sites, and at the fleet-maintenance sites that list it next
    /// to `Operator` (closing, parking and folding tasks, releasing holds,
    /// worktree cleanup, handoff recovery, wake handling, workflow records and
    /// node-queue administration).
    LifecycleOperator,
    /// A caller with no verified label: an unverified local caller (the local
    /// full-surface model when auth enforcement is off: stdio, or HTTP
    /// without `enforce_auth`), or the hub's own system jobs.
    ///
    /// With no verified identity there is nothing to scope a read by, so
    /// mailboxes and conversations are a message board: such a caller may
    /// **read** all of them. That is all this grants. It is a read grant
    /// only: it never satisfies a requirement for [`Authority::Operator`],
    /// [`Authority::LifecycleOperator`] or a human (so it approves nothing),
    /// and a site that changes state must not list it.
    LocalTrustReader,
    /// A caller of kind human: a label in `human_identities` that
    /// authenticated as itself (bearer token, browser session, or a local CLI
    /// `--label` after confirmation).
    ///
    /// Replaced by `HubOwner` and `OrgRole` once `users` and memberships
    /// exist (`organization.v2`).
    TransitionalHuman,
}

impl Authority {
    /// A stable name for messages and logs (not the Rust variant name).
    pub fn name(&self) -> &'static str {
        match self {
            Authority::Operator => "operator",
            Authority::LifecycleOperator => "lifecycle operator",
            Authority::LocalTrustReader => "local trust reader",
            Authority::TransitionalHuman => "human",
        }
    }
}

/// The operator rule as a pure predicate: a verified human.
pub fn operator_rule(caller: &Caller) -> bool {
    human(caller)
}

/// The lifecycle-operator rule as a pure predicate (see
/// [`Authority::LifecycleOperator`]).
pub fn lifecycle_rule(cfg: &Config, caller: &Caller) -> bool {
    match caller.kind {
        ActorKind::Human => cfg.is_lifecycle_operator(&caller.label),
        ActorKind::Agent => {
            cfg.lifecycle_operators.as_ref().is_some_and(|list| list.iter().any(|l| l == &caller.label))
                && !cfg.human_identities.iter().any(|h| h == &caller.label)
        }
        // A person who is not a hub owner holds no configured authority
        // (slice M2a), whatever its role: `lifecycle_operators` is hub
        // configuration.
        ActorKind::Anonymous | ActorKind::System | ActorKind::Person => false,
    }
}

/// Every identity label the configuration grants an authority to: the
/// human identities and the lifecycle operators. The agents family reserves
/// these (with the configuration's other labels) for the default
/// organization, so no other organization can register one.
pub fn authority_labels(cfg: &Config) -> impl Iterator<Item = &str> {
    cfg.human_identities.iter().chain(cfg.lifecycle_operators()).map(String::as_str)
}

/// The labels the configuration names as **people**: the human identities
/// only, never a lifecycle operator that is not one. The identity-migration
/// preflight forgives a reference to one of these as a person without a
/// membership yet (`docs/identity-migration.md`, slice I3); a configured label
/// that is not a person gets no such allowance.
pub fn person_labels(cfg: &Config) -> impl Iterator<Item = &str> {
    cfg.human_identities.iter().map(String::as_str)
}

/// The caller's verified label: an authenticated agent, human or person
/// (a person signed in who is not a hub owner, verified as itself; slices
/// M2a and M2c). Anonymous, system and internal callers have none.
pub fn verified_label(caller: &Caller) -> Option<&str> {
    matches!(caller.kind, ActorKind::Agent | ActorKind::Human | ActorKind::Person)
        .then_some(caller.label.as_str())
}

/// Whether the caller authenticated as an agent.
pub fn agent(caller: &Caller) -> bool {
    caller.kind == ActorKind::Agent
}

/// Whether the caller authenticated as an ordinary organization member.
pub fn ordinary_person(caller: &Caller) -> bool {
    caller.kind == ActorKind::Person
}

/// Whether the caller is unauthenticated (`ActorKind::Anonymous`): a stdio MCP
/// caller, an unconfirmed local `ua call` caller, or an HTTP request made with
/// `enforce_auth = false`.
pub fn anonymous(caller: &Caller) -> bool {
    anonymous_kind(caller.kind)
}

/// [`anonymous`] for an adapter that holds an actor kind rather than a
/// [`Caller`] (the HTTP and MCP trace-context rule, task #3041).
pub fn anonymous_kind(kind: ActorKind) -> bool {
    kind == ActorKind::Anonymous
}

/// Fixed denial for unauthenticated local/stdio callers when single-organization
/// mode cannot be established. Never leaks store counts or SQLite error details.
pub fn anonymous_multi_org_denial() -> UaError {
    UaError::denied(
        "auth_required_multi_org",
        "authentication required: unauthenticated local/stdio access is single-organization only; \
         authenticate over HTTP/MCP with a verified credential",
    )
}

/// Refuse an unauthenticated caller unless `orgs` holds only [`DEFAULT_ORG`].
///
/// Counts are read directly from `orgs` (active and suspended alike); a
/// missing or unreadable `orgs` table fails closed with
/// `auth_required_multi_org`.
pub fn require_single_org_for_anonymous(c: &Connection) -> UaResult<()> {
    match ua_store::org::org_counts(c) {
        Ok(Some(counts)) if !counts.has_non_default() => Ok(()),
        _ => Err(anonymous_multi_org_denial()),
    }
}

/// Whether the caller is a verified person (a hub owner, or a person who is
/// not one): what a row it owns is owned by (`"human"`, never an agent's
/// label). It grants no authority; [`human`] is hub authority and
/// [`holds_org_role`] a role's.
pub fn person(caller: &Caller) -> bool {
    matches!(caller.kind, ActorKind::Human | ActorKind::Person)
}

/// A membership's role (`org_memberships.role`; `docs/organization.md`,
/// *People*). Parsed from the row on every read; a value this build does not
/// know is no role at all, so it signs in nowhere and holds nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgRole {
    OrgOwner,
    OrgAdmin,
    TeamLead,
    Member,
    Auditor,
}

impl OrgRole {
    /// Every role, strongest first.
    pub const ALL: [OrgRole; 5] =
        [OrgRole::OrgOwner, OrgRole::OrgAdmin, OrgRole::TeamLead, OrgRole::Member, OrgRole::Auditor];

    /// The role a stored value names, or `None` for any other value.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == s)
    }

    /// The stored value.
    pub fn as_str(self) -> &'static str {
        match self {
            OrgRole::OrgOwner => "org_owner",
            OrgRole::OrgAdmin => "org_admin",
            OrgRole::TeamLead => "team_lead",
            OrgRole::Member => "member",
            OrgRole::Auditor => "auditor",
        }
    }

    /// Whether this role satisfies a requirement of at least `min`
    /// (`OrgRole { min }`). Owner, admin, team lead and member are ordered
    /// in that sequence. An auditor is outside that order: it satisfies only
    /// an auditor (read) requirement, which an owner and an admin also
    /// satisfy and a team lead or member does not (`docs/organization.md`:
    /// the auditor reads the ledger, approvals and audit exports).
    pub fn satisfies(self, min: OrgRole) -> bool {
        use OrgRole::*;
        match min {
            Auditor => matches!(self, OrgOwner | OrgAdmin | Auditor),
            _ => self != Auditor && self.rank() >= min.rank(),
        }
    }

    fn rank(self) -> u8 {
        match self {
            OrgRole::OrgOwner => 4,
            OrgRole::OrgAdmin => 3,
            OrgRole::TeamLead => 2,
            OrgRole::Member => 1,
            OrgRole::Auditor => 0,
        }
    }
}

/// The membership a person caller acts under, read from the row now (slice
/// M2c): its role and whether its organization is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerMembership {
    pub role: OrgRole,
    pub org_active: bool,
}

/// The user id a caller's credential names when it is a person's Control
/// Center session (`('user', users.id)`, set where the credential becomes a
/// caller and never deserialized), or `None` for every other caller: an
/// agent, the hub, an anonymous caller, and a person signed in by bearer
/// token, Slack or the local CLI (hub owners judged by
/// [`crate::people::hub_owner_label`], holding no membership role here).
pub fn person_user_id(caller: &Caller) -> Option<&str> {
    match caller.principal() {
        Some((PrincipalKind::User, id)) if person(caller) => Some(id),
        _ => None,
    }
}

/// The membership `caller` acts under, re-read from the store: the
/// membership its user holds in the caller's organization, under the
/// caller's own label, with an active user and a role this build knows.
/// `None` when the caller is no person session ([`person_user_id`]) or the
/// row no longer holds it. A read error is an error, never a role.
pub fn caller_membership(c: &Connection, caller: &Caller) -> UaResult<Option<CallerMembership>> {
    let Some(user_id) = person_user_id(caller) else { return Ok(None) };
    let Some(m) = ua_store::people::membership_of(c, &caller.org_id, user_id)? else { return Ok(None) };
    if m.name != caller.label || !m.user_active {
        return Ok(None);
    }
    Ok(OrgRole::parse(&m.role).map(|role| CallerMembership { role, org_active: m.org_active }))
}

/// Whether a membership may make a call at all (slice M2c): what every role
/// may do before any tool's own rule. An auditor reads only (it "cannot
/// approve, deny, revoke, write or resolve anything"); in a suspended
/// organization an owner and an auditor read only and every other role is
/// refused (`docs/organization.md`, *Who is a human* and *Organizations*).
/// `read_only_tool` is the tool's declared `read_only`.
pub fn role_permits_call(m: CallerMembership, read_only_tool: bool) -> UaResult<()> {
    if !m.org_active {
        if read_only_tool && matches!(m.role, OrgRole::OrgOwner | OrgRole::Auditor) {
            return Ok(());
        }
        return Err(UaError::denied(
            "organization_suspended",
            format!(
                "the organization is suspended; a {} may not make this call (its owners and auditors \
                 read only); nothing ran and nothing was written",
                m.role.as_str()
            ),
        ));
    }
    if m.role == OrgRole::Auditor && !read_only_tool {
        return Err(UaError::denied(
            "role_read_only",
            "an auditor reads only; this tool changes state; nothing ran and nothing was written",
        ));
    }
    Ok(())
}

/// The membership gate every call of a person's Control Center session
/// passes before anything runs (slice M2c; the registry calls it): the
/// membership is re-read ([`caller_membership`]) and [`role_permits_call`]
/// applied. A caller that is no person session passes untouched. Fails
/// closed: a membership that no longer holds the session, or a read error,
/// refuses.
pub fn membership_gate(c: &Connection, caller: &Caller, read_only_tool: bool) -> UaResult<()> {
    if person_user_id(caller).is_none() {
        return Ok(());
    }
    match caller_membership(c, caller)? {
        Some(m) => role_permits_call(m, read_only_tool),
        None => Err(UaError::denied(
            "membership_required",
            format!(
                "{:?} holds no membership that signs in to organization {:?}; nothing ran and \
                 nothing was written",
                caller.label, caller.org_id
            ),
        )),
    }
}

/// `OrgRole { min }` (slice M2c), as a refusal that says which condition
/// failed: the caller is a person session whose membership, re-read now, is
/// in an active organization and holds a role of at least `min`
/// ([`OrgRole::satisfies`]), over a row of `target_org`. Never a hub
/// authority: a role in one organization grants nothing in another, and
/// nothing outside the organization.
///
/// A cross-organization call (`caller.org_id != target_org`) is refused first
/// with `org_mismatch`, never `role_required`. The other refusals are
/// `membership_required` (no membership holds the session),
/// `organization_suspended` and `role_required`. A read error is an error.
pub fn require_org_role(c: &Connection, caller: &Caller, min: OrgRole, target_org: &str) -> UaResult<()> {
    if caller.org_id != target_org {
        return Err(UaError::denied(
            "org_mismatch",
            format!(
                "refusing an organization-role check for organization {target_org:?} by a caller in {:?}",
                caller.org_id
            ),
        ));
    }
    let Some(m) = caller_membership(c, caller)? else {
        return Err(UaError::denied(
            "membership_required",
            format!(
                "{:?} holds no membership that signs in to organization {:?}",
                caller.label, caller.org_id
            ),
        ));
    };
    if !m.org_active {
        return Err(UaError::denied(
            "organization_suspended",
            format!("organization {:?} is suspended; no role in it authorizes anything", caller.org_id),
        ));
    }
    if !m.role.satisfies(min) {
        return Err(UaError::denied(
            "role_required",
            format!(
                "this needs the {} role or stronger; the membership holds {}",
                min.as_str(),
                m.role.as_str()
            ),
        ));
    }
    Ok(())
}

/// Whether the caller holds `OrgRole { min }` over a row of `target_org`
/// ([`require_org_role`], which names the reason when it does not). A read
/// error is an error, never `false`.
pub fn holds_org_role(c: &Connection, caller: &Caller, min: OrgRole, target_org: &str) -> UaResult<bool> {
    match require_org_role(c, caller, min, target_org) {
        Ok(()) => Ok(true),
        Err(e)
            if matches!(
                e.reason_code(),
                Some("org_mismatch" | "membership_required" | "organization_suspended" | "role_required")
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Refuse a caller who is neither a hub owner in the default organization nor
/// a person session holding at least `min` in `target_org`.
///
/// Cross-organization calls (`caller.org_id != target_org`) are refused
/// `org_mismatch`. A verified hub owner (`ActorKind::Human`) in
/// [`DEFAULT_ORG`] passes directly for single-operator parity (bearer token,
/// CLI or Control Center session). A person session (`('user', user_id)`) in
/// any organization — including a hub owner acting inside another
/// organization — is judged strictly by its live membership role via
/// [`require_org_role`]. Every other caller (agent, anonymous, system, or a
/// non-session caller outside [`DEFAULT_ORG`]) is refused
/// `authority_required`.
pub fn require_org_operator(
    c: &Connection,
    cfg: &Config,
    caller: &Caller,
    min: OrgRole,
    target_org: &str,
) -> UaResult<()> {
    if caller.org_id != target_org {
        return Err(UaError::denied(
            "org_mismatch",
            format!(
                "refusing an organization check for organization {target_org:?} by a caller in {:?}",
                caller.org_id
            ),
        ));
    }
    if Authz::new(cfg).holds(caller, &[Authority::Operator], target_org) {
        return Ok(());
    }
    if person_user_id(caller).is_some() {
        return require_org_role(c, caller, min, target_org);
    }
    Err(UaError::denied(
        "authority_required",
        format!("{:?} holds none of the required authorities: operator or {}", caller.label, min.as_str()),
    ))
}

/// Operator authority over `target_org`'s own rows (owner decision of
/// 2026-12-16: an organization's owner holds Operator inside that
/// organization).
///
/// In [`DEFAULT_ORG`] this is exactly [`Authority::Operator`] through
/// [`Authz::holds`]. In any other organization it is an active `org_owner`
/// person session of that same organization, re-read from the store
/// ([`caller_membership`]); a suspended organization's owner holds nothing
/// here. A caller in another organization never holds it (no cross-org
/// authority), and nothing here grants hub-wide authority: a global scope,
/// another organization's rows, and the hub host's own resources keep
/// calling [`Authz::holds`] with [`DEFAULT_ORG`]. A read error is an error,
/// never authority.
pub fn holds_org_operator(c: &Connection, cfg: &Config, caller: &Caller, target_org: &str) -> UaResult<bool> {
    if Authz::new(cfg).holds(caller, &[Authority::Operator], target_org) {
        return Ok(true);
    }
    if target_org == DEFAULT_ORG || caller.org_id != target_org {
        return Ok(false);
    }
    Ok(caller_membership(c, caller)?.is_some_and(|m| m.org_active && m.role == OrgRole::OrgOwner))
}

/// [`holds_org_operator`] as a refusal: `authority_required`, naming the
/// rule, the same reason code [`Authz::require`] gives.
pub fn require_org_operator_authority(
    c: &Connection,
    cfg: &Config,
    caller: &Caller,
    target_org: &str,
) -> UaResult<()> {
    if holds_org_operator(c, cfg, caller, target_org)? {
        return Ok(());
    }
    Err(UaError::denied(
        "authority_required",
        format!(
            "{:?} holds no operator authority in organization {target_org:?} (a verified human operator, or \
             the organization's owner)",
            caller.label
        ),
    ))
}

/// [`Authority::LocalTrustReader`]: the local unverified caller and the
/// hub's own jobs only. Never a verified caller of any kind.
fn local_trust(caller: &Caller) -> bool {
    matches!(caller.kind, ActorKind::Anonymous | ActorKind::System)
}

/// [`Authority::TransitionalHuman`], for code that has no [`Config`] at hand
/// (it does not read one). Every `is_human` check outside this crate came
/// here in slice M2b (`docs/identity-migration.md`): the kind is decided once,
/// when the credential is resolved, from the user and membership rows
/// ([`crate::people::hub_owner_label`] for bearer tokens, Slack and the local
/// CLI; [`crate::people::session_actor_kind`] for a Control Center session),
/// and this reads the decision.
pub fn human(caller: &Caller) -> bool {
    human_kind(caller.kind)
}

/// [`human`] for code that holds an actor kind rather than a [`Caller`].
pub fn human_kind(kind: ActorKind) -> bool {
    kind == ActorKind::Human
}

/// Whether `label` appears in `cfg.revoked_agents` (exact match, mirroring
/// bearer-token revocation checks).
pub fn is_revoked_agent(cfg: &Config, label: &str) -> bool {
    cfg.revoked_agents.iter().any(|r| r == label)
}

/// Live re-check of a reusable approval pass's approver eligibility at spend
/// time (`docs/approvals.md` §2.3, `#3185` Slice 1).
/// - In `default`: a bound user (`('user', user_id)`) must still have an active
///   membership in `default` whose name is in `cfg.human_identities`; an
///   unbound human approver (bearer token / local CLI) must still be listed in
///   `cfg.human_identities` and not in `cfg.revoked_agents`.
/// - In any non-default organization: the approver must be a bound user
///   (`('user', user_id)`) with an active user row in an active organization
///   whose live role is still listed in `orgs.approval_roles`.
pub fn approver_still_eligible(
    c: &Connection,
    cfg: &Config,
    org_id: &str,
    approved_by: &str,
    approved_by_kind: Option<&str>,
    approved_by_id: Option<&str>,
) -> UaResult<bool> {
    if org_id == DEFAULT_ORG {
        if approved_by_kind == Some("user")
            && let Some(uid) = approved_by_id
        {
            let Some(m) = ua_store::people::membership_of(c, org_id, uid)? else {
                return Ok(false);
            };
            return Ok(m.org_active
                && m.user_active
                && cfg.human_identities.iter().any(|h| h == &m.name)
                && !is_revoked_agent(cfg, &m.name));
        }
        return Ok(
            cfg.human_identities.iter().any(|h| h == approved_by) && !is_revoked_agent(cfg, approved_by)
        );
    }
    let (Some("user"), Some(uid)) = (approved_by_kind, approved_by_id) else {
        return Ok(false);
    };
    let Some(m) = ua_store::people::membership_of(c, org_id, uid)? else {
        return Ok(false);
    };
    if !m.org_active || !m.user_active {
        return Ok(false);
    }
    let roles = ua_store::org::OrgRead::approval_roles(&mut ua_store::org::SqliteOrg::new(c), org_id)?;
    Ok(roles.iter().any(|r| r == &m.role))
}

/// The organization half of every authority check that is not an
/// [`Authority`]: refuse a caller acting on a row of `target_org` unless both
/// are the same organization. Equal organizations other than [`DEFAULT_ORG`]
/// pass; [`Authz::holds`] and [`Authz::require`] keep their own
/// `default`-only guard for hub authority (task #3102). A site whose other
/// rule is not an [`Authority`] (a task's claimant writing its record, a
/// deliverable in the caller's organization) calls this directly.
pub fn require_same_org(caller: &Caller, target_org: &str) -> UaResult<()> {
    if caller.org_id != target_org {
        return Err(UaError::denied(
            "org_mismatch",
            format!("refusing a check for organization {target_org:?} by a caller in {:?}", caller.org_id),
        ));
    }
    Ok(())
}

/// `Ok` when `caller` acts as a hub owner in [`DEFAULT_ORG`]; `what` names the
/// action in the refusal (`hub_owner_required`). A credential authenticates as
/// [`ActorKind::Human`] only while its label is a hub owner's by id
/// ([`crate::people::hub_owner_label`]), so a lifecycle operator that is an
/// agent, and a person an organization created, are refused.
pub fn require_hub_owner(caller: &Caller, what: &str) -> UaResult<()> {
    if human(caller) {
        return require_same_org(caller, DEFAULT_ORG);
    }
    Err(UaError::denied("hub_owner_required", format!("{what} is a hub owner's; nothing was written")))
}

/// Authority decisions over one hub configuration.
#[derive(Debug, Clone, Copy)]
pub struct Authz<'a> {
    cfg: &'a Config,
}

impl<'a> Authz<'a> {
    pub fn new(cfg: &'a Config) -> Self {
        Self { cfg }
    }

    /// Whether `caller` holds at least one of `need` over a row of
    /// `target_org`.
    ///
    /// Until organizations other than the default exist, `target_org` must
    /// be [`DEFAULT_ORG`] and the caller's organization; anything else holds
    /// nothing (it is refused, not ignored).
    pub fn holds(&self, caller: &Caller, need: &[Authority], target_org: &str) -> bool {
        self.org_ok(caller, target_org).is_ok() && need.iter().any(|a| self.holds_one(caller, a))
    }

    /// [`Authz::holds`] as a refusal naming what was needed.
    pub fn require(&self, caller: &Caller, need: &[Authority], target_org: &str) -> UaResult<()> {
        self.org_ok(caller, target_org)?;
        if need.iter().any(|a| self.holds_one(caller, a)) {
            return Ok(());
        }
        Err(UaError::denied(
            "authority_required",
            format!(
                "{:?} holds none of the required authorities: {}",
                caller.label,
                need.iter().map(Authority::name).collect::<Vec<_>>().join(", ")
            ),
        ))
    }

    /// Hub authority is hub configuration: only a caller acting in
    /// [`DEFAULT_ORG`], over rows of it, holds it. The row's own organization
    /// may be a non-default one for role checks ([`require_org_role`]), but
    /// never for an [`Authority`] (task #3102).
    fn org_ok(&self, caller: &Caller, target_org: &str) -> UaResult<()> {
        if caller.org_id != DEFAULT_ORG || target_org != DEFAULT_ORG {
            return Err(UaError::denied(
                "org_mismatch",
                format!(
                    "hub authority holds only in the {DEFAULT_ORG:?} organization; refusing a \
                     check for organization {target_org:?} by a caller in {:?}",
                    caller.org_id
                ),
            ));
        }
        Ok(())
    }

    fn holds_one(&self, caller: &Caller, a: &Authority) -> bool {
        match *a {
            Authority::Operator => operator_rule(caller),
            Authority::LocalTrustReader => local_trust(caller),
            Authority::LifecycleOperator => lifecycle_rule(self.cfg, caller),
            Authority::TransitionalHuman => human(caller),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ua_core::Profile;
    use ua_core::identity::Transport;

    fn cfg() -> Config {
        Config {
            human_identities: vec!["operator".into()],
            lifecycle_operators: Some(vec!["fleet-bot".into()]),
            ..Config::default()
        }
    }

    fn caller(label: &str, kind: ActorKind, profile: Profile) -> Caller {
        Caller { kind, profile, ..Caller::local(label, Transport::Http) }
    }

    fn holds(c: &Caller, a: Authority) -> bool {
        let cfg = cfg();
        Authz::new(&cfg).holds(c, &[a], DEFAULT_ORG)
    }

    #[test]
    fn operator_is_a_verified_human_and_not_a_lifecycle_agent() {
        let human = caller("operator", ActorKind::Human, Profile::Developer);
        assert!(holds(&human, Authority::Operator));
        for c in [
            // An unattended routine owned by the human: agent kind, human label.
            caller("operator", ActorKind::Agent, Profile::Coordinator),
            caller("fleet-bot", ActorKind::Agent, Profile::Developer),
            caller("builder-1", ActorKind::Agent, Profile::Operator),
            caller("lead-1", ActorKind::Agent, Profile::Coordinator),
            caller("operator", ActorKind::Anonymous, Profile::Coordinator),
            Caller::system(),
        ] {
            assert!(!holds(&c, Authority::Operator), "{} {:?} {:?}", c.label, c.kind, c.profile);
        }
    }

    /// A lifecycle operator is never an operator, and only a site that
    /// lists both admits it.
    #[test]
    fn lifecycle_operator_is_a_separate_grant_never_an_operator() {
        let cfg = cfg();
        let authz = Authz::new(&cfg);
        let fleet = caller("fleet-bot", ActorKind::Agent, Profile::Developer);
        assert!(!operator_rule(&fleet));
        assert!(!authz.holds(&fleet, &[Authority::Operator], DEFAULT_ORG));
        assert!(authz.holds(&fleet, &[Authority::Operator, Authority::LifecycleOperator], DEFAULT_ORG));
        let human = caller("operator", ActorKind::Human, Profile::Developer);
        assert!(authz.holds(&human, &[Authority::Operator, Authority::LifecycleOperator], DEFAULT_ORG));
        // An unverified caller claiming a lifecycle or human label holds neither.
        for label in ["fleet-bot", "operator"] {
            let anon = caller(label, ActorKind::Anonymous, Profile::Coordinator);
            assert!(!authz.holds(&anon, &[Authority::Operator, Authority::LifecycleOperator], DEFAULT_ORG));
        }
    }

    #[test]
    fn local_trust_reader_is_a_caller_without_a_verified_label() {
        assert!(holds(
            &caller("local", ActorKind::Anonymous, Profile::Developer),
            Authority::LocalTrustReader
        ));
        assert!(holds(&Caller::system(), Authority::LocalTrustReader));
        for kind in [ActorKind::Agent, ActorKind::Human, ActorKind::Person] {
            assert!(
                !holds(&caller("x", kind, Profile::Coordinator), Authority::LocalTrustReader),
                "{kind:?}"
            );
        }
    }

    /// The local-trust grant is a read grant: whatever label an unverified
    /// caller gives, it holds no operator, lifecycle or human authority.
    #[test]
    fn local_trust_reader_holds_no_other_authority() {
        let others = [Authority::Operator, Authority::LifecycleOperator, Authority::TransitionalHuman];
        for label in ["local", "operator", "fleet-bot", "builder-1"] {
            for profile in [Profile::Developer, Profile::Coordinator, Profile::Operator] {
                let anon = caller(label, ActorKind::Anonymous, profile.clone());
                assert!(holds(&anon, Authority::LocalTrustReader));
                for a in others {
                    assert!(!holds(&anon, a), "{label} {profile:?} {a:?}");
                }
            }
        }
    }

    #[test]
    fn lifecycle_operator_is_a_verified_configured_label() {
        assert!(holds(
            &caller("fleet-bot", ActorKind::Agent, Profile::Developer),
            Authority::LifecycleOperator
        ));
        assert!(!holds(
            &caller("fleet-bot", ActorKind::Anonymous, Profile::Developer),
            Authority::LifecycleOperator
        ));
        assert!(!holds(
            &caller("builder-1", ActorKind::Agent, Profile::Coordinator),
            Authority::LifecycleOperator
        ));
        // With lifecycle_operators set, a human not listed there is not one.
        assert!(!holds(
            &caller("operator", ActorKind::Human, Profile::Developer),
            Authority::LifecycleOperator
        ));
    }

    /// The unset-list fallback (`lifecycle_operators` defaults to
    /// `human_identities`) grants humans only; an unattended routine under a
    /// human's label never holds the grant, listed or not.
    #[test]
    fn the_lifecycle_fallback_grants_nothing_to_a_non_human_caller() {
        let unset = Config { human_identities: vec!["operator".into()], ..Config::default() };
        let routine = caller("operator", ActorKind::Agent, Profile::Developer);
        let human = caller("operator", ActorKind::Human, Profile::Developer);
        assert!(lifecycle_rule(&unset, &human), "a human, by the fallback");
        assert!(!lifecycle_rule(&unset, &routine), "the fallback grants a routine nothing");
        // Even when the human's label is listed explicitly.
        let listed = Config {
            human_identities: vec!["operator".into()],
            lifecycle_operators: Some(vec!["operator".into(), "fleet-bot".into()]),
            ..Config::default()
        };
        assert!(lifecycle_rule(&listed, &human));
        assert!(!lifecycle_rule(&listed, &routine));
        assert!(lifecycle_rule(&listed, &caller("fleet-bot", ActorKind::Agent, Profile::Developer)));
        assert!(!lifecycle_rule(&unset, &caller("fleet-bot", ActorKind::Agent, Profile::Developer)));
        assert!(!lifecycle_rule(&listed, &Caller::system()));
    }

    #[test]
    fn human_is_the_human_kind() {
        assert!(holds(
            &caller("operator", ActorKind::Human, Profile::Operator),
            Authority::TransitionalHuman
        ));
        for kind in [ActorKind::Agent, ActorKind::Anonymous, ActorKind::System, ActorKind::Person] {
            assert!(
                !holds(&caller("operator", kind, Profile::Coordinator), Authority::TransitionalHuman),
                "{kind:?}"
            );
        }
    }

    /// A person who is not a hub owner (slice M2a) holds no authority under
    /// any label or profile: not operator, not lifecycle operator (even when
    /// the list names its label), not human, and not the local-trust read
    /// grant. It is verified as itself, and owns rows as a person.
    #[test]
    fn a_member_holds_no_authority_under_any_label_or_profile() {
        let listed = Config {
            human_identities: vec!["someone-else".into()],
            lifecycle_operators: Some(vec!["operator".into()]),
            ..Config::default()
        };
        let all = [
            Authority::Operator,
            Authority::LifecycleOperator,
            Authority::LocalTrustReader,
            Authority::TransitionalHuman,
        ];
        for label in ["operator", "fleet-bot", "local"] {
            for profile in [Profile::Developer, Profile::Coordinator, Profile::Operator, Profile::Reviewer] {
                let m = caller(label, ActorKind::Person, profile.clone());
                for cfg in [cfg(), listed.clone()] {
                    for a in all {
                        assert!(!Authz::new(&cfg).holds(&m, &[a], DEFAULT_ORG), "{label} {profile:?} {a:?}");
                    }
                }
                assert!(!operator_rule(&m) && !human(&m) && !lifecycle_rule(&listed, &m));
                assert_eq!(verified_label(&m), Some(label));
                assert!(person(&m));
            }
        }
    }

    #[test]
    fn another_organization_is_refused_not_ignored() {
        let cfg = cfg();
        let authz = Authz::new(&cfg);
        let human = caller("operator", ActorKind::Human, Profile::Operator);
        assert!(!authz.holds(&human, &[Authority::TransitionalHuman], "org-b"));
        let err = authz.require(&human, &[Authority::TransitionalHuman], "org-b").unwrap_err();
        assert_eq!(err.reason_code(), Some("org_mismatch"));
        let elsewhere = Caller { org_id: "org-b".into(), ..human.clone() };
        assert!(!authz.holds(&elsewhere, &[Authority::TransitionalHuman], DEFAULT_ORG));
        assert!(authz.require(&human, &[Authority::TransitionalHuman], DEFAULT_ORG).is_ok());
    }

    #[test]
    fn require_names_what_was_needed_and_accepts_any_one() {
        let cfg = cfg();
        let authz = Authz::new(&cfg);
        let dev = caller("builder-1", ActorKind::Agent, Profile::Developer);
        let err = authz.require(&dev, &[Authority::TransitionalHuman], DEFAULT_ORG).unwrap_err();
        assert_eq!(err.reason_code(), Some("authority_required"));
        assert!(err.to_string().ends_with("holds none of the required authorities: human"), "{err}");
        assert!(!err.to_string().contains("Transitional"), "{err}");
        let err = authz
            .require(
                &dev,
                &[Authority::TransitionalHuman, Authority::Operator, Authority::LifecycleOperator],
                DEFAULT_ORG,
            )
            .unwrap_err();
        assert!(err.to_string().ends_with("authorities: human, operator, lifecycle operator"), "{err}");
        let fleet = caller("fleet-bot", ActorKind::Agent, Profile::Coordinator);
        let any = [Authority::Operator, Authority::LifecycleOperator];
        assert!(authz.require(&fleet, &any, DEFAULT_ORG).is_ok());
        assert!(authz.require(&fleet, &[], DEFAULT_ORG).is_err(), "nothing needed is nothing held");
    }

    /// Slice M2c: the role order, and the auditor outside it. Every stored
    /// value round-trips; any other value is no role.
    #[test]
    fn roles_are_ordered_with_the_auditor_outside_the_order() {
        use OrgRole::*;
        for r in OrgRole::ALL {
            assert_eq!(OrgRole::parse(r.as_str()), Some(r));
        }
        for bad in ["hub_owner", "ORG_OWNER", "", "admin"] {
            assert_eq!(OrgRole::parse(bad), None, "{bad}");
        }
        let table = [
            (OrgOwner, [true, true, true, true, true]),
            (OrgAdmin, [false, true, true, true, true]),
            (TeamLead, [false, false, true, true, false]),
            (Member, [false, false, false, true, false]),
            (Auditor, [false, false, false, false, true]),
        ];
        for (role, row) in table {
            for (min, want) in OrgRole::ALL.into_iter().zip(row) {
                assert_eq!(role.satisfies(min), want, "{role:?} for {min:?}");
            }
        }
    }

    /// A role read is never needed for a caller that is no person session,
    /// and a person session with a principal of another kind is none.
    #[test]
    fn only_a_person_with_a_user_principal_is_a_person_session() {
        let mut c = caller("member-1", ActorKind::Person, Profile::Reviewer);
        assert_eq!(person_user_id(&c), None, "no principal");
        c.principal_kind = Some(PrincipalKind::User);
        c.principal_id = Some("user-1".into());
        assert_eq!(person_user_id(&c), Some("user-1"));
        c.kind = ActorKind::Agent;
        assert_eq!(person_user_id(&c), None, "an agent with a user principal is not a person");
        c.kind = ActorKind::Human;
        c.principal_kind = Some(PrincipalKind::Agent);
        assert_eq!(person_user_id(&c), None);
    }

    #[test]
    fn anonymous_matches_only_anonymous_actor_kind() {
        assert!(anonymous(&Caller::local("local", Transport::Stdio)));
        assert!(anonymous(&Caller::local("local", Transport::Cli)));
        for kind in [ActorKind::Agent, ActorKind::Human, ActorKind::System, ActorKind::Person] {
            assert!(!anonymous(&caller("x", kind, Profile::Developer)), "{kind:?}");
        }
    }

    /// #3102: `require_same_org` is organization equality now (equal
    /// organizations other than `default` pass, a cross-organization check
    /// stays `org_mismatch`), and the four hub `Authority` variants keep
    /// their own `default`-only guard: no caller in another organization
    /// holds any of them there or over a `default` row, and a `default`
    /// caller does not hold one over another organization's row.
    #[test]
    fn same_org_is_equality_while_hub_authority_stays_default_only() {
        let cfg = cfg();
        let authz = Authz::new(&cfg);
        let b_agent =
            Caller { org_id: "org-b".into(), ..caller("builder-b", ActorKind::Agent, Profile::Developer) };
        let b_human =
            Caller { org_id: "org-b".into(), ..caller("operator", ActorKind::Human, Profile::Operator) };
        let local = caller("builder-1", ActorKind::Agent, Profile::Developer);
        require_same_org(&b_agent, "org-b").unwrap();
        require_same_org(&local, DEFAULT_ORG).unwrap();
        for cross in [
            require_same_org(&b_agent, DEFAULT_ORG),
            require_same_org(&b_agent, "org-c"),
            require_same_org(&local, "org-b"),
        ] {
            assert_eq!(cross.unwrap_err().reason_code(), Some("org_mismatch"));
        }
        for a in [
            Authority::Operator,
            Authority::LifecycleOperator,
            Authority::LocalTrustReader,
            Authority::TransitionalHuman,
        ] {
            for c in [&b_agent, &b_human] {
                for target in ["org-b", DEFAULT_ORG, "org-c"] {
                    assert!(!authz.holds(c, &[a], target), "{a:?} {target} for {}", c.label);
                }
            }
            assert!(!authz.holds(&local, &[a], "org-b"), "{a:?} over org-b by a default caller");
        }
    }
}
