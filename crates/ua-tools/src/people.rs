//! People for the adapters (slice M2 of `docs/identity-migration.md`).
//!
//! Adapters never depend on `ua-org` (its boundary test), so the Control
//! Center sign-in in `ua-server` reaches `ua_org::people` through here. No
//! tool is registered: the bootstrap runs from configuration on the hub host
//! (`ua serve` at start, `ua login-link`), and membership administration is
//! M3.

use rusqlite::Connection;
use ua_core::UaResult;
pub use ua_org::authz::{
    CallerMembership, OrgRole, agent, anonymous, anonymous_kind, anonymous_multi_org_denial,
    caller_membership, human, membership_gate, person, require_single_org_for_anonymous,
};
pub use ua_org::people::{
    BootstrapReport, Membership, PersonAccess, SIGN_IN_ROLES, SUSPENDED_SIGN_IN_ROLES, hub_owner_label,
    hub_owner_member, is_hub_owner, is_person_label, login_member, membership_generation, named_member,
    person_keeps_configured_profile, reserved_agent_subject, resolve_person_access,
    resolve_person_access_for_member, resolve_person_profile, role_profile_for_org, session_actor_kind,
    session_member, sign_in_memberships,
};

use crate::Hub;

/// Run the once-only bootstrap for the hub's configured `human_identities`
/// (`ua_org::people::bootstrap`) in one write transaction, and log what it
/// did: each label bootstrapped now, and each conflict it would not adopt.
///
/// In the same transaction, each new membership re-owns the default
/// organization's agent notes written under its name to its user
/// (`ua_memory::scope::reown_for_user`, `docs/memory.md` Owners): `ua-org`
/// cannot reach the memory domain, so the step runs here. It moves the
/// owner, never `owner_verified`.
pub fn bootstrap(hub: &Hub) -> UaResult<BootstrapReport> {
    let cfg = hub.cfg().clone();
    let report = hub.db().write(|tx| {
        let report = ua_org::people::bootstrap(tx, &cfg)?;
        for (label, user_id) in &report.created {
            let n = ua_memory::scope::reown_for_user(tx, ua_core::DEFAULT_ORG, user_id)?;
            if n > 0 {
                tracing::info!(identity = %label, %user_id, notes = n, "re-owned memory notes to a bootstrapped person");
            }
        }
        Ok(report)
    })?;
    for (label, user_id) in &report.created {
        tracing::info!(identity = %label, %user_id, "bootstrapped a hub owner in the default organization");
    }
    for label in &report.conflicts {
        tracing::warn!(
            identity = %label,
            "a default-organization membership the bootstrap did not create holds this configured hub-owner \
             name: it is not adopted and is not a hub owner (MISCONFIGURED; resolve it on the hub host)"
        );
    }
    Ok(report)
}

/// Resolve the session profile for a verified person membership in `org_id`
/// (`ua_org::people::resolve_person_profile`), failing narrow to `reviewer` on
/// any read error.
pub fn resolve_person_profile_for(hub: &Hub, org_id: &str, user_id: &str) -> ua_core::Profile {
    hub.db().read(|c| resolve_person_profile(c, org_id, user_id)).unwrap_or(ua_core::Profile::Reviewer)
}

/// A verified Control Center browser session carried into tool execution so
/// credential writes (`agent_token_issue`, `agent_token_rotate`, `agent_token_revoke`)
/// re-check that the session is still live inside the committing write
/// transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiSessionFence {
    pub id_hash: String,
    pub generation: i64,
    pub user_id: String,
    pub org_id: String,
    /// Ephemeral `#3457` non-owner `approval_resolve`-only capability computed
    /// live in `login::live_session` for this verified browser session (zero
    /// extra per-call DB queries; stripped when capturing spawned call scopes).
    pub narrow_approval_resolve: bool,
    /// Ephemeral `#3467` direct-browser capability for one-shot hub-owner
    /// `dispatch_task` self-approval in `default`. Granted only at the cookie
    /// auth boundary (`UiSession::fence`), preserved for direct top-level
    /// (`depth == 0`) calls, and stripped when capturing `SpawnedCallScope` or
    /// entering nested tool calls (`depth > 0`).
    pub direct_owner_dispatch_self_approve: bool,
}

tokio::task_local! {
    static UI_SESSION: UiSessionFence;
}

/// Run `f` with `fence` bound as the request's Control Center session.
pub async fn scope_ui_session<F: std::future::Future>(fence: Option<UiSessionFence>, f: F) -> F::Output {
    match fence {
        Some(s) => UI_SESSION.scope(s, f).await,
        None => f.await,
    }
}

/// The Control Center session fence bound to the running request, if any.
pub fn current_ui_session() -> Option<UiSessionFence> {
    UI_SESSION.try_with(Clone::clone).ok()
}

/// Run `f` with the ephemeral `#3467` direct-browser self-approval capability
/// stripped from any active [`UiSessionFence`].
pub async fn without_direct_owner_dispatch_self_approve<F: std::future::Future>(f: F) -> F::Output {
    match current_ui_session() {
        Some(mut fence) if fence.direct_owner_dispatch_self_approve => {
            fence.direct_owner_dispatch_self_approve = false;
            UI_SESSION.scope(fence, f).await
        }
        _ => f.await,
    }
}

/// Re-check a Control Center session inside a credential-issuing write
/// transaction: the session row must still be live (unrevoked, unexpired), its
/// membership must still hold `fence.generation` and be allowed to sign in, it
/// must still bind to `fence.user_id` and `fence.org_id`, and that user must
/// still be a hub owner. Fails closed with `Unauthenticated` if a concurrent
/// `ua login-revoke`, logout, or membership change invalidated the session
/// after middleware authentication.
pub fn require_live_hub_owner_session(
    c: &Connection,
    cfg: &ua_core::Config,
    fence: &UiSessionFence,
) -> UaResult<()> {
    let Some(row) = ua_store::people::ui_session(c, &fence.id_hash)? else {
        return Err(ua_core::UaError::Unauthenticated(
            "session revoked or expired before credential write".into(),
        ));
    };
    let Some(m) = session_member(c, &row.org_id, &row.label, row.user_id.as_deref(), fence.generation)?
    else {
        return Err(ua_core::UaError::Unauthenticated(
            "session membership changed or ended before credential write".into(),
        ));
    };
    if m.user_id != fence.user_id || m.org_id != fence.org_id || !is_hub_owner(c, cfg, &m.user_id)? {
        return Err(ua_core::UaError::Unauthenticated(
            "session authority changed before credential write".into(),
        ));
    }
    Ok(())
}

/// Re-check a Control Center session inside an org-operator credential write
/// transaction (such as `oauth_device_manage` revoke). In the default
/// organization this enforces [`require_live_hub_owner_session`]; in any other
/// organization it enforces that the session row and membership are still live
/// at `fence.generation` with `org_owner` role.
pub fn require_live_org_operator_session(
    c: &Connection,
    cfg: &ua_core::Config,
    fence: &UiSessionFence,
) -> UaResult<()> {
    if fence.org_id == ua_core::DEFAULT_ORG {
        return require_live_hub_owner_session(c, cfg, fence);
    }
    let Some(row) = ua_store::people::ui_session(c, &fence.id_hash)? else {
        return Err(ua_core::UaError::Unauthenticated(
            "session revoked or expired before credential write".into(),
        ));
    };
    let Some(m) = session_member(c, &row.org_id, &row.label, row.user_id.as_deref(), fence.generation)?
    else {
        return Err(ua_core::UaError::Unauthenticated(
            "session membership changed or ended before credential write".into(),
        ));
    };
    if m.user_id != fence.user_id
        || m.org_id != fence.org_id
        || OrgRole::parse(&m.role) != Some(OrgRole::OrgOwner)
    {
        return Err(ua_core::UaError::Unauthenticated(
            "session authority changed before credential write".into(),
        ));
    }
    Ok(())
}

/// True when `caller` holds operator authority over `org_id` (hub operator in
/// `default`, active `org_owner` in any other organization). Thin adapter over
/// `ua_org::authz::holds_org_operator` so `ua-server` stays decoupled from
/// `ua-org`.
pub fn holds_org_operator(
    c: &Connection,
    cfg: &ua_core::Config,
    caller: &ua_core::Caller,
    org_id: &str,
) -> UaResult<bool> {
    ua_org::authz::holds_org_operator(c, cfg, caller, org_id)
}
