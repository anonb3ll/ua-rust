//! People for the adapters (slice M2 of `docs/identity-migration.md`).
//!
//! Adapters never depend on `ua-org` (its boundary test), so the Control
//! Center sign-in in `ua-server` reaches `ua_org::people` through here. No
//! tool is registered: the bootstrap runs from configuration on the hub host
//! (`ua serve` at start, `ua login-link`), and membership administration is
//! M3.

use ua_core::UaResult;
pub use ua_org::people::{
    BootstrapReport, Membership, SIGN_IN_ROLES, hub_owner_member, is_hub_owner, login_member, named_member,
    session_member, sign_in_memberships,
};

use crate::Hub;

/// Run the once-only bootstrap for the hub's configured `human_identities`
/// (`ua_org::people::bootstrap`) in one write transaction, and log what it
/// did: each label bootstrapped now, and each conflict it would not adopt.
pub fn bootstrap(hub: &Hub) -> UaResult<BootstrapReport> {
    let cfg = hub.cfg().clone();
    let report = hub.db().write(|tx| ua_org::people::bootstrap(tx, &cfg))?;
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
