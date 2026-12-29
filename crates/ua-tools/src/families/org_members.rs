//! Membership administration tools (slice M3 of `docs/identity-migration.md`).
//! Argument structs and the call into `ua_org::members`, which holds every
//! rule (who may, two-person, the last owner, hub owners' memberships).
//!
//! Tools: `org_member_list`, `org_member_add`, `org_member_remove`,
//! `org_member_rename`, `org_member_set_role`, `user_suspend`,
//! `user_reactivate`, `org_create`; and (slice M7) `org_suspend`,
//! `org_reactivate`.
//!
//! A membership's organization is the caller's, never an argument, except
//! `org_member_set_role`'s `org_id`: a hub owner granting `org_owner` in an
//! organization left with no active owner (the owner repair). A membership is
//! named by its user id, never by its name, so a rename cannot redirect a
//! change. `org_suspend` and `org_reactivate`, hub owner only, name an
//! organization. Each write is one transaction with one ledger event
//! (`agent.org.membership`, `agent.user.status`, `agent.org.created` or
//! `agent.org.status`).

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::UaResult;
use ua_org::members::{self, AddMember, CreateOrg, RecoverOrgApprovers};

use crate::registry::{Registry, ToolCtx, tool};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct AddArgs {
    /// The person's name in this organization: a letter, then letters,
    /// digits, '_' or '-'. Unique in the organization, case-insensitively.
    name: String,
    /// `org_owner`, `org_admin`, `team_lead`, `member` or `auditor`.
    role: String,
    /// An existing user to add. Omit to create a new user.
    user_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct UserArgs {
    /// The user whose membership (or user row) changes.
    user_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RenameArgs {
    /// The user whose membership is renamed.
    user_id: String,
    /// The new name in this organization.
    name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RoleArgs {
    /// The user whose membership's role changes.
    user_id: String,
    /// `org_owner`, `org_admin`, `team_lead`, `member` or `auditor`.
    role: String,
    /// Hub owner only: another organization, to grant `org_owner` to a user
    /// who already holds a membership there (the owner repair). Omit for the
    /// caller's organization.
    org_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CreateArgs {
    /// Lowercase words and digits joined by '-'. Unique on the hub.
    slug: String,
    /// Display name. Not an authority.
    display_name: String,
    /// The existing, active user who becomes the first org_owner.
    owner_user_id: String,
    /// That person's name in the new organization.
    owner_name: String,
    /// Profiles sessions of the organization may hold. Omit for the default.
    allowed_profiles: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct OrgStatusArgs {
    /// The organization's id (not its slug). Never `default`.
    org_id: String,
    /// Why, recorded on the ledger event. At most 500 characters.
    reason: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RecoverApproversArgs {
    /// Target non-default organization id (never `default`).
    org_id: String,
    /// Resulting `allowed_profiles` (strictly additive: must include every
    /// currently allowed profile).
    allowed_profiles: Option<Vec<String>>,
    /// Resulting `approval_roles` (strictly additive: must include every
    /// currently configured approval role).
    approval_roles: Option<Vec<String>>,
}

async fn list(ctx: ToolCtx, _: ListArgs) -> UaResult<Value> {
    let caller = ctx.caller.clone();
    let rows = ctx.hub.db().read_async(move |c| members::list(c, &caller)).await?;
    Ok(json!({ "org_id": ctx.caller.org_id, "members": rows }))
}

async fn add(ctx: ToolCtx, a: AddArgs) -> UaResult<Value> {
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let input = AddMember { name: a.name, role: a.role, user_id: a.user_id };
    ctx.hub.db().write_async(move |tx| members::add(tx, hub.cfg(), &caller, input)).await
}

async fn remove(ctx: ToolCtx, a: UserArgs) -> UaResult<Value> {
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    ctx.hub.db().write_async(move |tx| members::remove(tx, hub.cfg(), &caller, &a.user_id)).await
}

async fn rename(ctx: ToolCtx, a: RenameArgs) -> UaResult<Value> {
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    ctx.hub.db().write_async(move |tx| members::rename(tx, hub.cfg(), &caller, &a.user_id, &a.name)).await
}

async fn set_role(ctx: ToolCtx, a: RoleArgs) -> UaResult<Value> {
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    ctx.hub
        .db()
        .write_async(move |tx| {
            members::set_role(tx, hub.cfg(), &caller, &a.user_id, &a.role, a.org_id.as_deref())
        })
        .await
}

async fn suspend(ctx: ToolCtx, a: UserArgs) -> UaResult<Value> {
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    ctx.hub.db().write_async(move |tx| members::suspend_user(tx, hub.cfg(), &caller, &a.user_id)).await
}

async fn reactivate(ctx: ToolCtx, a: UserArgs) -> UaResult<Value> {
    let caller = ctx.caller.clone();
    ctx.hub.db().write_async(move |tx| members::reactivate_user(tx, &caller, &a.user_id)).await
}

async fn create(ctx: ToolCtx, a: CreateArgs) -> UaResult<Value> {
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let input = CreateOrg {
        slug: a.slug,
        display_name: a.display_name,
        owner_user_id: a.owner_user_id,
        owner_name: a.owner_name,
        allowed_profiles: a.allowed_profiles,
    };
    ctx.hub.db().write_async(move |tx| members::create_org(tx, hub.profile_catalog(), &caller, input)).await
}

/// The prefix of the failure reason a suspension stops a run with.
pub(crate) const SUSPENDED_RUN_REASON: &str = "organization_suspended";

async fn org_suspend(ctx: ToolCtx, a: OrgStatusArgs) -> UaResult<Value> {
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let reason = a.reason.clone();
    let mut event = ctx
        .hub
        .db()
        .write_async(move |tx| members::suspend_org(tx, hub.cfg(), &caller, &a.org_id, a.reason))
        .await?;
    // A run already executing keeps calling the hub and is refused on every
    // call; stopping it here ends it terminal (`cancelled`, never retried)
    // rather than letting it spend its lease. Only after the commit: a cancel
    // stops a process, which a transaction cannot. On every call, a repeat
    // included: the stop is idempotent (it selects live runs only), and
    // `dispatch_cancel` refuses inside a suspended organization, so a repeat
    // suspension is how a run that survived the first stop (a failed read, a
    // run that went live in the window) is ended. A failure here never fails
    // the call: the suspension has committed, so it is reported as
    // `runs_stopped_error` beside the committed event.
    if let Some(org) = event["org_id"].as_str().map(str::to_string) {
        let why = match reason.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
            Some(r) => format!("{SUSPENDED_RUN_REASON}: {r}"),
            None => SUSPENDED_RUN_REASON.to_string(),
        };
        match crate::families::dispatch::stop_runs_of_suspended_org(&ctx.hub, &org, &ctx.caller.label, &why)
            .await
        {
            Ok(stopped) => event["runs_stopped"] = json!(stopped),
            Err(e) => {
                event["runs_stopped"] = json!([]);
                event["runs_stopped_error"] = json!(e.to_string());
            }
        }
    }
    Ok(event)
}

async fn org_reactivate(ctx: ToolCtx, a: OrgStatusArgs) -> UaResult<Value> {
    let caller = ctx.caller.clone();
    ctx.hub.db().write_async(move |tx| members::reactivate_org(tx, &caller, &a.org_id, a.reason)).await
}

async fn org_approver_recover(ctx: ToolCtx, a: RecoverApproversArgs) -> UaResult<Value> {
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let hub_for_cache = ctx.hub.clone();
    let org_for_cache = a.org_id.trim().to_string();
    let input = RecoverOrgApprovers {
        org_id: a.org_id,
        allowed_profiles: a.allowed_profiles,
        approval_roles: a.approval_roles,
    };
    let (reply, allowed_changed) = ctx
        .hub
        .db()
        .write_async(move |tx| members::recover_org_approvers(tx, hub.profile_catalog(), &caller, input))
        .await?;
    if allowed_changed {
        hub_for_cache.invalidate_org_profile_cache(&org_for_cache);
    }
    Ok(reply)
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "org_member_list",
            "List the memberships of the caller's organization: user id, name, role, user status, who added \
             it and when. Any person of the organization reads it, whatever the role (member and auditor \
             included), and a hub owner; agents are refused.",
            list,
        )
        .family("org")
        .read_only(),
    );
    r.add(
        tool(
            "org_member_add",
            "Add a person to the caller's organization under a name and a role, as a new user or an existing \
             one (user_id). A hub owner, or an org_admin for member and auditor. Granting team_lead, org_admin \
             or org_owner, or adding a user who belongs to another organization or is a hub owner, is \
             two-person and only a hub owner makes it today. Returns the ledger event.",
            add,
        )
        .family("org"),
    );
    r.add(
        tool(
            "org_member_remove",
            "Remove a membership (by user id) from the caller's organization and revoke its sessions there. \
             The last owner cannot be removed; an owner's membership needs an org_owner, a hub owner's a hub \
             owner. Returns the ledger event.",
            remove,
        )
        .family("org"),
    );
    r.add(
        tool(
            "org_member_rename",
            "Rename a membership (by user id) in the caller's organization. Its sessions end on their next \
             request. The name must be free in the organization and not an agent's or a hub owner's bootstrap \
             name. Returns the ledger event.",
            rename,
        )
        .family("org"),
    );
    r.add(
        tool(
            "org_member_set_role",
            "Set the role of a membership (by user id) in the caller's organization. Granting team_lead, \
             org_admin or org_owner is two-person and only a hub owner makes it today; the last owner cannot \
             be demoted. A hub owner may pass org_id to grant org_owner in another organization to an active \
             user who already holds a membership there (repairing an organization left with no owner); \
             nothing else crosses organizations. Returns the ledger event.",
            set_role,
        )
        .family("org"),
    );
    r.add(
        tool(
            "user_suspend",
            "Suspend a user hub-wide (hub owner only) and end every Control Center credential it holds. The \
             last active hub owner cannot be suspended. Reports organizations left without an active owner.",
            suspend,
        )
        .family("org"),
    );
    r.add(
        tool(
            "user_reactivate",
            "Reactivate a suspended user (hub owner only). No credential comes back: the person signs in with \
             a new login link.",
            reactivate,
        )
        .family("org"),
    );
    r.add(
        tool(
            "org_create",
            "Create an organization with an existing user as its first org_owner (hub owner only). Enrolment \
             is closed until #2800: refused enrollment_closed except on a rehearsal store. The creator gets no \
             membership.",
            create,
        )
        .family("org"),
    );
    r.add(
        tool(
            "org_suspend",
            "Suspend an organization (hub owner only, from the default organization; never the default \
             organization itself). Its callers are refused organization_suspended from their next call, \
             except that its owners and auditors make read calls (through tools, not the event stream); \
             scheduled work skips it, and its live dispatch runs are cancelled (runs_stopped, on every call, a repeat \
             included, so a repeat ends a run that survived), terminal and \
             never retried. Sessions and agent tokens are kept, not revoked, so org_reactivate restores them. \
             Returns the ledger event.",
            org_suspend,
        )
        .family("org"),
    );
    r.add(
        tool(
            "org_reactivate",
            "Reactivate a suspended organization (hub owner only). Recovery runs from the default \
             organization: a hub owner whose session is in the suspended organization is refused \
             organization_suspended there, like everyone else in it. Its kept sessions and agent tokens work \
             again from their next call; runs the suspension cancelled stay cancelled. Returns the ledger \
             event.",
            org_reactivate,
        )
        .family("org"),
    );
    r.add(
        tool(
            "org_approver_recover",
            "Hub-owner recovery for another organization locked out of approvals (no active member holding \
             an approval_roles role gets approval_resolve). Strictly additive on allowed_profiles and/or \
             approval_roles, refused not_locked_out while any active approver exists, and refused on the \
             default organization. Records a system agent.org.settings event in the target organization \
             and an IDs-only agent.governance.hub_recovery event in default.",
            org_approver_recover,
        )
        .family("org"),
    );
}
