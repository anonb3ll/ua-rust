//! Organization admission: which calls spend an organization's budget
//! ([`classify`]) and the one controller a serving hub keeps ([`Gate`]).
//! See `docs/organization-limits.md`; the accounting is [`crate::org_limits`]
//! and the settings file [`crate::org_limits_file`].
//!
//! [`crate::Registry`] acquires in one place, inside its admission, so every
//! governed call passes it once. Limits are off unless
//! `organization_limits_file` is set and says so, and always off on a hub
//! that is not the single serving process of its database.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, UaError, UaResult};

use crate::config_revisions;
use crate::families::{continuity, governance, node_queue, observability, routines, skill_sources, tasks};
use crate::org_limits::{Clock, Controller, ORGANIZATION_LIMITS_UNAVAILABLE, Permit, Work};
use crate::org_limits_file::{self as file, Stamp};
use crate::registry::{Registry, ToolCtx};
use crate::routes::{self, Target};

// ---------------------------------------------------------------------------
// The gate.

/// What the settings file asks for, right now.
#[derive(Clone)]
pub(crate) enum Limits {
    /// Not configured or not enabled: no permit is taken.
    Off,
    /// Configured, and there are no valid settings to enforce.
    Faulted,
    /// Enforced by this controller.
    On(Controller),
}

/// The limits of one serving hub.
pub(crate) struct Gate {
    path: PathBuf,
    /// Why this process cannot prove it is the only one serving the
    /// database. Separate counters would multiply an organization's budget.
    unproven: Option<String>,
    state: Mutex<State>,
}

struct State {
    /// The file version last read. `None` reads it again.
    stamp: Option<Stamp>,
    /// What the last valid file asked for; [`Limits::Faulted`] until one has
    /// loaded, and while this process may not enforce one.
    limits: Limits,
    /// Why the current file is not in force.
    fault: Option<String>,
    /// Kept while limits are switched off, so calls still running count when
    /// they come back.
    controller: Option<Controller>,
    clock: Option<Arc<dyn Clock>>,
}

impl Gate {
    pub(crate) fn new(path: PathBuf, unproven: Option<String>) -> Self {
        let state =
            State { stamp: None, limits: Limits::Faulted, fault: None, controller: None, clock: None };
        Self { path, unproven, state: Mutex::new(state) }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Build the controller on `clock` instead of the system's (tests).
    pub(crate) fn set_clock(&self, clock: Arc<dyn Clock>) {
        self.lock().clock = Some(clock);
    }

    /// The limits in force. Reads the file only when its modification time
    /// or size changed, and not while holding the lock: a slower reader may
    /// apply an older version, whose stamp makes the next call read again.
    pub(crate) fn limits(&self) -> Limits {
        #[cfg(test)]
        looked::STATE.with(|n| n.set(n.get() + 1));
        let stamp = file::stamp(&self.path);
        if let Ok(now) = &stamp {
            let state = self.lock();
            if state.stamp.as_ref() == Some(now) {
                return state.limits.clone();
            }
        }
        // An unreadable file is tried again on the next call.
        let (stamp, settings) = match stamp.and_then(|s| Ok((s, file::read(&self.path)?))) {
            Ok((s, text)) => (Some(s), file::parse(&text)),
            Err(e) => (None, Err(e)),
        };
        let mut state = self.lock();
        state.stamp = stamp;
        // A file that is not valid leaves the last valid state as it was,
        // whether that was limits or none.
        let fault = match (settings, &self.unproven) {
            (Ok(None), _) => {
                state.limits = Limits::Off;
                None
            }
            (Ok(Some(_)), Some(why)) => {
                state.limits = Limits::Faulted;
                Some(why.clone())
            }
            (Ok(Some(settings)), None) => match state.apply(settings) {
                Ok(controller) => {
                    state.limits = Limits::On(controller);
                    None
                }
                Err(e) => Some(e.to_string()),
            },
            (Err(e), _) => Some(e),
        };
        if let Some(e) = fault.as_ref().filter(|_| fault != state.fault) {
            tracing::error!(path = %self.path.display(), error = %e, "organization limits are not in force as configured");
        }
        state.fault = fault;
        state.limits.clone()
    }

    /// Why the file is not in force, if it is not.
    pub(crate) fn fault(&self) -> Option<String> {
        self.limits();
        self.lock().fault.clone()
    }
}

impl State {
    fn apply(&mut self, settings: crate::org_limits::Settings) -> UaResult<Controller> {
        if let Some(c) = &self.controller {
            c.reload(settings)?;
            return Ok(c.clone());
        }
        let c = match &self.clock {
            Some(clock) => Controller::with_clock(settings, clock.clone())?,
            None => Controller::new(settings)?,
        };
        self.controller = Some(c.clone());
        Ok(c)
    }
}

/// Take what `work` costs under `limits`, or reuse a covering permit already
/// in scope. `Ok(None)` when limits are off or the hub itself is the caller.
/// `operation` is for the permit's `Debug` output.
pub(crate) fn acquire(
    limits: &Limits,
    caller: &Caller,
    operation: &str,
    work: Work,
) -> UaResult<Option<Arc<Permit>>> {
    let controller = match limits {
        _ if hub_internal(caller) => return Ok(None),
        Limits::Off => return Ok(None),
        Limits::Faulted => return Err(unavailable()),
        Limits::On(c) => c,
    };
    if let Some(held) = held_permit().filter(|p| p.covers(controller, caller, work)) {
        return Ok(Some(held));
    }
    match controller.try_acquire(caller, operation, work) {
        Ok(permit) => Ok(Some(Arc::new(permit))),
        Err(refusal) => Err(refusal.to_error()),
    }
}

/// The refusal while [`Limits::Faulted`]. The reason is the operator's to
/// read ([`crate::Hub::org_limits_fault`]), not a tenant's.
fn unavailable() -> UaError {
    UaError::denied(
        ORGANIZATION_LIMITS_UNAVAILABLE,
        "organization limits are configured but cannot be enforced; the hub operator must fix them",
    )
}

/// The hub acting on its own behalf (`Caller::system_for`): its jobs are not
/// an organization's requests. No credential resolves to this caller.
pub(crate) fn hub_internal(caller: &Caller) -> bool {
    caller.kind == ActorKind::System && caller.transport == Transport::Internal
}

/// Give back the slot of the running call of `operation` before it waits. What
/// it does afterwards needs a permit of its own ([`acquire`]). The permit of a
/// larger request that `operation` is only a part of stays with that request.
pub(crate) fn release(operation: &str) {
    if let Some(permit) = held_permit().filter(|p| p.is_for(operation)) {
        permit.release();
    }
}

/// The permit scoped over the current task, if any.
fn held_permit() -> Option<Arc<Permit>> {
    ua_store::hold::current()?.downcast::<Permit>().ok()
}

// ---------------------------------------------------------------------------
// Classification.

/// What one call spends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// Viewing and resolving approvals, revoking, stopping and recovering:
    /// never waits for the organization's budget.
    Control,
    /// Spends a request, and a write for [`Work::Write`].
    Charged(Work),
}

/// An operation with a class of its own: a tool, or the `tool:action` key of
/// an action with no tool.
struct Listed {
    operation: &'static str,
    /// Whether these arguments earn the class. They have passed the
    /// definition of the tool that takes them by then; an own action's
    /// `params` are checked here, against the type its handler reads.
    accepts: fn(&Value) -> bool,
}

/// Every exempt control. An operation is matched whole, after
/// [`routes::route`] has resolved it.
const CONTROLS: &[Listed] = &[
    tool("approval_pending"),
    tool("approval_resolve"),
    tool("approval_pass_revoke"),
    tool("policy_authorization_revoke"),
    tool("agent_token_revoke"),
    tool("delegate_cancel"),
    tool("dispatch_cancel"),
    tool("dispatch_retry_cancellation"),
    tool("dispatch_confirm_cancellation"),
    tool("org_member_remove"),
    tool("user_suspend"),
    tool("org_suspend"),
    tool("org_reactivate"),
    tool("org_approver_recover"),
    // `refresh: true` adds the checks that read the whole ledger and file.
    own("system_doctor", observability::is_plain_doctor),
    tool("autonomous_cycle_kill"),
    tool("mcp_server_revoke"),
    tool("budget_override_revoke"),
    tool("provider_account_disable"),
    // `paused: false` starts the routine again.
    own("routine_pause", routines::pauses),
    own("oauth_device_manage:revoke", |a| given(a, "session_id") != given(a, "identity")),
    own("dispatch_kill_switch:halt", |a| given(a, "reason")),
    tool("dispatch_kill_switch:status"),
    // How a hub that requires a captured policy gets one.
    own("config_revision_manage:capture", |a| {
        let kind = a["params"]["kind"].as_str().or(a["kind"].as_str());
        config_revisions::kind_of(kind).is_ok()
    }),
    own("skill_registry:source_revoke", params_are::<skill_sources::SourceRevokeParams>),
    own("coordination_manage:session_credential_revoke", |a| {
        accepts(node_queue::session_credential_revoke, a)
    }),
    own("coordination_manage:handoff_receipt_revoke", |a| accepts(continuity::handoff_receipt_revoke, a)),
    own("coordination_manage:node_item_cancel", |a| accepts(node_queue::node_item_cancel, a)),
    own("coordination_manage:agent_pause", |a| {
        accepts(governance::agent_pause, a) && given(&a["params"], "reason")
    }),
    own("coordination_manage:agent_terminate", |a| {
        accepts(governance::agent_terminate, a) && given(&a["params"], "reason")
    }),
    own("coordination_manage:agent_retire", |a| {
        accepts(governance::agent_retire, a) && given(&a["params"], "reason")
    }),
    own("coordination_manage:work_proposal_starts_stop", |a| {
        accepts(governance::plan_starts::work_proposal_starts_stop, a)
    }),
    // Only the modes that stop work: `resume` and `restore` start it again.
    own("coordination_manage:task_hold", |a| {
        governance::hold_stops_work(&a["params"]) && given(&a["params"], "reason")
    }),
];

/// Own actions of a tool that also writes, whose handler only reads; a test
/// runs each and compares the database. Any own action not listed is a write.
const OWN_READS: &[Listed] = &[
    own("goal_manage:list", params_are::<tasks::goals::ProjectParams>),
    own("goal_manage:tree", params_are::<tasks::goals::ProjectParams>),
    own("goal_manage:get", params_are::<tasks::goals::GoalIdParams>),
    own("task_comment:list", params_are::<tasks::comments::ListParams>),
    own("task_comment:get", params_are::<tasks::comments::GetParams>),
];

/// An operation whose tool definition checks all there is to check.
const fn tool(operation: &'static str) -> Listed {
    Listed { operation, accepts: |_| true }
}

const fn own(operation: &'static str, accepts: fn(&Value) -> bool) -> Listed {
    Listed { operation, accepts }
}

/// Whether the call's `params` are a `T`; absent reads as empty, as every
/// manager does.
fn params_are<T: DeserializeOwned>(args: &Value) -> bool {
    let params = match args.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(p @ Value::Object(_)) => p.clone(),
        Some(_) => return false,
    };
    serde_json::from_value::<T>(params).is_ok()
}

/// Whether the call's `params` are arguments of `handler`.
fn accepts<T: DeserializeOwned, Fut>(_handler: fn(ToolCtx, T) -> Fut, args: &Value) -> bool {
    params_are::<T>(args)
}

/// Whether `args` carry some text under `key`.
fn given(args: &Value, key: &str) -> bool {
    args[key].as_str().is_some_and(|s| !s.trim().is_empty())
}

/// More hops than any chain of doors has; a longer one is a loop.
const MAX_HOPS: usize = 4;

/// The final operation, its arguments and whether they pass through
/// `Registry::call`. `None` for a route the table refuses.
fn resolve(name: &str, args: &Value) -> Option<(String, Value, bool)> {
    let (mut name, mut args) = (name.to_string(), args.clone());
    let mut via_registry = true;
    for _ in 0..MAX_HOPS {
        let Some(route) = routes::route(&name, &args).ok()? else {
            return Some((name, args, via_registry));
        };
        via_registry = matches!(route.target, Target::Nested(_));
        match route.target {
            Target::Standalone(t) | Target::Nested(t) => (name, args) = (t.to_string(), route.args),
            Target::Own => return Some((routes::own_key(route.manager, route.action), route.args, false)),
            Target::Refused => return None,
        }
    }
    None
}

/// What a call of `name` spends, and the operation it finally runs. Nothing
/// the caller writes widens it: an unknown tool, an action the routing table
/// refuses and arguments the operation would not accept are all charged as a
/// write.
pub(crate) fn classify(reg: &Registry, name: &str, args: &Value) -> (String, Admission) {
    const WRITE: Admission = Admission::Charged(Work::Write);
    #[cfg(test)]
    looked::CLASS.with(|n| n.set(n.get() + 1));
    let Some((operation, mut routed, via_registry)) = resolve(name, args) else {
        return (name.to_string(), WRITE);
    };
    let def = reg.get(&operation);
    // What the tool's own handler sees: no arguments are an empty object,
    // and the per-call output flag every tool takes is not one of its own.
    // The classes below are decided on that, so neither form changes a class.
    if let Some(d) = def {
        if routed.is_null() {
            routed = json!({});
        }
        // Nested calls enter the registry again. Standalone handlers get
        // the raw params and must still reject an unexpected field.
        if via_registry && crate::registry::extract_full_output(d, &mut routed).is_err() {
            return (operation, WRITE);
        }
    }
    let valid = reg.check_tool_args(name, args).is_ok()
        && match def {
            // Checked as the call itself; a routed target checks its own.
            Some(_) if operation == name => true,
            Some(d) => d.check_args(&routed).is_ok(),
            None => operation.contains(':'),
        };
    let listed =
        |table: &[Listed]| table.iter().find(|l| l.operation == operation).map(|l| (l.accepts)(&routed));
    let admission = if !valid {
        WRITE
    } else if listed(CONTROLS) == Some(true) {
        Admission::Control
    } else {
        // Also a control these arguments do not earn: it is an ordinary call
        // then, a write unless its definition says that it only reads.
        let read = match def {
            Some(d) => d.read_only && !d.has_side_effects(&routed),
            None => listed(OWN_READS) == Some(true),
        };
        if read { Admission::Charged(Work::Read) } else { WRITE }
    };
    (operation, admission)
}

/// How often this thread read the limits' state, which is a file system call,
/// and classified a call.
#[cfg(test)]
mod looked {
    use std::cell::Cell;

    thread_local! {
        pub(super) static STATE: Cell<u32> = const { Cell::new(0) };
        pub(super) static CLASS: Cell<u32> = const { Cell::new(0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(name: &str, args: Value) -> Admission {
        classify(crate::builtin_registry_shared(), name, &args).1
    }

    const READ: Admission = Admission::Charged(Work::Read);
    const WRITE: Admission = Admission::Charged(Work::Write);

    fn coordinate(action: &str, params: Value) -> Admission {
        of("coordination_manage", json!({ "action": action, "params": params }))
    }

    /// A renamed tool or action must not silently lose (or keep) its entry.
    #[test]
    fn every_listed_operation_exists_today() {
        let reg = crate::builtin_registry_shared();
        for operation in CONTROLS.iter().chain(OWN_READS).map(|l| l.operation) {
            match operation.split_once(':') {
                None => assert!(reg.get(operation).is_some(), "{operation} is not a registered tool"),
                Some((manager, action)) => {
                    assert!(reg.get(manager).is_some(), "{manager} is not a registered tool");
                    let found = routes::manager(manager).and_then(|m| m.resolve(action));
                    assert_eq!(found, Some((action, Target::Own)), "{operation}");
                }
            }
        }
        let mut names: Vec<_> = CONTROLS.iter().map(|c| c.operation).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), CONTROLS.len(), "an operation is listed twice");
        // Every tool that is a control on its own is a real tool name, not a
        // second door the router would resolve to something else.
        for c in CONTROLS.iter().filter(|c| !c.operation.contains(':')) {
            assert!(routes::route(c.operation, &json!({})).unwrap().is_none(), "{}", c.operation);
        }
    }

    #[test]
    fn reads_and_writes() {
        assert_eq!(of("task_list", json!({})), READ);
        assert_eq!(of("task_list", json!({ "full_output": true })), READ);
        assert_eq!(of("profile_status", json!({})), READ);
        // Read-only by declaration, but every search records what it served.
        assert_eq!(of("memory_search", json!({ "query": "x" })), WRITE);
        assert_eq!(of("task_add", json!({ "title": "x" })), WRITE);
        // A routed action is what it runs, not what its manager is.
        assert_eq!(of("plan_manage", json!({ "action": "list" })), READ);
        assert_eq!(of("plan_manage", json!({ "action": "delete", "params": { "plan_id": 1 } })), WRITE);
        assert_eq!(of("goal_manage", json!({ "action": "list" })), READ);
        assert_eq!(of("goal_manage", json!({ "action": "add", "params": { "title": "x" } })), WRITE);
        assert_eq!(of("task_comment", json!({ "action": "list", "params": { "task_id": 1 } })), READ);
        assert_eq!(of("node_claim", json!({ "node": "builder-1", "wait_s": 5 })), WRITE);
        // A door to a door: `handoff` runs `delegate`.
        let handoff = json!({ "action": "handoff" });
        let (operation, _) = classify(crate::builtin_registry_shared(), "coordination_manage", &handoff);
        assert_eq!(operation, "delegate");
        assert_eq!(coordinate("handoff", json!({ "to_agent": "builder-1", "title": "x" })), WRITE);
    }

    #[test]
    fn only_nested_calls_take_the_output_flag_in_params() {
        let mut args = json!({ "action": "compare", "params": { "left": {}, "right": {} } });
        assert_eq!(of("export_data", args.clone()), READ);
        for flag in [json!(true), json!(false), Value::Null] {
            args["params"]["full_output"] = flag;
            assert_eq!(of("export_data", args.clone()), READ);
        }
        args["params"]["full_output"] = json!("yes");
        assert_eq!(of("export_data", args), WRITE);

        // A standalone handler receives params directly, including unknown fields.
        assert_eq!(of("plan_manage", json!({ "action": "list", "params": { "full_output": true } })), WRITE);
    }

    #[test]
    fn controls_are_exempt_through_every_door() {
        assert_eq!(of("approval_pending", json!({})), Admission::Control);
        assert_eq!(of("system_doctor", json!({})), Admission::Control);
        assert_eq!(of("system_doctor", json!({ "refresh": false })), Admission::Control);
        // As both doors send a call with no arguments, and with the output flag.
        assert_eq!(of("system_doctor", Value::Null), Admission::Control);
        assert_eq!(of("system_doctor", json!({ "full_output": true })), Admission::Control);
        assert_eq!(of("approval_pending", Value::Null), Admission::Control);
        assert_eq!(of("system_doctor", json!({ "full_output": true, "refresh": true })), READ);
        assert_eq!(of("system_doctor", json!({ "full_output": "yes" })), WRITE);
        // The deep checks are an ordinary read; arguments the tool would
        // refuse are neither.
        assert_eq!(of("system_doctor", json!({ "refresh": true })), Admission::Charged(Work::Read));
        assert_eq!(of("system_doctor", json!({ "refresh": "yes" })), Admission::Charged(Work::Write));
        assert_eq!(
            of("system_doctor", json!({ "refresh": false, "exempt": true })),
            Admission::Charged(Work::Write)
        );
        assert_eq!(of("delegate_cancel", json!({ "id": 1 })), Admission::Control);
        let routed = json!({ "action": "cancel", "params": { "id": 1 } });
        assert_eq!(of("delegation_manage", routed), Admission::Control);
        let kill = json!({ "cycle_id": "c", "agent": "operator", "reason": "x" });
        assert_eq!(
            of("autonomous_cycle_manage", json!({ "action": "kill", "params": kill })),
            Admission::Control
        );
        assert_eq!(coordinate("node_item_cancel", json!({ "item_id": "x" })), Admission::Control);
        for (mode, want) in [
            (json!(null), Admission::Control),
            (json!(" Pause "), Admission::Control),
            (json!("cancel"), Admission::Control),
            (json!("resume"), WRITE),
            (json!("restore"), WRITE),
            (json!("pause!"), WRITE),
            (json!(""), WRITE),
            (json!(["pause"]), WRITE),
        ] {
            let params = json!({ "root_task_id": 1, "reason": "x", "mode": mode });
            assert_eq!(coordinate("task_hold", params.clone()), want, "{params}");
        }
        let absent = json!({ "root_task_id": 1, "reason": "x" });
        assert_eq!(coordinate("task_hold", absent), Admission::Control, "pause is the default mode");
    }

    /// Undoing a stop, and removals that are ordinary administration.
    #[test]
    fn neighbours_of_a_control_are_charged() {
        for (name, args) in [
            ("dispatch_kill_switch", json!({ "action": "clear", "reason": "x" })),
            ("routine_pause", json!({ "routine_id": 1, "paused": false })),
            ("config_revision_manage", json!({ "action": "commit", "document": {} })),
            ("config_revision_manage", json!({})),
            ("skill_registry", json!({ "action": "source_add", "params": {} })),
            ("oauth_device_manage", json!({ "action": "list" })),
            ("autonomous_cycle_manage", json!({ "action": "transition", "params": {} })),
            ("relay_manage", json!({ "action": "cancel", "params": { "id": 1 } })),
            ("deliverable_release_cancel", json!({ "approval_id": 1 })),
            ("managed_secret_delete", json!({ "name": "x" })),
            ("coordination_manage", json!({ "action": "node_retire", "params": { "node": "node-1" } })),
            ("coordination_manage", json!({ "action": "agent_resume", "params": { "agent": "builder-1" } })),
            ("agent_token_rotate", json!({ "agent_label": "builder-1", "new_value": "x" })),
            ("user_reactivate", json!({ "user_id": "x" })),
        ] {
            assert_eq!(of(name, args.clone()), WRITE, "{name} {args}");
        }
    }

    #[test]
    fn nothing_malformed_is_exempt() {
        for (name, args) in [
            ("no_such_tool", json!({})),
            ("approval_resolve", json!({})),
            ("approval_pending", json!({ "priority": "control" })),
            ("coordination_manage", json!({})),
            ("coordination_manage", json!({ "action": ["agent_pause"] })),
            ("coordination_manage", json!({ "action": "agent_pause_all" })),
            ("coordination_manage", json!({ "action": "agent_pause", "params": { "agent": 1 } })),
            ("coordination_manage", json!({ "action": "agent_pause", "params": ["builder-1"] })),
            ("coordination_manage", json!({ "action": "task_hold", "params": { "mode": "pause" } })),
            ("coordination_manage", json!({ "action": "agent_pause", "params": {}, "exempt": true })),
            ("delegation_manage", json!({ "action": "cancel" })),
            ("oauth_device_manage", json!({ "action": "revoke_all" })),
            ("dispatch_kill_switch", json!({ "action": "halt", "exempt": true })),
            ("skill_registry", json!({ "action": "source_revoke", "params": {} })),
            ("autonomous_cycle_manage", json!({ "action": "kill" })),
            ("routine_pause", json!({ "routine_id": "1" })),
            // Not a read either: the handler would refuse these.
            ("goal_manage", json!({ "action": "list", "params": { "bogus": 1 } })),
            ("goal_manage", json!({ "action": "get" })),
            ("goal_manage", json!({ "action": "get", "params": [1] })),
            ("task_comment", json!({ "action": "list", "params": { "comment_id": 1 } })),
            ("plan_manage", json!({ "action": "list", "params": { "bogus": 1 } })),
            ("task_list", json!({ "bogus": 1 })),
            // A control without an argument it requires.
            ("dispatch_kill_switch", json!({ "action": "halt" })),
            ("dispatch_kill_switch", json!({ "action": "halt", "reason": " " })),
            ("oauth_device_manage", json!({ "action": "revoke" })),
            ("oauth_device_manage", json!({ "action": "revoke", "session_id": "a", "identity": "b" })),
            ("config_revision_manage", json!({ "action": "capture", "kind": "no_such_kind" })),
            ("dispatch_cancel", json!({})),
            ("coordination_manage", json!({ "action": "agent_pause", "params": { "agent": "builder-1" } })),
            ("coordination_manage", json!({ "action": "agent_pause", "params": ["builder-1", "x"] })),
            ("coordination_manage", json!({ "action": "task_hold", "params": { "root_task_id": 1 } })),
            ("observability_manage", json!({ "action": "budget_status" })),
        ] {
            assert_eq!(of(name, args.clone()), WRITE, "{name} {args}");
        }
    }

    /// A call of a listed operation that its handler would accept.
    fn sample(operation: &str) -> (&str, Value) {
        let own = |params: Value| {
            let (manager, action) = operation.split_once(':').expect("an own action");
            (manager, json!({ "action": action, "params": params }))
        };
        let agent = || json!({ "agent": "builder-1", "reason": "x" });
        match operation {
            "approval_pending" | "system_doctor" => (operation, json!({})),
            "approval_resolve" => (operation, json!({ "id": 9, "decision": "deny", "reason": "x" })),
            "approval_pass_revoke" => (operation, json!({ "pass_id": 9 })),
            "agent_token_revoke" => (operation, json!({ "token_id": 9 })),
            "policy_authorization_revoke" | "delegate_cancel" => (operation, json!({ "id": 9 })),
            "dispatch_cancel" | "dispatch_retry_cancellation" | "dispatch_confirm_cancellation" => {
                (operation, json!({ "run_id": "run-9" }))
            }
            "org_member_remove" | "user_suspend" => (operation, json!({ "user_id": "user-9" })),
            "org_suspend" | "org_reactivate" | "org_approver_recover" => {
                (operation, json!({ "org_id": "org-b" }))
            }
            "autonomous_cycle_kill" => {
                (operation, json!({ "cycle_id": "cycle-9", "agent": "operator", "reason": "x" }))
            }
            "mcp_server_revoke" => (operation, json!({ "name": "server-9" })),
            "budget_override_revoke" => (operation, json!({ "override_id": "override-9" })),
            "provider_account_disable" => (operation, json!({ "label": "account-9" })),
            "routine_pause" => (operation, json!({ "routine_id": 9 })),
            "oauth_device_manage:revoke" => {
                ("oauth_device_manage", json!({ "action": "revoke", "session_id": "device-9" }))
            }
            "dispatch_kill_switch:halt" => {
                ("dispatch_kill_switch", json!({ "action": "halt", "reason": "x" }))
            }
            "dispatch_kill_switch:status" => ("dispatch_kill_switch", json!({ "action": "status" })),
            "config_revision_manage:capture" => ("config_revision_manage", json!({ "action": "capture" })),
            "skill_registry:source_revoke" => own(json!({ "source_id": "source-9" })),
            "coordination_manage:session_credential_revoke" | "coordination_manage:node_item_cancel" => {
                own(json!({ "item_id": "nd-0000000000000009" }))
            }
            "coordination_manage:handoff_receipt_revoke" => own(json!({ "grant_id": "grant-9" })),
            "coordination_manage:work_proposal_starts_stop" => own(json!({ "proposal_id": "proposal-9" })),
            "coordination_manage:agent_pause"
            | "coordination_manage:agent_terminate"
            | "coordination_manage:agent_retire" => own(agent()),
            "coordination_manage:task_hold" => own(json!({ "root_task_id": 9, "reason": "x" })),
            "goal_manage:list" | "goal_manage:tree" => own(json!({})),
            "goal_manage:get" => own(json!({ "goal_id": 1 })),
            "task_comment:list" => own(json!({ "task_id": 1 })),
            "task_comment:get" => own(json!({ "comment_id": 1 })),
            other => panic!("add a sample call of {other}"),
        }
    }

    /// Stopped, so no budget ever accrues but what a test adds.
    #[derive(Default)]
    struct Stopped(std::sync::atomic::AtomicU64);

    impl Clock for Stopped {
        fn now(&self) -> std::time::Duration {
            std::time::Duration::from_secs(self.0.load(std::sync::atomic::Ordering::SeqCst))
        }
    }

    fn operator() -> Caller {
        Caller {
            kind: ActorKind::Human,
            enforce_profile: false,
            ..Caller::local("operator", Transport::Http)
        }
    }

    fn hub(dir: &std::path::Path, limits: Option<&str>) -> crate::Hub {
        let mut cfg = ua_core::Config::for_home(dir);
        cfg.human_identities = vec!["operator".into()];
        if let Some(text) = limits {
            let path = dir.join("limits.yaml");
            std::fs::write(&path, text).unwrap();
            cfg.organization_limits_file = Some(path);
        }
        crate::Hub::in_memory(cfg).unwrap()
    }

    #[tokio::test]
    async fn every_control_runs_with_no_token_and_no_slot() {
        let dir = tempfile::tempdir().unwrap();
        let hub = hub(
            dir.path(),
            Some(
                "enabled: true\nceiling: {requests_per_second: 1, request_burst: 1, writes_per_second: 1, \
                 write_burst: 1, in_flight: 1, writes_in_flight: 1}\n",
            ),
        );
        let clock = Arc::new(Stopped::default());
        hub.set_org_limits_clock(clock.clone());
        assert_eq!(hub.org_limits_fault(), None);
        let (reg, me) = (crate::builtin_registry_shared(), operator());
        clock.0.store(1, std::sync::atomic::Ordering::SeqCst);
        let _slot = acquire(&hub.org_limits(), &me, "held", Work::Write).unwrap().unwrap();
        let limited = reg.call(&hub, &me, "task_list", json!({})).await.unwrap_err();
        assert_eq!(limited.reason_code(), Some(crate::org_limits::ORGANIZATION_LIMITED));
        let used = hub.org_limits_usage(&me).unwrap();

        for control in CONTROLS {
            let (name, args) = sample(control.operation);
            assert_eq!(of(name, args.clone()), Admission::Control, "{name} {args}");
            // Most name a record that does not exist: what matters is that
            // the handler, not the budget, says so.
            if let Err(e) = reg.call(&hub, &me, name, args.clone()).await {
                let code = e.reason_code();
                assert_ne!(code, Some(crate::org_limits::ORGANIZATION_LIMITED), "{name} {args}");
                assert_ne!(code, Some(ORGANIZATION_LIMITS_UNAVAILABLE), "{name} {args}");
                assert_ne!(code, Some("profile_denied"), "{name} {args}");
            }
        }
        assert_eq!(hub.org_limits_usage(&me).unwrap(), used, "a control was charged or refused");
    }

    #[tokio::test]
    async fn one_acquisition_reads_the_state_and_classifies_once() {
        use crate::Spend;
        let dir = tempfile::tempdir().unwrap();
        let hub = hub(
            dir.path(),
            Some(
                "enabled: true\nceiling: {requests_per_second: 9, request_burst: 9, writes_per_second: 9, \
                 write_burst: 9, in_flight: 9, writes_in_flight: 9}\n",
            ),
        );
        let clock = Arc::new(Stopped::default());
        hub.set_org_limits_clock(clock.clone());
        assert_eq!(hub.org_limits_fault(), None);
        clock.0.store(1, std::sync::atomic::Ordering::SeqCst);
        let (reg, me, args) = (crate::builtin_registry_shared(), operator(), json!({}));
        let looks = || (looked::STATE.with(|n| n.replace(0)), looked::CLASS.with(|n| n.replace(0)));
        looks();
        let call = Spend::Call { name: "task_list", args: &args };
        assert!(reg.org_permit(&hub, &me, call).await.unwrap().is_some());
        assert_eq!(looks(), (1, 1), "for one call");
        let work = Spend::Work { operation: "held", work: Work::Read };
        assert!(reg.org_permit(&hub, &me, work).await.unwrap().is_some());
        assert_eq!(looks(), (1, 0), "for one request");
        reg.call(&hub, &me, "task_list", args.clone()).await.unwrap();
        assert_eq!(looks(), (1, 1), "in the call itself");
    }

    /// Every row of every table except the record of the call itself.
    fn database(hub: &crate::Hub) -> Vec<String> {
        hub.db()
            .read(|c| {
                let tables: Vec<String> = c
                    .prepare(
                        "SELECT name FROM sqlite_master WHERE type = 'table' \
                         AND name NOT IN ('tool_calls', 'sqlite_sequence') ORDER BY name",
                    )?
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                let mut out = Vec::new();
                for table in tables {
                    let mut stmt = c.prepare(&format!("SELECT * FROM \"{table}\""))?;
                    let columns = stmt.column_count();
                    let mut rows = stmt.query([])?;
                    while let Some(row) = rows.next()? {
                        let values: Vec<_> =
                            (0..columns).map(|i| row.get_ref(i)).collect::<Result<_, _>>()?;
                        out.push(format!("{table}: {values:?}"));
                    }
                }
                Ok(out)
            })
            .unwrap()
    }

    #[tokio::test]
    async fn every_listed_read_leaves_the_database_alone() {
        let dir = tempfile::tempdir().unwrap();
        let hub = hub(dir.path(), None);
        let (reg, me) = (crate::builtin_registry_shared(), operator());
        for (tool, args) in [
            ("task_add", json!({ "title": "x" })),
            ("goal_manage", json!({ "action": "add", "params": { "title": "x" } })),
            ("task_comment", json!({ "action": "append", "params": { "task_id": 1, "body": "x" } })),
        ] {
            reg.call(&hub, &me, tool, args).await.unwrap();
        }
        let before = database(&hub);
        assert!(before.iter().any(|r| r.starts_with("event_log: ")), "the ledger is compared too");
        for operation in OWN_READS.iter().map(|l| l.operation) {
            let (name, args) = sample(operation);
            assert_eq!(of(name, args.clone()), READ, "{operation}");
            reg.call(&hub, &me, name, args).await.unwrap_or_else(|e| panic!("{operation}: {e:?}"));
            assert_eq!(database(&hub), before, "{operation} wrote something");
        }
    }

    #[test]
    fn only_the_hub_itself_is_internal() {
        assert!(hub_internal(&Caller::system_for("org-a")));
        for transport in [Transport::Http, Transport::Mcp, Transport::Stdio] {
            assert!(!hub_internal(&Caller { transport, ..Caller::system_for("org-a") }));
        }
        assert!(!hub_internal(&Caller::local("system", Transport::Internal)));
    }
}
