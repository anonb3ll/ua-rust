//! Dispatch kill switch: per-organization and hub-wide emergency stop.
//!
//! - Persisted in SQLite (`dispatch_halts`, schema part `dispatch.v5.kill_switch`),
//!   never a workspace file an agent can modify.
//! - Toggled only by a verified human operator (`Authority::Operator`); agents
//!   and dispatched runs can neither engage nor clear it.
//! - Registered with `.never_gated()` so neither `approval_tools` nor a policy
//!   `require_approval` rule can park an emergency stop behind the approval queue.
//! - Every toggle (`halt` or `clear`) writes `dispatch_halts` and appends
//!   `agent.dispatch.kill_switch` to the ledger in the same write transaction,
//!   recording who acted, why, and whether the switch is per-org or hub-global.
//! - Engaging `halt` immediately terminates every live dispatch run (and open
//!   standalone node work item) in scope with terminal `state = "cancelled"`,
//!   `failure_reason = "dispatch_halted"`, and `failure_class = "halt"`.

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{Caller, Config, UaError, UaResult};
use ua_org::authz::{Authority, Authz};
use ua_store::dispatch_halt::{self, DISPATCH_HALTED, GLOBAL_SCOPE, HALT_FAILURE_CLASS, HaltRow};
use ua_store::{EventInput, WriteTx, ledger};

use super::tools::{halt_run, verified};
use super::{Run, now};
use crate::families::node_queue::{self, require_org};
use crate::registry::{Registry, ToolCtx, tool};

pub const CHANNEL_KILL_SWITCH: &str = "agent.dispatch.kill_switch";
const MAX_REASON_CHARS: usize = 500;

pub(crate) use ua_store::dispatch_halt::{
    DISPATCH_HALTED as REASON_HALTED, HALT_FAILURE_CLASS as CLASS_HALT,
};

/// Return `Err(dispatch_halted)` if either the hub-wide global kill switch or
/// `org`'s kill switch is currently engaged.
pub(crate) fn require_not_halted(conn: &Connection, org: &str) -> UaResult<()> {
    if let Some(h) = dispatch_halt::active_halt(conn, org)? {
        return Err(halted_error(&h));
    }
    Ok(())
}

/// Build the standard `dispatch_halted` refusal error for an active [`HaltRow`].
pub(crate) fn halted_error(h: &HaltRow) -> UaError {
    UaError::denied(
        DISPATCH_HALTED,
        format!("dispatch is halted ({}): {} (by {} at {})", h.scope_kind(), h.reason, h.actor, h.updated_at),
    )
}

/// True when `run` already carries a kill-switch halt reason or failure class,
/// so reconciliation paths preserve `dispatch_halted` / `halt` rather than
/// overwriting it with generic cancellation or crash reasons.
pub(crate) fn is_halted_run(run: &Run) -> bool {
    run.failure_reason.as_deref() == Some(DISPATCH_HALTED)
        || run.failure_class.as_deref() == Some(HALT_FAILURE_CLASS)
}

fn row_json(r: &HaltRow) -> Value {
    json!({
        "scope": r.scope_kind(),
        "org_id": r.org_id,
        "halted": r.halted,
        "reason": r.reason,
        "actor": r.actor,
        "updated_at": r.updated_at,
    })
}

fn append_global_event(tx: &mut WriteTx<'_>, payload: Value, actor: &str) -> UaResult<Option<String>> {
    Ok(ledger::append(tx, EventInput::new(ua_core::DEFAULT_ORG, CHANNEL_KILL_SWITCH, payload).by(actor))?
        .map(|e| e.ulid))
}

fn append_org_event(
    tx: &mut WriteTx<'_>,
    org: &str,
    payload: Value,
    actor: &str,
) -> UaResult<Option<String>> {
    Ok(ledger::append(tx, EventInput::new(org, CHANNEL_KILL_SWITCH, payload).by(actor))?.map(|e| e.ulid))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KillSwitchArgs {
    /// `status` (inspect effective kill-switch state), `halt` (engage stop and
    /// immediately terminate in-flight work in scope), or `clear` (lift stop).
    pub action: String,
    /// `org` (default: per-organization switch) or `global` (hub-wide switch,
    /// default-organization hub operator only).
    #[serde(default)]
    pub scope: Option<String>,
    /// Target organization when `scope = "org"`. Defaults to the caller's own
    /// organization. Targeting another organization requires hub-wide operator
    /// authority. Must be omitted when `scope = "global"`.
    #[serde(default)]
    pub org_id: Option<String>,
    /// Required on `halt` and `clear` (1-500 chars): recorded on the switch row
    /// and in the `agent.dispatch.kill_switch` ledger event.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Authorize toggling the kill switch for `global` vs `target_org`.
///
/// Global scope and cross-org targeting require hub-wide (`DEFAULT_ORG`)
/// operator authority ([`ua_org::authz::Authz`], `Authority::Operator`).
/// Same-org toggling admits operator authority over `target_org`'s own rows
/// ([`ua_org::authz::holds_org_operator`]: the hub operator in the default
/// organization, the organization's active owner in any other), or a
/// hub-wide operator. `c` reads the caller's membership; the toggle calls
/// this before its write and again inside the writing transaction.
fn require_toggle_authority(
    c: &Connection,
    cfg: &Config,
    caller: &Caller,
    global: bool,
    target_org: &str,
) -> UaResult<()> {
    verified(caller, "dispatch_kill_switch")?;
    let authz = Authz::new(cfg);
    let hub_op = authz.holds(caller, &[Authority::Operator], ua_core::DEFAULT_ORG);
    if global {
        if !hub_op {
            return Err(UaError::denied(
                "operator_authorization_required",
                "global dispatch_kill_switch requires a hub operator (a verified default-org human)",
            ));
        }
        return Ok(());
    }
    let allowed = if target_org == caller.org_id {
        hub_op || ua_org::authz::holds_org_operator(c, cfg, caller, target_org)?
    } else {
        hub_op
    };
    if !allowed {
        return Err(UaError::denied(
            "operator_authorization_required",
            "dispatch_kill_switch requires an operator for the target organization (a verified human \
             operator, or the organization's owner)",
        ));
    }
    Ok(())
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "dispatch_kill_switch",
            "Inspect, engage (`halt`), or lift (`clear`) the persistent dispatch kill switch, scoped per \
             organization (`scope=\"org\"`, default) or hub-wide (`scope=\"global\"`). Stored in SQLite and \
             recorded atomically in the ledger (`agent.dispatch.kill_switch`) with actor and reason. Operator \
             only for `halt`/`clear`; never approval-gated so emergency stops cannot be blocked by the queue \
             they halt. Engaging `halt` immediately stops all live dispatch runs and open standalone node \
             items in scope with terminal state `cancelled`, failure_reason `dispatch_halted`, failure_class \
             `halt`.",
            |ctx: ToolCtx, a: KillSwitchArgs| async move { handle(ctx, a).await },
        )
        .family("dispatch")
        .never_gated(),
    );
}

async fn handle(ctx: ToolCtx, a: KillSwitchArgs) -> UaResult<Value> {
    match crate::routes::action_of("dispatch_kill_switch", Some(a.action.as_str()))? {
        "status" => status(ctx, a).await,
        "halt" => toggle(ctx, a, true).await,
        "clear" => toggle(ctx, a, false).await,
        other => Err(crate::routes::unhandled("dispatch_kill_switch", other)),
    }
}

async fn status(ctx: ToolCtx, a: KillSwitchArgs) -> UaResult<Value> {
    verified(&ctx.caller, "dispatch_kill_switch")?;
    let hub_op = super::is_operator(ctx.hub.cfg(), &ctx.caller);
    let caller_org = ctx.caller.org_id.as_str();
    let requested_org = a.org_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let target_org = match requested_org {
        Some(o) if o != caller_org => {
            if !hub_op {
                return Err(UaError::denied(
                    "operator_authorization_required",
                    "inspecting another organization's kill switch requires a hub operator",
                ));
            }
            o.to_string()
        }
        Some(o) => o.to_string(),
        None => caller_org.to_string(),
    };
    let org_for_read = target_org.clone();
    ctx.hub
        .db()
        .read_async(move |c| {
            let global = dispatch_halt::get_scope(c, GLOBAL_SCOPE)?;
            let org_row = dispatch_halt::get_scope(c, &org_for_read)?;
            let effective = dispatch_halt::active_halt(c, &org_for_read)?;
            let mut out = json!({
                "ok": true,
                "action": "status",
                "org_id": org_for_read,
                "halted": effective.is_some(),
                "effective_scope": effective.as_ref().map(HaltRow::scope_kind),
                "effective_reason": effective.as_ref().map(|h| h.reason.as_str()),
                "global": global.as_ref().map(row_json).unwrap_or_else(|| json!({ "scope": "global", "halted": false })),
                "org": org_row.as_ref().map(row_json).unwrap_or_else(|| json!({
                    "scope": "org", "org_id": org_for_read, "halted": false
                })),
            });
            if hub_op {
                let active_orgs: Vec<Value> =
                    dispatch_halt::list_active_org_halts(c)?.iter().map(row_json).collect();
                out["active_orgs"] = Value::Array(active_orgs);
            }
            Ok(out)
        })
        .await
}

async fn toggle(ctx: ToolCtx, a: KillSwitchArgs, halted: bool) -> UaResult<Value> {
    let scope_raw = a.scope.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("org");
    let global = match scope_raw {
        "org" => false,
        "global" => true,
        other => return Err(UaError::invalid(format!("scope must be \"org\" or \"global\"; got {other:?}"))),
    };
    let requested_org = a.org_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if global && requested_org.is_some() {
        return Err(UaError::invalid("org_id cannot be set when scope is \"global\""));
    }
    let target_org = requested_org.unwrap_or(&ctx.caller.org_id).to_string();
    ctx.hub.db().read(|c| require_toggle_authority(c, ctx.hub.cfg(), &ctx.caller, global, &target_org))?;

    let reason = a.reason.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
        UaError::invalid(format!("reason is required for action {:?}", if halted { "halt" } else { "clear" }))
    })?;
    if reason.chars().count() > MAX_REASON_CHARS {
        return Err(UaError::invalid(format!("reason must be at most {MAX_REASON_CHARS} characters")));
    }

    let actor = ctx.caller.label.clone();
    let principal = ctx.caller.principal();
    let principal_kind = principal.as_ref().map(|(k, _)| k.as_str().to_string());
    let principal_id = principal.as_ref().map(|(_, id)| id.to_string());
    let ts = now();
    let action_name = if halted { "halt" } else { "clear" };
    let reason_s = reason.to_string();
    let target_for_tx = target_org.clone();
    let actor_for_tx = actor.clone();
    let ts_for_tx = ts.clone();
    let (cfg_for_tx, caller_for_tx) = (ctx.hub.cfg().clone(), ctx.caller.clone());

    let (row, changed, event_ulid, live_runs, halted_node_items) = ctx
        .hub
        .db()
        .write_async(move |tx| {
            // Re-read on the writing transaction: a membership changed since
            // the check above (an owner demoted or removed) acts no more.
            require_toggle_authority(tx, &cfg_for_tx, &caller_for_tx, global, &target_for_tx)?;
            let scope_org = if global {
                None
            } else {
                require_org(tx, &target_for_tx)?;
                Some(target_for_tx.as_str())
            };
            let (row, changed) = dispatch_halt::set_halt(
                tx,
                scope_org,
                halted,
                &reason_s,
                &actor_for_tx,
                principal_kind.as_deref(),
                principal_id.as_deref(),
                &ts_for_tx,
            )?;
            let payload = json!({
                "action": action_name,
                "scope": row.scope_kind(),
                "org_id": row.org_id,
                "halted": halted,
                "changed": changed,
                "reason": reason_s,
                "timestamp": ts_for_tx,
            });
            let event_ulid = match scope_org {
                None => append_global_event(tx, payload, &actor_for_tx)?,
                Some(org) => append_org_event(tx, org, payload, &actor_for_tx)?,
            };
            let (live_runs, halted_items) = if halted {
                let runs = dispatch_halt::live_run_ids_in_scope(tx, scope_org)?;
                let items = dispatch_halt::open_standalone_node_items_in_scope(tx, scope_org)?;
                let mut cancelled_items = Vec::with_capacity(items.len());
                for (item_org, item_id) in items {
                    let res =
                        node_queue::cancel_item(tx, &item_org, &item_id, &actor_for_tx, DISPATCH_HALTED)?;
                    cancelled_items.push(res);
                }
                (runs, cancelled_items)
            } else {
                (Vec::new(), Vec::new())
            };
            Ok((row, changed, event_ulid, live_runs, halted_items))
        })
        .await?;

    let mut halted_runs = Vec::with_capacity(live_runs.len());
    let mut runs_halted: usize = 0;
    let mut runs_failed: usize = 0;
    for (run_org, run_id) in live_runs {
        let entry = match halt_run(&ctx.hub, run_org.clone(), actor.clone(), run_id.clone()).await {
            Ok(v) => {
                if v["ok"] == json!(false) && v["reason"] != json!("already_terminal") {
                    runs_failed += 1;
                } else {
                    runs_halted += 1;
                }
                v
            }
            Err(e) => {
                runs_failed += 1;
                let mut err_obj = json!({
                    "ok": false,
                    "run_id": run_id,
                    "org_id": run_org,
                    "error": e.to_string(),
                    "error_code": e.code(),
                });
                if let Some(rc) = e.reason_code() {
                    err_obj["reason_code"] = json!(rc);
                }
                err_obj
            }
        };
        halted_runs.push(entry);
    }

    Ok(json!({
        "ok": runs_failed == 0,
        "partial": runs_failed > 0,
        "runs_halted": runs_halted,
        "runs_failed": runs_failed,
        "action": action_name,
        "scope": row.scope_kind(),
        "org_id": row.org_id,
        "halted": row.halted,
        "changed": changed,
        "reason": row.reason,
        "actor": row.actor,
        "updated_at": row.updated_at,
        "event_ulid": event_ulid,
        "halted_runs": halted_runs,
        "halted_node_items": halted_node_items,
    }))
}
