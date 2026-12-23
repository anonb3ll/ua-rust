//! Narrow nudge-only grant and system caller identity for the built-in
//! steering reactor (`docs/team-board-and-steering.md` §6, slice 4,
//! task #3195).
//!
//! No new tool names and no `profiles.json` edits: the reactor uses an
//! organization-bound `ActorKind::System` caller restricted inside
//! [`crate::Registry::call`] to nudge actions only (`message_send` with
//! `request`/`inform` and `board_post` with `OBSERVED`). It can never cancel,
//! halt, stop a worker, touch another organization, or widen its own config.

use serde_json::Value;
use ua_core::{ActorKind, Caller};

pub use ua_store::steering::{
    ACTIONS_SCHEMA, ACTIONS_TENANT_PART, DEFAULT_IDLE_WINDOW_SECS, DEFAULT_MAX_HALTS_PER_HOUR,
    DEFAULT_MAX_NUDGES_PER_CLAIM, DEFAULT_SILENCE_WINDOW_SECS, DISPATCH_OUTPUT_ACTIVITY_SCHEMA,
    DUPLICATE_CLAIM_STABILIZATION_SECS, MAX_IDLE_WINDOW_SECS, MAX_MAX_HALTS_PER_HOUR,
    MAX_MAX_NUDGES_PER_CLAIM, MAX_SILENCE_WINDOW_SECS, MIN_IDLE_WINDOW_SECS, MIN_MAX_HALTS_PER_HOUR,
    MIN_MAX_NUDGES_PER_CLAIM, MIN_SILENCE_WINDOW_SECS, SCHEMA, STEERING_ACTOR, STEERING_HALT_CHANNEL,
    STEERING_NUDGE_CHANNEL, STEERING_REACTOR_MARKER, TENANT_PART,
};

/// Build the organization-bound system caller for `org_id`.
///
/// The caller is pinned to `org_id`, carries `ActorKind::System`, and is
/// strictly narrowed by [`grant_refusal`] inside `Registry::admit`.
pub fn reactor_caller(org_id: &str) -> Caller {
    Caller { label: STEERING_ACTOR.into(), ..Caller::system_for(org_id) }
}

/// Narrow grant enforced by `Registry::admit` for [`STEERING_ACTOR`].
///
/// Allows only nudge actions (`message_send` with `act` in `["request",
/// "inform"]` and no role/spoofed sender, or `board_post` with `OBSERVED`),
/// and only when `caller.kind == ActorKind::System`. Everything else —
/// including `org_settings_update`, `node_item_cancel`, `dispatch_cancel`,
/// `coordination_manage`, `task_update`, and reads — is refused with
/// `grant_denied`.
pub(crate) fn grant_refusal(caller: &Caller, tool: &str, args: &Value) -> Option<String> {
    if !caller.label.trim().eq_ignore_ascii_case(STEERING_ACTOR) {
        return None;
    }
    if caller.kind != ActorKind::System {
        return Some(format!("{STEERING_ACTOR} is a hub-internal system identity"));
    }
    match tool {
        "message_send" => {
            let Some(obj) = args.as_object() else {
                return Some("message_send needs an argument object".into());
            };
            let act = obj.get("act").and_then(Value::as_str).unwrap_or("");
            if !matches!(act, "request" | "inform") {
                return Some(format!(
                    "{STEERING_ACTOR} may only send request or inform nudges; act {act:?} is outside its grant"
                ));
            }
            if let Some(from) = obj.get("from_agent").and_then(Value::as_str)
                && !from.trim().eq_ignore_ascii_case(STEERING_ACTOR)
            {
                return Some(format!("{STEERING_ACTOR} may not spoof from_agent {from:?}"));
            }
            if obj.get("to_office").is_some_and(|v| !v.is_null())
                || obj.get("to_role").is_some_and(|v| !v.is_null())
            {
                return Some(format!("{STEERING_ACTOR} may not address offices or roles"));
            }
            None
        }
        "board_post" => {
            let entry_type = args.get("entry_type").and_then(Value::as_str).unwrap_or("");
            if entry_type != "OBSERVED" {
                return Some(format!(
                    "{STEERING_ACTOR} may only post OBSERVED board nudges; entry_type {entry_type:?} is outside its grant"
                ));
            }
            None
        }
        _ => Some(format!(
            "{STEERING_ACTOR} holds a narrow nudge-only grant (message_send request/inform, \
             board_post OBSERVED); {tool} is outside it"
        )),
    }
}
