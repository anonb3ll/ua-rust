//! Receipts: how a node reports what became of a claimed item, and how the
//! hub settles the item's dispatch run from it.

use rusqlite::params;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use ua_core::{UaError, UaResult};
use ua_store::{WriteTx, plan_starts};

use super::{
    acceptance, check_item_id, clip, close_linked_run, command, credentials, device_agent, evidence_ref,
    load_item, now, owned_node, record, relay, require_org,
};
use crate::families::audit::rules::redact_secrets;
use crate::registry::{Registry, ToolCtx, tool};

/// Statuses a node may report.
pub const RECEIPT_STATUSES: [&str; 3] = ["finished", "failed", "killed"];

fn text(m: &Map<String, Value>, key: &str, max: usize) -> Value {
    m.get(key).and_then(Value::as_str).map_or(Value::Null, |s| json!(clip(s, max)))
}

/// Free text the node wrote: credential-shaped spans redacted, then bounded.
fn free_text(m: &Map<String, Value>, key: &str, max: usize) -> Option<String> {
    m.get(key).and_then(Value::as_str).map(|s| clip(&redact_secrets(s).0, max))
}

/// The stored form of a receipt: known fields only, each bounded, and its
/// free text (`text`, `reason`, `log_capture.error`) redacted.
pub(crate) fn bounded(m: &Map<String, Value>, node: &str) -> Value {
    let files: Vec<Value> = m
        .get("files_modified")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).take(200).map(|s| json!(clip(s, 500))).collect())
        .unwrap_or_default();
    let exit_code = match m.get("exit_code") {
        Some(Value::Number(n)) if n.is_i64() => json!(n.as_i64()),
        _ => Value::Null,
    };
    let attempt = match m.get("attempt") {
        Some(Value::Number(n)) if n.is_i64() => json!(n.as_i64()),
        _ => Value::Null,
    };
    let log_capture = m.get("log_capture").and_then(Value::as_object).map(|lc| {
        let state = lc
            .get("state")
            .and_then(Value::as_str)
            .filter(|s| ["pending", "complete", "error", "unknown"].contains(s))
            .unwrap_or("unknown");
        json!({
            "state": state,
            "truncated": lc.get("truncated").and_then(Value::as_bool),
            "error": free_text(lc, "error", 300),
            "state_path": text(lc, "state_path", 500),
        })
    });
    let usage = m
        .get("usage")
        .and_then(crate::families::cost::ParsedUsage::from_receipt_json)
        .map(|u| u.to_json_value());
    let mut out = json!({
        "status": m.get("status").and_then(Value::as_str).unwrap_or(""),
        "reason": free_text(m, "reason", 300),
        "text": free_text(m, "text", 8000).unwrap_or_default(),
        "exit_code": exit_code,
        "backend_status": text(m, "backend_status", 40),
        "files_modified": files,
        "started_at": text(m, "started_at", 40),
        "finished_at": text(m, "finished_at", 40),
        "attempt": attempt,
        "session_id": text(m, "session_id", 200),
        "log_path": text(m, "log_path", 500),
        "truncated": m.get("truncated").and_then(Value::as_bool).unwrap_or(false),
        "log_capture": log_capture,
        "recorded_at": now(),
        "node": node,
    });
    if let Some(u) = usage {
        out["usage"] = u;
    }
    out
}

/// Extract parsed usage from a node receipt: prefers explicit structured
/// `receipt.usage`, else parses `receipt.usage_output` (or stream-JSON lines in
/// `receipt.text`) with the item backend's parser. Forces `cost_complete = false`
/// on non-finished or truncated receipts.
fn extract_receipt_usage(
    backend: &str,
    status: &str,
    truncated: bool,
    receipt: &Map<String, Value>,
) -> Option<crate::families::cost::ParsedUsage> {
    let clean = status == "finished" && !truncated;
    let mut parsed = if let Some(raw) = receipt.get("usage") {
        crate::families::cost::ParsedUsage::from_receipt_json(raw)?
    } else {
        let stream = receipt
            .get("usage_output")
            .and_then(Value::as_str)
            .or_else(|| receipt.get("text").and_then(Value::as_str))?;
        let kind = crate::families::cost::HarnessKind::parse(backend)?;
        // Try the backend's native parser first (preserving cache tokens,
        // provider, and apiKeySource for `acp:claude`, `acp:codex`, `acp:pi`),
        // and fall back to the generic ACP JSON-RPC parser for `acp:*` backends.
        let native = crate::families::cost::usage::parse_harness_output(kind, stream, clean);
        if let Some(u) = native {
            u
        } else if kind != crate::families::cost::HarnessKind::Acp
            && backend.trim().to_ascii_lowercase().starts_with("acp:")
        {
            crate::families::cost::usage::parse_harness_output(
                crate::families::cost::HarnessKind::Acp,
                stream,
                clean,
            )?
        } else {
            return None;
        }
    };
    if !clean {
        parsed.cost_complete = false;
    }
    Some(parsed)
}

/// `Ok(Err(refusal))` is a refusal whose ledger record must still commit.
type Posted = UaResult<Result<Value, UaError>>;

/// `org` is the node token's organization: the node and the item must be
/// its, so another organization's item answers as not queued for the node.
fn post(
    tx: &mut WriteTx<'_>,
    cfg: &ua_core::Config,
    org: &str,
    agent: &str,
    node: &str,
    id: &str,
    receipt: &Map<String, Value>,
) -> Posted {
    require_org(tx, org)?;
    let row = owned_node(tx, org, node, agent)?;
    let node = row.node;
    let Some(item) = load_item(tx, org, id)?.filter(|i| i.node == node) else {
        return Err(UaError::not_found(format!("item {id} is not queued for node {node:?}")));
    };
    let status = receipt.get("status").and_then(Value::as_str).unwrap_or("");
    if let Some(first) = item.receipt() {
        if first["hub_generated"] == json!(true) {
            return Err(UaError::conflict_code(
                "outcome_unknown",
                format!(
                    "item {id} was failed by the hub ({}); execution outcome requires reconciliation",
                    first["reason"].as_str().unwrap_or("hub_generated")
                ),
            ));
        }
        // A retry of a stored receipt: the first one stands. Settling the
        // run is retried in case it was refused the first time.
        let first_status = first["status"].as_str().unwrap_or(&item.status).to_string();
        let reason = first["reason"].as_str().map(str::to_string);
        let run = close_linked_run(tx, &item, &first_status, reason.as_deref(), agent, true)?;
        return Ok(Ok(json!({
            "item_id": id, "duplicate": true, "status": item.status, "run_outcome": run, "receipt": first,
        })));
    }
    if let Some(a) = receipt.get("attempt").and_then(Value::as_i64)
        && a != item.attempts
    {
        return Err(UaError::conflict_code(
            "stale_attempt",
            format!("stale receipt: attempt {a} is not the latest claim ({})", item.attempts),
        ));
    }
    if item.status != "claimed" {
        return Err(UaError::conflict(format!("item {id} is {}, not claimed", item.status)));
    }
    if item.backend == "command" {
        let token = receipt.get("fence_token").and_then(Value::as_str).unwrap_or("");
        if let Err(e) = command::check_fence(tx, &item, token) {
            record(
                tx,
                org,
                "stale_fence",
                json!({ "node": node, "item_id": id, "attempt": item.attempts }),
                agent,
            )?;
            return Ok(Err(e));
        }
    }
    let mut stored = bounded(receipt, &node);
    let truncated = stored["truncated"].as_bool().unwrap_or(false);
    let parsed_usage = extract_receipt_usage(&item.backend, status, truncated, receipt);
    if let Some(u) = &parsed_usage {
        // Store the normalized usage (including forced `cost_complete: false` on
        // non-finished or truncated receipts) so `receipt_json` matches `cost_events`.
        stored["usage"] = u.to_json_value();
    }
    let session = stored["session_id"]
        .as_str()
        .map(str::to_string)
        .or_else(|| parsed_usage.as_ref().and_then(|u| u.session_id.clone()));
    let ts = now();
    let n = tx.execute(
        "UPDATE node_dispatch SET status = ?2, receipt_json = ?3, completed_at = ?4, \
         session_id = COALESCE(?5, session_id), lease_expires_at = NULL, updated_at = ?4 \
         WHERE id = ?1 AND org_id = ?7 AND receipt_json IS NULL AND status = 'claimed' AND attempts = ?6",
        params![id, status, stored.to_string(), ts, session, item.attempts, org],
    )?;
    if n != 1 {
        return Err(UaError::conflict(format!("item {id} changed under this receipt")));
    }
    let cost_event_id = if let Some(u) = &parsed_usage {
        let idem_key = format!("node:{id}:{}", item.attempts.max(1));
        match crate::families::cost::record_executor_usage(
            tx,
            org,
            &item.agent,
            item.run_id.as_deref(),
            item.task_id,
            session.as_deref(),
            item.attempts.max(1),
            &idem_key,
            u,
            agent,
        ) {
            Ok(rec) => Some(rec.cost_event_id),
            Err(e) => {
                // Best-effort like the supervised-executor path: a usage refusal
                // (e.g. `run_fenced`, missing task, or `idempotency_conflict`) must
                // never roll back receipt persistence, credential revocation, or
                // linked run closure.
                tracing::warn!(
                    error = %e,
                    item_id = %id,
                    attempt = item.attempts,
                    "could not record node receipt usage in cost ledger"
                );
                None
            }
        }
    } else {
        None
    };
    if item.backend == "command" {
        command::record_completion(tx, &item, status, &stored)?;
    }
    let event_id = record(
        tx,
        org,
        "receipt",
        json!({ "node": node, "item_id": id, "status": status, "task_id": item.task_id, "attempt": item.attempts }),
        agent,
    )?;
    relay::drop_open_followups(tx, org, id, "session_ended_before_delivery")?;
    credentials::revoke_for_item(tx, org, id, "session_end", agent)?;
    let run = close_linked_run(tx, &item, status, stored["reason"].as_str(), agent, true)?;
    acceptance::on_receipt(tx, cfg, &item)?;
    let mut reply = json!({
        "item_id": id,
        "duplicate": false,
        "status": status,
        "evidence_ref": evidence_ref(&node, id),
        "event_id": event_id,
        "run_outcome": run,
        "receipt": stored,
    });
    if let Some(cid) = cost_event_id {
        reply["cost_event_id"] = json!(cid);
    }
    Ok(Ok(reply))
}

/// A cancel of a dispatch run that was routed to a node. A queued item is
/// cancelled at once (`already_gone`: nothing ran); a claimed one is flagged
/// for the node (`node_cancel_requested`): cessation stays unconfirmed until
/// its receipt. A missing item fails closed (`unknown`), and `None` is
/// returned when the run is not node-routed.
pub(crate) fn cancel_for_run(
    tx: &mut WriteTx<'_>,
    org: &str,
    evidence: &str,
    actor: &str,
) -> UaResult<Option<&'static str>> {
    let Some(rest) = evidence.strip_prefix("node:") else { return Ok(None) };
    let Some((_, id)) = rest.rsplit_once(':') else { return Ok(None) };
    let Some(item) = load_item(tx, org, id)? else { return Ok(Some("unknown")) };
    if item.is_terminal() {
        // A lapsed lease ended the item, not the node: nothing proves it stopped.
        return Ok(Some(if item.outcome_unknown() { "outcome_unknown" } else { "already_gone" }));
    }
    if item.status == "queued" {
        let ts = now();
        tx.execute(
            "UPDATE node_dispatch SET status = 'cancelled', cancel_requested = 1, completed_at = ?2, updated_at = ?2 \
             WHERE id = ?1 AND org_id = ?3 AND status = 'queued'",
            params![item.id, ts, org],
        )?;
        record(
            tx,
            org,
            "cancelled",
            json!({ "node": item.node, "item_id": item.id, "reason": "dispatch_cancel" }),
            actor,
        )?;
        relay::drop_open_followups(tx, org, &item.id, "item_cancelled")?;
        plan_starts::end_unclaimed(tx, org, item.run_id.as_deref(), plan_starts::RUN_CANCELLED, actor, &ts)?;
        return Ok(Some("already_gone"));
    }
    if !item.cancel_requested {
        tx.execute(
            "UPDATE node_dispatch SET cancel_requested = 1, updated_at = ?2 WHERE id = ?1 AND org_id = ?3",
            params![item.id, now(), org],
        )?;
        record(
            tx,
            org,
            "cancel_requested",
            json!({ "node": item.node, "item_id": item.id, "reason": "dispatch_cancel" }),
            actor,
        )?;
    }
    credentials::revoke_for_item(tx, org, &item.id, "cancelled", actor)?;
    Ok(Some("node_cancel_requested"))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReceiptArgs {
    /// Your node's name.
    pub node: String,
    /// The claimed item.
    pub item_id: String,
    /// `{status: finished|failed|killed, attempt, reason?, text?, exit_code?, backend_status?,
    /// files_modified?, session_id?, started_at?, finished_at?, log_path?, truncated?, log_capture?,
    /// fence_token? (supervised commands)}`. `attempt` is required: the integer `attempt` of the
    /// claim being reported. `text`, `reason` and `log_capture.error` are redacted before storage.
    pub receipt: Value,
}

async fn node_receipt(ctx: ToolCtx, a: ReceiptArgs) -> UaResult<Value> {
    let agent = device_agent(&ctx.caller)?;
    let id = check_item_id(&a.item_id)?;
    let Some(receipt) = a.receipt.as_object().cloned() else {
        return Err(UaError::invalid("receipt must be a JSON object"));
    };
    let status = receipt.get("status").and_then(Value::as_str).unwrap_or("");
    if !RECEIPT_STATUSES.contains(&status) {
        return Err(UaError::invalid(format!(
            "receipt.status must be one of {}",
            RECEIPT_STATUSES.join(", ")
        )));
    }
    if !receipt.get("attempt").is_some_and(Value::is_i64) {
        return Err(UaError::invalid("receipt.attempt is required"));
    }
    let (id2, org) = (id.clone(), ctx.caller.org_id.clone());
    let hub = ctx.hub.clone();
    let out = ctx
        .hub
        .db()
        .write_async(move |tx| post(tx, hub.cfg(), &org, &agent, &a.node, &id2, &receipt))
        .await??;
    let (hub, org) = (ctx.hub.clone(), ctx.caller.org_id.clone());
    let _ = ua_store::hold::spawn_blocking(move || {
        command::deliver_pending(&hub, command::NoticeScope::Item(&org, &id))
    })
    .await;
    Ok(out)
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "node_receipt",
            "Device plane: report what became of a claimed item (finished, failed or killed). The first receipt \
             wins; a retry returns it with duplicate=true. A receipt must name the claim's attempt; one for an \
             earlier attempt is refused (stale_attempt), and a supervised command must echo its fence_token (stale_fence). Settles the \
             item's dispatch run. Returns {item_id, duplicate, status, evidence_ref, event_id, run_outcome, receipt}.",
            node_receipt,
        )
        .family("nodes"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipts_keep_known_fields_bounded() {
        let raw = json!({
            "status": "finished",
            "text": "x".repeat(9000),
            "exit_code": true,
            "files_modified": vec!["a"; 300],
            "secret": "not stored",
            "attempt": 2,
        });
        let b = bounded(raw.as_object().unwrap(), "n1");
        assert_eq!(b["text"].as_str().unwrap().len(), 8000);
        assert_eq!(b["exit_code"], Value::Null);
        assert_eq!(b["files_modified"].as_array().unwrap().len(), 200);
        assert!(b.get("secret").is_none());
        assert_eq!(b["attempt"], 2);
        assert_eq!(b["node"], "n1");
    }

    #[test]
    fn receipt_free_text_is_redacted() {
        // `gh[pousr]_` plus 36 alphanumerics: the GitHub token shape in
        // `audit::rules::secret_shapes`, which `redact_secrets` replaces with
        // `[REDACTED_SECRET]`. It avoids the placeholder hint words
        // ("example", "dummy", ...) that `redact_secrets` leaves alone.
        let token = "ghp_FakeToken0Sample1Mixed2Case3Abc45678";
        let raw = json!({
            "status": "failed",
            "attempt": 1,
            "text": format!("pushed with {token}"),
            "reason": format!("auth {token}"),
            "log_capture": { "state": "error", "error": format!("token {token}") },
        });
        let b = bounded(raw.as_object().unwrap(), "n1");
        let rendered = b.to_string();
        assert!(!rendered.contains(token), "{b}");
        assert_eq!(b["text"], "pushed with [REDACTED_SECRET]");
        assert_eq!(b["reason"], "auth [REDACTED_SECRET]");
        assert_eq!(b["log_capture"]["error"], "token [REDACTED_SECRET]");
    }

    #[test]
    fn item_shape_is_checked() {
        assert!(super::super::valid_item_id("nd-0123456789abcdef"));
        assert!(!super::super::valid_item_id("nd-0123456789ABCDEF"));
        assert!(!super::super::valid_item_id("nd-0123"));
    }
}
