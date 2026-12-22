//! Built-in, non-executing, nudge-only event-driven steering reactor
//! (`docs/team-board-and-steering.md` §6, slice 4, task #3195).
//!
//! v1 ships strictly two nudge-only handlers:
//! - `idle_watchdog`: sends a `request` (`expects_reply: true`) message via
//!   `Registry::call` to a claimed worker whose task has had no activity within
//!   its organization's configured idle window (flowing into `wake.rs`'s
//!   existing idle-session wake path).
//! - `publish_nudge`: sends an `inform` notice via `Registry::call` when a
//!   task-bound session ends without a `task_workflow` update or non-system
//!   mission board post during that session.
//!
//! v1 NEVER cancels, halts, or stops any worker (`node_item_cancel` and
//! `dispatch_cancel` are refused by `ua_tools::families::steering::grant_refusal`).
//! Every rule is off by default per organization, requires `org_owner` + human
//! approval via `org_settings_update` to enable, deduplicates across hub
//! restarts via SQLite (`steering_nudges`), caps nudges per worker while the
//! same claim is held (default `3`), ignores its own `steering_reactor` events
//! so it can never self-trigger, and isolates every organization strictly.

use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use ua_core::UaResult;
use ua_store::steering::{
    self, IdleCandidate, NewSteeringNudge, NudgeEligibility, NudgeOutcome, OrgSteeringConfig,
    PublishCandidate, STEERING_REACTOR_MARKER, SteeringRule,
};
use ua_tools::families::steering::reactor_caller;
use ua_tools::{Hub, Registry};

use crate::AppState;

/// Background polling interval for the built-in steering reactor loop.
pub const POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Summary returned by [`tick_once`] for deterministic observability and tests.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TickReport {
    pub orgs_checked: usize,
    pub idle_nudges_sent: usize,
    pub publish_nudges_sent: usize,
    pub skipped_duplicate: usize,
    pub skipped_cap: usize,
    pub skipped_not_idle: usize,
    pub errors: usize,
}

/// Start the built-in steering reactor background task on `state.calls`.
/// Stops cleanly when `ct` is cancelled.
pub fn start(state: &AppState, ct: &CancellationToken) {
    let hub = state.hub.clone();
    let registry = state.registry.clone();
    let token = ct.clone();
    state.calls.spawn(async move {
        let mut interval = tokio::time::interval(POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip the immediate startup tick so the server finishes binding first.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = token.cancelled() => break,
                _ = interval.tick() => {
                    let now = Timestamp::now().as_second();
                    match tick_once(&hub, &registry, now).await {
                        Ok(report) if report.idle_nudges_sent > 0 || report.publish_nudges_sent > 0 => {
                            tracing::info!(
                                orgs = report.orgs_checked,
                                idle_nudges = report.idle_nudges_sent,
                                publish_nudges = report.publish_nudges_sent,
                                "steering reactor tick completed"
                            );
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(code = err.code(), "steering reactor tick failed");
                        }
                    }
                }
            }
        }
    });
}

/// Inspect one ledger/bus event and determine whether the steering subscriber
/// should trigger a check. Always returns `Ok(false)` (no-op) for any event
/// emitted by the steering reactor itself (`is_reactor_event`), preventing
/// self-trigger loops.
pub async fn handle_event(
    hub: &Hub,
    registry: &Registry,
    channel: &str,
    payload: &Value,
    actor_label: Option<&str>,
    now_unix: i64,
) -> UaResult<bool> {
    if steering::is_reactor_event(channel, payload, actor_label) {
        return Ok(false);
    }
    if matches!(channel, "agent.session.ended" | "agent.session.reaped") {
        let report = tick_once(hub, registry, now_unix).await?;
        return Ok(report.idle_nudges_sent > 0 || report.publish_nudges_sent > 0);
    }
    Ok(false)
}

/// Run one deterministic evaluation pass across all active organizations that
/// opted into at least one v1 steering rule.
pub async fn tick_once(hub: &Hub, registry: &Registry, now_unix: i64) -> UaResult<TickReport> {
    let orgs = hub.db().read_async(steering::enabled_orgs).await?;
    let mut report = TickReport { orgs_checked: orgs.len(), ..Default::default() };
    for cfg in orgs {
        if cfg.idle_watchdog {
            eval_idle_watchdog(hub, registry, &cfg, now_unix, &mut report).await?;
        }
        if cfg.publish_nudge {
            eval_publish_nudge(hub, registry, &cfg, now_unix, &mut report).await?;
        }
    }
    Ok(report)
}

async fn eval_idle_watchdog(
    hub: &Hub,
    registry: &Registry,
    cfg: &OrgSteeringConfig,
    now_unix: i64,
    report: &mut TickReport,
) -> UaResult<()> {
    let org_id = cfg.org_id.clone();
    let candidates = hub.db().read_async(move |c| steering::idle_candidates(c, &org_id)).await?;
    let window_secs = cfg.idle_window_secs.max(steering::MIN_IDLE_WINDOW_SECS);

    for cand in candidates {
        let Some(last_unix) = parse_unix(&cand.last_activity_at) else {
            report.skipped_not_idle += 1;
            continue;
        };
        if now_unix - last_unix < window_secs {
            report.skipped_not_idle += 1;
            continue;
        }
        let subject = format!("task:{}:worker:{}", cand.task_id, cand.worker_key);
        dispatch_idle_nudge(hub, registry, cfg, &cand, &subject, now_unix, window_secs, report).await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_idle_nudge(
    hub: &Hub,
    registry: &Registry,
    cfg: &OrgSteeringConfig,
    cand: &IdleCandidate,
    subject: &str,
    window_start: i64,
    min_gap_secs: i64,
    report: &mut TickReport,
) -> UaResult<()> {
    let elig = check_eligible(
        hub,
        &cfg.org_id,
        SteeringRule::IdleWatchdog,
        subject,
        window_start,
        min_gap_secs,
        &cand.worker_key,
        &cand.claim_key,
        cfg.max_nudges_per_claim,
    )
    .await?;
    let next_index = match elig {
        NudgeEligibility::Eligible { next_index } => next_index,
        NudgeEligibility::DuplicateWindow => {
            report.skipped_duplicate += 1;
            return Ok(());
        }
        NudgeEligibility::ClaimCapReached { .. } => {
            report.skipped_cap += 1;
            return Ok(());
        }
    };

    let caller = reactor_caller(&cfg.org_id);
    let msg_id = idempotent_message_id(SteeringRule::IdleWatchdog, subject, window_start);
    let mut args = json!({
        "act": "request",
        "to_agent": cand.worker_label,
        "task_id": cand.task_id,
        "expects_reply": true,
        "message_id": msg_id,
        "body": format!(
            "[steering:idle_watchdog {next_index}/{}] Task #{} has had no recorded workflow or board \
             activity for at least {}s. Post a brief status update on task_workflow or the task board, \
             or release the claim if blocked. (marker={STEERING_REACTOR_MARKER})",
            cfg.max_nudges_per_claim, cand.task_id, cfg.idle_window_secs
        ),
    });
    if let Some(sid) = &cand.session_id {
        args["to_session"] = json!(sid);
    }

    match registry.call(hub, &caller, "message_send", args).await {
        Ok(_) => {
            let recorded = persist_nudge(
                hub,
                &cfg.org_id,
                SteeringRule::IdleWatchdog,
                subject,
                window_start,
                min_gap_secs,
                &cand.worker_key,
                &cand.claim_key,
                Some(cand.task_id),
                cand.session_id.as_deref(),
                cfg.max_nudges_per_claim,
                None,
            )
            .await?;
            if recorded {
                report.idle_nudges_sent += 1;
            } else {
                report.skipped_duplicate += 1;
            }
        }
        Err(err) => {
            tracing::warn!(
                org = %cfg.org_id,
                task_id = cand.task_id,
                code = err.code(),
                "steering idle_watchdog message_send refused; backing off for window"
            );
            // Record the refused attempt for this window so subsequent 30s ticks
            // back off for a full idle window and respect the per-claim cap.
            let _ = persist_nudge(
                hub,
                &cfg.org_id,
                SteeringRule::IdleWatchdog,
                subject,
                window_start,
                min_gap_secs,
                &cand.worker_key,
                &cand.claim_key,
                Some(cand.task_id),
                cand.session_id.as_deref(),
                cfg.max_nudges_per_claim,
                Some(err.code()),
            )
            .await?;
            report.errors += 1;
        }
    }
    Ok(())
}

async fn eval_publish_nudge(
    hub: &Hub,
    registry: &Registry,
    cfg: &OrgSteeringConfig,
    now_unix: i64,
    report: &mut TickReport,
) -> UaResult<()> {
    let org_id = cfg.org_id.clone();
    let ended_after = Timestamp::from_second(now_unix.saturating_sub(steering::PUBLISH_LOOKBACK_SECS))
        .map(|ts| ts.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
    let candidates =
        hub.db().read_async(move |c| steering::publish_candidates(c, &org_id, &ended_after)).await?;

    for cand in candidates {
        let Some(window_start) = parse_unix(&cand.ended_at) else {
            continue;
        };
        let subject = format!("session:{}", cand.session_id);
        dispatch_publish_nudge(hub, registry, cfg, &cand, &subject, window_start, report).await?;
    }
    Ok(())
}

async fn dispatch_publish_nudge(
    hub: &Hub,
    registry: &Registry,
    cfg: &OrgSteeringConfig,
    cand: &PublishCandidate,
    subject: &str,
    window_start: i64,
    report: &mut TickReport,
) -> UaResult<()> {
    let elig = check_eligible(
        hub,
        &cfg.org_id,
        SteeringRule::PublishNudge,
        subject,
        window_start,
        0,
        &cand.worker_key,
        &cand.claim_key,
        cfg.max_nudges_per_claim,
    )
    .await?;
    let next_index = match elig {
        NudgeEligibility::Eligible { next_index } => next_index,
        NudgeEligibility::DuplicateWindow => {
            report.skipped_duplicate += 1;
            return Ok(());
        }
        NudgeEligibility::ClaimCapReached { .. } => {
            report.skipped_cap += 1;
            return Ok(());
        }
    };

    let caller = reactor_caller(&cfg.org_id);
    let msg_id = idempotent_message_id(SteeringRule::PublishNudge, subject, window_start);
    let args = json!({
        "act": "inform",
        "to_agent": cand.worker_label,
        "task_id": cand.task_id,
        "expects_reply": false,
        "message_id": msg_id,
        "body": format!(
            "[steering:publish_nudge {next_index}/{}] Session {} for task #{} ended without a \
             task_workflow update or mission board gist. Publish your checkpoint or finding so the \
             next session has full context. (marker={STEERING_REACTOR_MARKER})",
            cfg.max_nudges_per_claim, cand.session_id, cand.task_id
        ),
    });

    match registry.call(hub, &caller, "message_send", args).await {
        Ok(_) => {
            let recorded = persist_nudge(
                hub,
                &cfg.org_id,
                SteeringRule::PublishNudge,
                subject,
                window_start,
                0,
                &cand.worker_key,
                &cand.claim_key,
                Some(cand.task_id),
                Some(cand.session_id.as_str()),
                cfg.max_nudges_per_claim,
                None,
            )
            .await?;
            if recorded {
                report.publish_nudges_sent += 1;
            } else {
                report.skipped_duplicate += 1;
            }
        }
        Err(err) => {
            tracing::warn!(
                org = %cfg.org_id,
                task_id = cand.task_id,
                session_id = %cand.session_id,
                code = err.code(),
                "steering publish_nudge message_send refused; backing off for session"
            );
            // Record the refused attempt for this session so subsequent 30s ticks
            // do not retry it forever.
            let _ = persist_nudge(
                hub,
                &cfg.org_id,
                SteeringRule::PublishNudge,
                subject,
                window_start,
                0,
                &cand.worker_key,
                &cand.claim_key,
                Some(cand.task_id),
                Some(cand.session_id.as_str()),
                cfg.max_nudges_per_claim,
                Some(err.code()),
            )
            .await?;
            report.errors += 1;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn check_eligible(
    hub: &Hub,
    org_id: &str,
    rule: SteeringRule,
    subject: &str,
    window_start: i64,
    min_gap_secs: i64,
    worker_key: &str,
    claim_key: &str,
    max_nudges_per_claim: i64,
) -> UaResult<NudgeEligibility> {
    let org_id = org_id.to_string();
    let subject = subject.to_string();
    let worker_key = worker_key.to_string();
    let claim_key = claim_key.to_string();
    hub.db()
        .read_async(move |c| {
            steering::check_nudge_eligible(
                c,
                &org_id,
                rule,
                &subject,
                window_start,
                min_gap_secs,
                &worker_key,
                &claim_key,
                max_nudges_per_claim,
            )
        })
        .await
}

#[allow(clippy::too_many_arguments)]
async fn persist_nudge(
    hub: &Hub,
    org_id: &str,
    rule: SteeringRule,
    subject: &str,
    window_start: i64,
    min_gap_secs: i64,
    worker_key: &str,
    claim_key: &str,
    task_id: Option<i64>,
    session_id: Option<&str>,
    max_nudges_per_claim: i64,
    refused_error_code: Option<&str>,
) -> UaResult<bool> {
    let org_id = org_id.to_string();
    let subject = subject.to_string();
    let worker_key = worker_key.to_string();
    let claim_key = claim_key.to_string();
    let session_id = session_id.map(str::to_string);
    let refused_error_code = refused_error_code.map(str::to_string);
    let recorded = hub
        .db()
        .write_async(move |tx| {
            let outcome = match refused_error_code.as_deref() {
                None => NudgeOutcome::Sent,
                Some(error_code) => NudgeOutcome::Refused { error_code },
            };
            steering::record_nudge(
                tx,
                &org_id,
                &NewSteeringNudge {
                    rule,
                    subject: &subject,
                    window_start,
                    min_gap_secs,
                    worker_key: &worker_key,
                    claim_key: &claim_key,
                    task_id,
                    session_id: session_id.as_deref(),
                    max_nudges_per_claim,
                    outcome,
                },
            )
        })
        .await?;
    Ok(recorded.is_some())
}

fn idempotent_message_id(rule: SteeringRule, subject: &str, window_start: i64) -> String {
    // Keep strictly within `message_send`'s `is_id_safe` alphabet and 200-char cap.
    let safe_subject: String = subject
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-') { c } else { '_' })
        .take(120)
        .collect();
    format!("steer:{}:{safe_subject}:{window_start}", rule.as_str())
}

fn parse_unix(ts: &str) -> Option<i64> {
    ts.parse::<Timestamp>().ok().map(|t| t.as_second())
}
