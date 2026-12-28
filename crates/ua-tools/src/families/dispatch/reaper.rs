//! The lease reaper.
//!
//! One sweep:
//! 1. finishes cancellations whose intent was recorded but never finalized
//!    (a crash between the intent write and the stop attempt), so the lease
//!    path below never turns such a run into a plain `retryable` one;
//! 2. for every live run whose lease has passed (checked again right before
//!    it is judged and in the write that ends it, so a renewal in between
//!    wins): renews it when this process
//!    still supervises the child at the same fence; kills the group of a
//!    recorded child proven to be an orphan (see
//!    [`executor::orphan_proof`]) and hands the run back as `retryable`
//!    (`lease_expired_orphan_killed`); fails it with
//!    `lease_expired_outcome_unknown` when a recorded pid that cannot be
//!    proven ours is still alive (a resume would overlap it); otherwise hands
//!    it back as `retryable` (`lease_expired`) for `dispatch_resume`.
//!
//! A run routed to a remote node (`evidence_ref` `node:<node>:<item>`) is
//! left to the node queue: its node's receipt, or the queue's own lease and
//! wait sweep, ends it.
//!
//! `ua serve` runs one sweep at startup, so runs a previous hub process left
//! behind are reconciled before new work arrives, then [`spawn_reaper`] runs
//! it every `Config::dispatch_reaper_interval()` seconds (a third of the
//! lease by default). [`reap_expired_leases`] is also callable directly.

use std::time::Duration;

use serde_json::{Value, json};
use ua_core::UaResult;

use super::{
    OUTCOME_UNKNOWN, Outcome, Run, after_seconds, classify_termination, executor,
    finalize_cancellation_with_class, halt, load_run, now, runs_where, states,
};
use crate::hub::Hub;

const ACTOR: &str = "lease-reaper";

/// Whether the run's lease has passed.
fn lapsed(run: &Run) -> bool {
    run.lease_expires_at
        .as_deref()
        .and_then(ua_core::time::parse_ts)
        .is_none_or(|exp| exp <= jiff::Timestamp::now())
}

/// `seen` as it is now, if it is still the same live attempt with no
/// cancellation and its lease has still passed. `None` when its supervisor
/// renewed it, or someone else ended it, since the sweep read it.
fn still_lapsed(c: &rusqlite::Connection, seen: &Run) -> UaResult<Option<Run>> {
    Ok(load_run(c, &seen.org_id, &seen.run_id)?.filter(|r| {
        r.fence == seen.fence
            && states::is_live(&r.state)
            && r.termination_outcome.is_none()
            && r.lease_expires_at.is_some()
            && lapsed(r)
    }))
}

/// Run one reaper sweep. Blocking: call it off the async runtime.
/// A hub job with no caller: it spans every organization, and each run is
/// cancelled, renewed or settled in its own organization (`run.org_id`).
pub fn reap_expired_leases(hub: &Hub) -> UaResult<Value> {
    let db = hub.db();

    // 1. Unfinished cancellations.
    let pending = db.read(|c| runs_where(c, "termination_outcome = 'requested'"))?;
    let mut reconciled = Vec::new();
    for run in pending {
        // A node-routed run is stopped through its node work item.
        let termination = match run.evidence_ref.as_deref().filter(|e| e.starts_with("node:")) {
            Some(ev) => db
                .write(|tx| crate::families::node_queue::cancel_for_run(tx, &run.org_id, ev, ACTOR))?
                .unwrap_or("unknown"),
            None => executor::terminate(&run),
        };
        let cessation = classify_termination(termination);
        let is_halt = halt::is_halted_run(&run)
            || db.read(|c| ua_store::dispatch_halt::active_run_halt(c, &run.org_id, &run.run_id))?.is_some();
        let res = db.write(|tx| {
            finalize_cancellation_with_class(
                tx,
                &run.org_id,
                &run.run_id,
                run.fence,
                ACTOR,
                if is_halt { "kill_switch" } else { "reaper" },
                if is_halt { halt::REASON_HALTED } else { "reconciled_cancellation" },
                is_halt.then_some(halt::CLASS_HALT),
                termination,
                cessation,
            )
        })?;
        reconciled.push(json!({ "run_id": run.run_id, "termination": termination, "cessation": cessation, "result": res }));
    }

    // 2. Active kill switch and expired leases (load all live runs once so step
    // 3 can reuse the same set to protect active run logs without a second query).
    let all_live = db.read(|c| runs_where(c, "state IN ('claimed','launched','running')"))?;
    let active_ids: std::collections::HashSet<String> = all_live.iter().map(|r| r.run_id.clone()).collect();
    let now_ts = jiff::Timestamp::now();
    let lease = hub.cfg().dispatch_lease_seconds.max(1);
    let (mut halted, mut reclaimed, mut renewed, mut failed) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for run in all_live {
        if run.termination_outcome.is_some() {
            continue;
        }
        // Consult the kill switch and run-scoped halts first: any live run
        // under an active global, org, or run halt terminates cleanly with
        // `dispatch_halted` (class `halt`), never renewed and never reclaimed
        // as `retryable`.
        if db.read(|c| ua_store::dispatch_halt::active_run_halt(c, &run.org_id, &run.run_id))?.is_some() {
            let termination = match run.evidence_ref.as_deref().filter(|e| e.starts_with("node:")) {
                Some(ev) => db
                    .write(|tx| crate::families::node_queue::cancel_for_run(tx, &run.org_id, ev, ACTOR))?
                    .unwrap_or("unknown"),
                None => executor::terminate(&run),
            };
            let cessation = classify_termination(termination);
            let res = db.write(|tx| {
                finalize_cancellation_with_class(
                    tx,
                    &run.org_id,
                    &run.run_id,
                    run.fence,
                    ACTOR,
                    "kill_switch",
                    halt::REASON_HALTED,
                    Some(halt::CLASS_HALT),
                    termination,
                    cessation,
                )
            })?;
            if res["ok"] == json!(true) {
                halted.push(json!({
                    "run_id": run.run_id,
                    "task_id": run.task_id,
                    "state": "cancelled",
                    "failure_reason": halt::REASON_HALTED,
                    "failure_class": halt::CLASS_HALT,
                    "termination": termination,
                    "cessation": cessation,
                }));
            }
            continue;
        }
        if run.lease_expires_at.is_none()
            || run.evidence_ref.as_deref().is_some_and(|e| e.starts_with("node:"))
        {
            continue;
        }
        if !lapsed(&run) {
            continue;
        }
        if executor::supervises(&run.run_id, run.fence) {
            let (rid, fence) = (run.run_id.clone(), run.fence);
            db.write(|tx| {
                tx.execute(
                    "UPDATE dispatch_runs SET lease_expires_at = ?3, updated_at = ?4 \
                     WHERE run_id = ?1 AND org_id = ?5 AND fence = ?2 AND termination_outcome IS NULL",
                    rusqlite::params![rid, fence, after_seconds(lease), now(), run.org_id],
                )?;
                Ok(())
            })?;
            renewed.push(json!({ "run_id": run.run_id }));
            continue;
        }
        // The list above may be stale by now: read the run again before
        // anything is signalled.
        let Some(run) = db.read(|c| still_lapsed(c, &run))? else { continue };
        let termination = executor::terminate(&run);
        let (state, reason) = match termination {
            "already_gone" => ("retryable", "lease_expired"),
            "killed" | "killed_orphan" => ("retryable", "lease_expired_orphan_killed"),
            _ => ("failed", OUTCOME_UNKNOWN),
        };
        let orphan_alive = state == "failed";
        let res = db.write(|tx| {
            // A renewal while the process was being judged wins too.
            if still_lapsed(tx, &run)?.is_none() {
                return Ok(json!({ "ok": false, "reason": "lease_renewed" }));
            }
            super::record_outcome(
                tx,
                Outcome {
                    org: &run.org_id,
                    run_id: &run.run_id,
                    fence: Some(run.fence),
                    state,
                    actor: ACTOR,
                    source: "reaper",
                    evidence: None,
                    failure_reason: Some(reason.into()),
                    failure_class: Some("lease".into()),
                    usage: None,
                    quota_signal: None,
                },
            )
        })?;
        if res["ok"] == json!(true) {
            let row = json!({
                "run_id": run.run_id, "task_id": run.task_id, "state": state, "failure_reason": reason,
                "termination": termination,
            });
            if orphan_alive { failed.push(row) } else { reclaimed.push(row) }
        }
    }

    // 3. Prune expired finished run logs (skipping any live runs).
    let pruned_logs = executor::prune_run_logs(hub.cfg(), &active_ids);

    // 4. Prune retained rows (messages, tool_calls, ended agent_sessions) per
    // org policy when retention is enabled (off by default). `event_log` is
    // append-only and never deleted.
    let retention_cfg = hub.cfg().retention.clone();
    let retention = if retention_cfg.any_enabled() {
        let sweep_now = ua_core::time::parse_ts(&hub.cfg().clock.now()).unwrap_or(now_ts);
        match db.write(move |tx| ua_store::retention::prune_retained(tx, sweep_now, &retention_cfg)) {
            Ok(summary) => summary,
            Err(e) => {
                tracing::warn!(error = %e, "retention prune sweep failed");
                ua_store::retention::RetentionSummary::default()
            }
        }
    } else {
        ua_store::retention::RetentionSummary::default()
    };

    Ok(json!({
        "reconciled": reconciled,
        "halted": halted,
        "renewed": renewed,
        "reclaimed": reclaimed,
        "failed": failed,
        "pruned_logs": pruned_logs,
        "retention": {
            "messages": retention.messages,
            "questions": retention.questions,
            "tool_calls": retention.tool_calls,
            "sessions": retention.sessions,
        },
    }))
}

/// Run one sweep off the async runtime, logging what it did. `ua serve`
/// calls it once before it starts serving.
pub async fn startup_sweep(hub: &Hub) {
    let h = hub.clone();
    match tokio::task::spawn_blocking(move || reap_expired_leases(&h)).await {
        Ok(Ok(v)) => {
            let n = |k: &str| v[k].as_array().map_or(0, Vec::len);
            tracing::info!(
                reconciled = n("reconciled"),
                reclaimed = n("reclaimed"),
                failed = n("failed"),
                pruned_logs = v["pruned_logs"].as_u64().unwrap_or(0),
                "dispatch startup sweep"
            );
        }
        Ok(Err(e)) => tracing::warn!(error = %e, "dispatch startup sweep failed"),
        Err(e) => tracing::warn!(error = %e, "dispatch startup sweep task failed"),
    }
}

/// Start the background reaper unless `dispatch_reaper_interval_s` is 0. It
/// stops when `ct` is cancelled, after any sweep in progress finishes.
pub fn spawn_reaper(
    hub: &Hub,
    ct: tokio_util::sync::CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    let secs = hub.cfg().dispatch_reaper_interval();
    if secs == 0 {
        return None;
    }
    let hub = hub.clone();
    Some(tokio::spawn(async move {
        // The first sweep is one period out: `ua serve` sweeps once itself
        // at startup ([`startup_sweep`]).
        let period = Duration::from_secs(secs);
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = ct.cancelled() => return,
                _ = tick.tick() => {}
            }
            let h = hub.clone();
            match tokio::task::spawn_blocking(move || reap_expired_leases(&h)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => tracing::warn!(error = %e, "dispatch lease reaper sweep failed"),
                Err(e) => tracing::warn!(error = %e, "dispatch lease reaper task failed"),
            }
        }
    }))
}
