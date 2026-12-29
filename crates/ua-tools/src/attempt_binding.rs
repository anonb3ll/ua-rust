//! R5 run-attempt provenance resolution and cross-check helpers (`#3397` S2,
//! `docs/artifact-policy-attempt-binding.md` §2 R5 & §4.1).
//!
//! Resolves `(run_id, attempt, fence, binding_origin)` inside the SQLite write
//! transaction without ever guessing from "latest run":
//! 1. Verified run-bound session credential (`GrantBinding::DispatchRun`) ->
//!    `binding_origin = "run_credential"` (refuses stale fence, wrong task,
//!    non-live state, or conflicting explicit `run_id`).
//! 2. Caller-supplied `run_id` verified live (`claimed`/`launched`/`running`)
//!    for `(org_id, task_id)` -> `binding_origin = "live_run"`.
//! 3. Caller-supplied `run_id` that is already ended/fenced:
//!    - verified operator -> `binding_origin = "operator_cited"` (capped at
//!      `hub-assertion` offline),
//!    - non-operator -> refused with `run_attempt_not_live`.

use rusqlite::Connection;
use ua_core::{Caller, Config, UaError, UaResult};
use ua_org::authz::{Authority, Authz};
use ua_store::attempt_binding::{AttemptBinding, BindingOrigin, dispatch_run_facts};

use crate::families::agents::verified;
use crate::grant::{GrantBinding, SessionGrant};

fn is_verified_operator(conn: &Connection, cfg: &Config, caller: &Caller) -> UaResult<bool> {
    if verified(caller).is_none() {
        return Ok(false);
    }
    if Authz::new(cfg).holds(caller, &[Authority::Operator, Authority::LifecycleOperator], &caller.org_id) {
        return Ok(true);
    }
    ua_org::authz::holds_org_operator(conn, cfg, caller, &caller.org_id)
}

/// Resolve a caller's own attempt provenance for `task_id` inside a write
/// transaction, given the active `SessionGrant` (if any) and optional caller-
/// supplied `explicit_run_id`.
pub(crate) fn resolve_for_write(
    conn: &Connection,
    cfg: &Config,
    caller: &Caller,
    grant: Option<&SessionGrant>,
    task_id: i64,
    explicit_run_id: Option<&str>,
) -> UaResult<Option<AttemptBinding>> {
    let org = caller.org_id.as_str();
    let explicit = explicit_run_id.map(str::trim).filter(|s| !s.is_empty());

    // 1. Run-scoped session credential always takes precedence and must match.
    if let Some(GrantBinding::DispatchRun { run_id, fence }) = grant.map(|g| &g.binding) {
        if let Some(req_rid) = explicit
            && req_rid != run_id
        {
            return Err(UaError::denied(
                "run_attempt_mismatch",
                format!(
                    "caller credential is bound to dispatch run {run_id:?}, which disagrees with explicit \
                     run_id {req_rid:?}"
                ),
            ));
        }
        let run = dispatch_run_facts(conn, org, run_id)?.ok_or_else(|| {
            UaError::denied("run_attempt_not_live", format!("dispatch run {run_id:?} not found"))
        })?;
        if run.task_id != task_id {
            return Err(UaError::denied(
                "run_attempt_mismatch",
                format!("dispatch run {run_id:?} belongs to task {}, not task {task_id}", run.task_id),
            ));
        }
        if !run.is_live() || run.fence != *fence {
            return Err(UaError::denied(
                "run_attempt_not_live",
                format!(
                    "dispatch run {run_id:?} (state={}, fence={}) is no longer live at credential fence {fence}",
                    run.state, run.fence
                ),
            ));
        }
        return Ok(Some(AttemptBinding {
            run_id: run.run_id,
            attempt: run.attempt,
            fence: run.fence,
            binding_origin: BindingOrigin::RunCredential,
        }));
    }

    // 2. Caller-supplied explicit `run_id`.
    let Some(rid) = explicit else {
        return Ok(None);
    };
    let run = dispatch_run_facts(conn, org, rid)?.ok_or_else(|| {
        UaError::denied(
            "run_attempt_not_live",
            format!("dispatch run {rid:?} was not found in this organization"),
        )
    })?;
    if run.task_id != task_id {
        return Err(UaError::denied(
            "run_attempt_mismatch",
            format!("dispatch run {rid:?} belongs to task {}, not task {task_id}", run.task_id),
        ));
    }
    if run.is_live() {
        return Ok(Some(AttemptBinding {
            run_id: run.run_id,
            attempt: run.attempt,
            fence: run.fence,
            binding_origin: BindingOrigin::LiveRun,
        }));
    }

    // Ended / fenced run: only a verified operator may cite it, marked `operator_cited`.
    if is_verified_operator(conn, cfg, caller)? {
        return Ok(Some(AttemptBinding {
            run_id: run.run_id,
            attempt: run.attempt,
            fence: run.fence,
            binding_origin: BindingOrigin::OperatorCited,
        }));
    }
    Err(UaError::denied(
        "run_attempt_not_live",
        format!(
            "dispatch run {rid:?} is {}, not live; only a verified operator may cite an ended run",
            run.state
        ),
    ))
}

/// Carry forward a revision's attempt binding onto an authorization or merge:
/// preserves `OperatorCited` so an operator citation is never silently promoted
/// to `CarriedFromRevision`.
fn carried(mut b: AttemptBinding) -> AttemptBinding {
    if b.binding_origin != BindingOrigin::OperatorCited {
        b.binding_origin = BindingOrigin::CarriedFromRevision;
    }
    b
}

/// Reconcile an explicit caller-resolved attempt binding with an optional
/// authorization binding (`auth_source`) and zero or more frozen revision /
/// handoff bindings (`revision_sources`). Every present source must agree
/// identically on `(run_id, attempt, fence)`, else fails closed with
/// `run_attempt_mismatch`.
///
/// Origin precedence:
/// - If any participating source is `OperatorCited`, the merged origin stays
///   `OperatorCited` (never promoted to `CarriedFromRevision` or `LiveRun`).
/// - Else if the caller presented a `RunCredential` or `LiveRun`, preserve it.
/// - Else if a frozen deliverable revision or handoff binding is among
///   `revision_sources`, stamp `CarriedFromRevision`.
/// - Else (`auth_source` is the only source, e.g. `policy_authorization_record`
///   cited a live run with no bound revision), preserve `auth_source`'s own
///   origin rather than falsely stamping `CarriedFromRevision`.
pub(crate) fn reconcile_bindings(
    caller_resolved: Option<AttemptBinding>,
    auth_source: Option<AttemptBinding>,
    revision_sources: &[Option<AttemptBinding>],
) -> UaResult<Option<AttemptBinding>> {
    let mut all: Vec<AttemptBinding> = Vec::new();
    if let Some(c) = caller_resolved.clone() {
        all.push(c);
    }
    if let Some(a) = auth_source.clone() {
        all.push(a);
    }
    let has_revision_source = revision_sources.iter().any(Option::is_some);
    for s in revision_sources.iter().flatten() {
        all.push(s.clone());
    }
    let Some(first) = all.first().cloned() else {
        return Ok(None);
    };
    for other in &all[1..] {
        if !first.same_attempt(other) {
            return Err(UaError::denied(
                "run_attempt_mismatch",
                format!(
                    "attempt bindings disagree: ({}, attempt {}, fence {}) vs ({}, attempt {}, fence {})",
                    first.run_id, first.attempt, first.fence, other.run_id, other.attempt, other.fence
                ),
            ));
        }
    }
    let any_operator_cited = all.iter().any(|b| b.binding_origin == BindingOrigin::OperatorCited);
    let binding_origin = if any_operator_cited {
        BindingOrigin::OperatorCited
    } else if let Some(c) = caller_resolved {
        c.binding_origin
    } else if has_revision_source {
        carried(first.clone()).binding_origin
    } else if let Some(a) = auth_source {
        a.binding_origin
    } else {
        carried(first.clone()).binding_origin
    };
    Ok(Some(AttemptBinding {
        run_id: first.run_id,
        attempt: first.attempt,
        fence: first.fence,
        binding_origin,
    }))
}
