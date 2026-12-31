//! Plan starts (`docs/plan-starts.md`, `#3491`): with the click that approves
//! a work proposal's items, a hub owner may also approve **one** start of each
//! item's planned run. The plan's lead then dispatches those tasks itself.
//!
//! This is not a grant. Each start is an ordinary one-shot `dispatch_task`
//! approval over the exact canonical payload, plus a `plan_starts` row
//! ([`ua_store::plan_starts`]) that is the authority over it. The approval is
//! written with the lead as requester and the owner as resolver, so every
//! other path that reads approvals sees what it always sees; the row decides
//! whether it may be spent, by whom, and until when.
//!
//! - **Approving** ([`Offer`], [`approve`]): the owner is shown a preview of
//!   everything that would run and sends back its digest. The decision
//!   recomputes the preview inside its write transaction and refuses
//!   (`plan_start_preview_changed`) when anything moved.
//! - **Spending** ([`authority`], [`check_args`], [`end_if_drifted`],
//!   [`check_gate`]): only the lead, as itself, with every argument passed and
//!   equal to what was approved. A wrong argument is refused and changes
//!   nothing; a changed fact ends the start for good. Neither ever parks a new
//!   approval request.
//! - **Claiming** ([`claim_drift`]): the node's claim checks the same facts
//!   again, so a stop, an expiry or an edit between the start and the claim
//!   cancels the queued work.
//! - **Ending** ([`work_proposal_starts_stop`], [`sweep`]): a stop revokes the
//!   unspent approvals and cancels work no node has claimed. A running run is
//!   listed, not killed: `dispatch_cancel` stops it.

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ua_core::{Caller, Config, UaError, UaResult};
use ua_store::WriteTx;
use ua_store::plan_starts::{self as store, PlanStart};

use super::proposals::{self, Clean, Decision, Proposal};
use super::{lifecycle, now};
use crate::approvals::{self, GateOutcome};
use crate::families::dispatch::{self, StartInput, TaskArgs};
use crate::families::node_queue::{self, NodeRow};
use crate::families::{agents, messaging, tasks};
use crate::people::UiSessionFence;
use crate::registry::ToolCtx;

/// The most starts one decision may approve.
const MAX_STARTS: usize = 10;
/// The most runs of one plan that may be live at once.
const MAX_LIVE_PER_PLAN: i64 = 2;
const DEFAULT_VALID_HOURS: i64 = 8;
const MAX_VALID_HOURS: i64 = 24;
const TOOL: &str = "dispatch_task";
const SWEEP_ACTOR: &str = "plan-starts-sweep";
/// Who tells a lead that its plan's starts were approved.
const SENDER: &str = "hub-plans";

// --- approving --------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartsIn {
    /// `preview_sha256` of the `work_proposal_start_preview` the approver was
    /// shown for the same decisions.
    pub expected_preview_sha256: String,
    /// Hours the starts stay usable: 1-24 (default 8), as previewed.
    pub valid_hours: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewArgs {
    /// The proposal.
    pub proposal_id: String,
    /// The decisions `work_proposal_decide` would get; the approved items'
    /// starts are previewed.
    pub decisions: Vec<Decision>,
    /// Hours the starts stay usable: 1-24 (default 8).
    pub valid_hours: Option<i64>,
}

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn digest(v: &Value) -> String {
    sha256_hex(&ua_core::canonical::to_string(v))
}

/// The approver's proof, read outside the transaction: a verified hub owner
/// acting from their own browser in the default organization, whose profile
/// may resolve approvals. The same proof `approval_resolve` asks of an owner
/// who approves their own start.
pub(super) struct OwnerProof {
    fence: UiSessionFence,
    caller: Caller,
    user_id: String,
}

impl OwnerProof {
    pub(super) fn of(ctx: &ToolCtx) -> UaResult<OwnerProof> {
        if !ctx.hub.cfg().plan_start_approval_enabled {
            return Err(UaError::denied(
                "plan_starts_disabled",
                "approving starts with a plan is switched off (plan_start_approval_enabled = false)",
            ));
        }
        let refusal = || {
            UaError::denied(
                "plan_start_owner_session_required",
                "only a hub owner signed in to the Control Center may approve a plan's starts",
            )
        };
        let caller = ctx.caller.clone();
        let user_id = ua_org::authz::person_user_id(&caller).ok_or_else(refusal)?.to_string();
        let fence = crate::people::current_ui_session().ok_or_else(refusal)?;
        if caller.org_id != ua_core::DEFAULT_ORG
            || fence.org_id != ua_core::DEFAULT_ORG
            || fence.user_id != user_id
            || !fence.direct_owner_dispatch_self_approve
            || !caller.enforce_profile
        {
            return Err(refusal());
        }
        if !ctx.allows_tool("approval_resolve") {
            return Err(UaError::denied(
                "plan_start_profile_denied",
                "this profile may not resolve approvals, so it cannot approve a plan's starts",
            ));
        }
        Ok(OwnerProof { fence, caller, user_id })
    }

    /// The proof again, on the deciding transaction.
    fn recheck(&self, c: &Connection, cfg: &Config) -> UaResult<()> {
        crate::people::require_live_hub_owner_session(c, cfg, &self.fence)
    }
}

/// One start as approved: its item and what was resolved for it.
struct Planned {
    idx: i64,
    worker: String,
    worker_id: String,
    node: String,
    node_id: String,
    backend: String,
    cwd: String,
    timeout_s: i64,
    contract_digest: String,
    launch_digest: String,
}

/// Everything a plan approval would start, and the digest of what is shown.
pub(super) struct Offer {
    planned: Vec<Planned>,
    lead: String,
    lead_id: String,
    policy_digest: String,
    lease_s: u64,
    valid_hours: i64,
    pub(super) shown: Value,
}

fn valid_hours(cfg: &Config, asked: Option<i64>) -> UaResult<i64> {
    let ceiling = MAX_VALID_HOURS.min(cfg.approval_pass_ttl_hours.floor() as i64);
    if ceiling < 1 {
        return Err(UaError::invalid(
            "approval_pass_ttl_hours is under one hour, so no plan start can be approved",
        ));
    }
    match asked {
        None => Ok(DEFAULT_VALID_HOURS.min(ceiling)),
        Some(h) if (1..=ceiling).contains(&h) => Ok(h),
        Some(_) => Err(UaError::invalid(format!("valid_hours must be 1-{ceiling}"))),
    }
}

/// What a node start is launched from, as one digest: the node by id, its
/// owner, the backend, its code, everything it advertises and its folders.
/// A re-registration that changes any of it changes the digest.
fn launch_digest(row: &NodeRow, node_id: &str, backend: &str) -> String {
    let fact = |k: &str| row.facts.get(k).cloned().unwrap_or(Value::Null);
    digest(&json!({
        "org_id": row.org_id,
        "node_id": node_id,
        "node": row.node,
        "agent": row.agent,
        "agent_id": row.agent_id,
        "backend": backend,
        "backends": fact("backends"),
        "harnesses": fact("harnesses"),
        "code_sha": fact("code_sha"),
        "worktree_roots": fact("worktree_roots"),
    }))
}

/// A live agent's `(label, id)` read by label, or why it cannot take part.
fn live_agent(
    c: &Connection,
    cfg: &Config,
    org: &str,
    label: &str,
) -> UaResult<Result<String, &'static str>> {
    let Some(id) = agents::holder_id(c, org, label)? else { return Ok(Err("not_registered")) };
    if ua_org::authz::is_revoked_agent(cfg, label) {
        return Ok(Err("revoked"));
    }
    Ok(match lifecycle::stopped(c, org, label, Some(&id))?.map(|s| s.code()) {
        Some("agent_terminated") => Err("terminated"),
        Some("agent_retired") => Err("retired"),
        // A pause is lifted again; it blocks the spend, not the start.
        _ => Ok(id),
    })
}

/// Resolve what approving `items` of `p` would also start. Reads only, so the
/// preview and the decision build it the same way.
pub(super) fn offer(
    c: &Connection,
    cfg: &Config,
    proof: &OwnerProof,
    org: &str,
    p: &Proposal,
    items: &[(i64, Clean)],
    asked_hours: Option<i64>,
) -> UaResult<Offer> {
    proof.recheck(c, cfg)?;
    let valid_hours = valid_hours(cfg, asked_hours)?;
    if items.is_empty() {
        return Err(UaError::invalid("approve at least one item to approve its start"));
    }
    if items.len() > MAX_STARTS {
        return Err(UaError::invalid(format!("one decision may approve at most {MAX_STARTS} starts")));
    }
    // The lead is the agent that filed the plan, by the id recorded then.
    let lead_id = store::proposer_agent_id(c, org, &p.id)?.ok_or_else(|| {
        UaError::denied(
            "plan_needs_agent_lead",
            "no registered, verified agent filed this plan as itself, so nobody could start its tasks; approve the items \
             and start them from the Agents page",
        )
    })?;
    let lead = p.proposer.clone();
    let live = live_agent(c, cfg, org, &lead)?;
    if live.as_deref() != Ok(lead_id.as_str()) {
        return Err(UaError::denied(
            "plan_lead_unavailable",
            format!("the agent that filed this plan is not available any more ({lead})"),
        ));
    }
    let policy = crate::policy_binding::resolve_live_fresh(c, cfg)?;
    crate::policy_binding::require_captured_if_configured(cfg, &policy)?;
    let lease_s = cfg.dispatch_lease_seconds.max(1);
    let mut planned = Vec::new();
    let mut starts = Vec::new();
    for (idx, item) in items {
        let Some(run) = item.planned_run.as_ref() else {
            return Err(UaError::invalid(format!(
                "item {idx} has no planned run; give it one, or approve it without a start"
            )));
        };
        let text = |k: &str| run.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
        let (worker, node, backend, cwd) = (text("agent"), text("node"), text("backend"), text("cwd"));
        let timeout_s = run.get("timeout_s").and_then(Value::as_i64).unwrap_or(node_queue::DEFAULT_TIMEOUT_S);
        let worker_id = live_agent(c, cfg, org, &worker)?.map_err(|why| {
            UaError::denied("plan_worker_unavailable", format!("item {idx}: agent {worker:?} is {why}"))
        })?;
        if worker_id == lead_id {
            return Err(UaError::denied(
                "plan_lead_is_worker",
                format!("item {idx}: the plan's lead cannot be approved to start itself"),
            ));
        }
        let (row, backend, cwd, cwd_realpath) =
            dispatch::node_route(c, cfg, org, &node, &worker, Some(&backend), Some(&cwd), &Map::new())?;
        let node_id = row
            .node_id
            .clone()
            .ok_or_else(|| UaError::conflict(format!("node {:?} has no id; register it again", row.node)))?;
        let launch_digest = launch_digest(&row, &node_id, &backend);
        let notes = proposals::task_notes(p, *idx, item);
        let prompt = dispatch::node_prompt_text("{task_id}", &item.title, &notes, "{run_id}", &row.node);
        starts.push(json!({
            "index": idx,
            "title": item.title,
            "agent": worker,
            "agent_id": worker_id,
            "node": row.node,
            "node_id": node_id,
            "backend": backend,
            "cwd": cwd,
            "cwd_realpath": cwd_realpath,
            "timeout_s": timeout_s,
            "contract_digest": item.digest,
            "launch_digest": launch_digest,
            "prompt": prompt,
        }));
        planned.push(Planned {
            idx: *idx,
            worker,
            worker_id,
            node: row.node.clone(),
            node_id,
            backend,
            cwd,
            timeout_s,
            contract_digest: item.digest.clone(),
            launch_digest,
        });
    }
    let mut shown = json!({
        "proposal_id": p.id,
        "lead": lead,
        "lead_agent_id": lead_id,
        "approver": proof.caller.label,
        "approver_user_id": proof.user_id,
        "valid_hours": valid_hours,
        "lease_seconds": lease_s,
        "max_live_per_plan": MAX_LIVE_PER_PLAN,
        "review": "every result comes back to the approver",
        "policy_digest": policy.digest,
        "starts": starts,
    });
    let sha = digest(&shown);
    shown["preview_sha256"] = json!(sha);
    Ok(Offer { planned, lead, lead_id, policy_digest: policy.digest, lease_s, valid_hours, shown })
}

/// [`offer`] on the deciding transaction, refused unless it is byte for byte
/// what the approver was shown.
pub(super) fn offer_as_shown(
    c: &Connection,
    cfg: &Config,
    proof: &OwnerProof,
    org: &str,
    p: &Proposal,
    items: &[(i64, Clean)],
    asked: &StartsIn,
) -> UaResult<Offer> {
    let offer = offer(c, cfg, proof, org, p, items, asked.valid_hours)?;
    if offer.shown["preview_sha256"].as_str() != Some(asked.expected_preview_sha256.trim()) {
        return Err(UaError::conflict_code(
            "plan_start_preview_changed",
            "what would start is no longer what was shown; read the new preview and decide again. Nothing was \
             approved",
        ));
    }
    Ok(offer)
}

/// Approve the start of item `idx`, whose task `task_id` was just created in
/// this transaction.
#[allow(clippy::too_many_arguments)]
pub(super) fn approve(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    proof: &OwnerProof,
    org: &str,
    proposal_id: &str,
    offer: &Offer,
    idx: i64,
    task_id: i64,
) -> UaResult<()> {
    let Some(plan) = offer.planned.iter().find(|p| p.idx == idx) else {
        return Err(UaError::internal(format!("item {idx} was approved without its previewed start")));
    };
    let args = TaskArgs {
        task_id,
        agent: plan.worker.clone(),
        harness: None,
        prompt: None,
        lease_seconds: Some(offer.lease_s as i64),
        node: Some(plan.node.clone()),
        backend: Some(plan.backend.clone()),
        node_timeout_s: Some(plan.timeout_s),
        node_cwd: Some(plan.cwd.clone()),
        review_on_finish: Some(true),
        reviewer_user_id: Some(proof.user_id.clone()),
    };
    let task = tasks::require_task(tx, org, task_id)?;
    let notes = proposals::task_contract(tx, org, task_id)?
        .ok_or_else(|| UaError::internal(format!("task {task_id} was created without its contract")))?;
    let start = dispatch::resolve_start(
        tx,
        cfg,
        &proof.caller,
        StartInput {
            args: &args,
            agent: &plan.worker,
            lease: offer.lease_s,
            node: Some(&plan.node),
            node_timeout: plan.timeout_s,
            harness: None,
            task: &task,
            notes: &notes,
        },
    )?;
    let ts = now();
    let expires_at = ua_core::time::parse_ts(&ts)
        .and_then(|t| t.checked_add(jiff::SignedDuration::from_hours(offer.valid_hours)).ok())
        .map(ua_core::time::format_ts)
        .ok_or_else(|| UaError::internal("could not compute the starts' expiry"))?;
    let payload = approvals::canonical_payload(&start.payload);
    let payload_sha256 = approvals::payload_sha256(TOOL, &start.payload);
    let transport = approvals::transport_name(&proof.caller);
    let new = store::NewPlanStart {
        org_id: org,
        proposal_id,
        idx,
        task_id,
        lead: (&offer.lead, &offer.lead_id),
        worker: (&plan.worker, &plan.worker_id),
        owner: (&proof.caller.label, &proof.user_id),
        node: (&plan.node, &plan.node_id),
        cwd: &plan.cwd,
        contract_digest: &plan.contract_digest,
        payload: &payload,
        payload_sha256: &payload_sha256,
        launch_digest: &plan.launch_digest,
        policy_digest: &offer.policy_digest,
        transport: &transport,
        now: &ts,
        expires_at: &expires_at,
    };
    let approval_id = approvals::insert_plan_start(tx, cfg, &proof.caller, &new)?;
    store::insert(tx, &new, approval_id)?;
    if let Some(s) = store::for_approval(tx, org, approval_id)? {
        store::append_event(
            tx,
            org,
            "start_approved",
            store::event(&s, "active", None),
            &proof.caller.label,
        )?;
    }
    Ok(())
}

/// Tell the lead, in the deciding transaction, that the starts of `task_ids`
/// are its to spend. Nothing starts by itself, so without this the approval
/// would wait until the lead happened to read its plan again. The message
/// grants nothing: `dispatch_task` checks the approved rows, not this text.
pub(super) fn tell_lead(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    proof: &OwnerProof,
    org: &str,
    proposal_id: &str,
    offer: &Offer,
    task_ids: &[i64],
) -> UaResult<()> {
    let Some(first) = task_ids.first() else { return Ok(()) };
    let tasks = task_ids.iter().map(|id| format!("#{id}")).collect::<Vec<_>>().join(", ");
    let body = format!(
        "{} approved plan {proposal_id} and one start of each of these tasks: {tasks}. The starts are yours for \
         {} h. Read their `start_args` with coordination_manage(action=\"work_proposal_get\", \
         params={{\"proposal_id\": \"{proposal_id}\"}}) and call dispatch_task with exactly those arguments, \
         once each. This message itself approves nothing.",
        proof.caller.label, offer.valid_hours
    );
    messaging::send_system(
        tx,
        org,
        SENDER,
        &offer.lead,
        None,
        &format!("plan-starts-{first}"),
        &body,
        None,
        cfg.retention.messages_days_for(org).is_some(),
    )?;
    Ok(())
}

/// `coordination_manage(action="work_proposal_start_preview")`: exactly what
/// approving these items with their starts would allow. Writes nothing.
pub(crate) async fn work_proposal_start_preview(ctx: ToolCtx, a: PreviewArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    proposals::approver(&ctx, None)?;
    let proof = OwnerProof::of(&ctx)?;
    proposals::check_decisions(&a.decisions)?;
    let cfg = ctx.hub.cfg().clone();
    ctx.hub
        .db()
        .read_async(move |c| {
            let (p, items) = proposals::approved_items(c, &org, &a.proposal_id, &a.decisions)?;
            Ok(json!({ "preview": offer(c, &cfg, &proof, &org, &p, &items, a.valid_hours)?.shown }))
        })
        .await
}

// --- spending ---------------------------------------------------------------------

/// The refusal for a start that cannot be used any more.
pub(crate) fn ended_error(task_id: i64, state: &str, reason: Option<&str>) -> UaError {
    let why = reason.map(|r| format!(": {r}")).unwrap_or_default();
    UaError::denied(
        "plan_start_ended",
        format!(
            "the approved start of task {task_id} cannot be used ({state}{why}); file a new plan, or ask the owner \
             to start it"
        ),
    )
}

/// Who may dispatch `agent` on `task_id`: the agent itself or an operator
/// (`None`), or the lead of an approved plan holding that task's unspent
/// start (`Some`). While a lead holds one, it is the only way that lead may
/// start the task, even when it is an operator too.
pub(crate) fn authority(
    c: &Connection,
    cfg: &Config,
    caller: &Caller,
    agent: &str,
    task_id: i64,
    run_credential: bool,
) -> UaResult<Option<PlanStart>> {
    let lead_id = (!ua_org::authz::person(caller) && !ua_org::authz::anonymous(caller))
        .then(|| caller.actor_agent_id(&caller.label))
        .flatten();
    let start = match lead_id {
        Some(id) => store::for_lead(c, &caller.org_id, task_id, id)?,
        None => None,
    };
    match start {
        Some(s) if s.state == "active" => {
            if run_credential || caller.oauth.is_some() {
                return Err(UaError::denied(
                    "plan_start_credential",
                    "a plan's start is spent by its lead's own identity, not by a run credential or an OAuth sign-in",
                ));
            }
            Ok(Some(s))
        }
        Some(s) => match dispatch::check_agent_or_operator(c, cfg, caller, TOOL, agent, None) {
            Ok(()) => Ok(None),
            Err(_) => Err(ended_error(task_id, &s.state, s.state_reason.as_deref())),
        },
        None => dispatch::check_agent_or_operator(c, cfg, caller, TOOL, agent, None).map(|()| None),
    }
}

fn approved_payload(c: &Connection, s: &PlanStart) -> UaResult<Option<Value>> {
    Ok(store::approval_facts(c, &s.org_id, s.approval_id)?
        .and_then(|a| serde_json::from_str(&a.payload).ok()))
}

/// The arguments that spend a start: each one passed, none left to a default,
/// so a policy rule over an argument always sees it.
fn start_args(payload: &Value) -> Value {
    let mut m = Map::new();
    for k in ["task_id", "agent", "node", "backend", "node_cwd", "node_timeout_s", "lease_seconds"] {
        m.insert(k.into(), payload.get(k).cloned().unwrap_or(Value::Null));
    }
    for k in ["review_on_finish", "reviewer_user_id"] {
        m.insert(k.into(), payload.get(k).cloned().unwrap_or(Value::Null));
    }
    Value::Object(m)
}

/// Refuse arguments that are not exactly the approved ones. The start stays
/// usable: the lead may retry with `start_args` from `work_proposal_get`.
pub(crate) fn check_args(c: &Connection, s: &PlanStart, a: &TaskArgs) -> UaResult<()> {
    let presented = serde_json::to_value(a).map_err(|e| UaError::internal(e.to_string()))?;
    let Some(payload) = approved_payload(c, s)? else {
        return Err(ended_error(s.task_id, "void", Some("approval_unreadable")));
    };
    let changed = approvals::changed_fields(&start_args(&payload), &presented);
    if changed.is_empty() {
        return Ok(());
    }
    Err(UaError::denied(
        "plan_start_binding_changed",
        format!(
            "the call is not the start that was approved (different or missing: {}); pass exactly the start_args \
             work_proposal_get shows. No new approval was requested",
            changed.join(", ")
        ),
    ))
}

/// Why `s` may not be used any more, if it may not. `claiming` is the node's
/// second check, on a start already spent whose work has not begun.
fn drift(
    c: &Connection,
    cfg: &Config,
    s: &PlanStart,
    claiming: bool,
) -> UaResult<Option<(&'static str, String)>> {
    let void = |why: &str| Ok(Some(("void", why.to_string())));
    let org = s.org_id.as_str();
    if !cfg.plan_start_approval_enabled {
        return void("switched_off");
    }
    if let Some(marked) = &s.state_reason {
        return void(marked);
    }
    let left = |t: &str| ua_core::time::parse_ts(t).is_some_and(|e| e > jiff::Timestamp::now());
    if !left(&s.expires_at) || approvals::pass_expired(cfg, Some(&s.created_at)) {
        return Ok(Some(("expired", "expired".into())));
    }
    if !claiming {
        match store::approval_facts(c, org, s.approval_id)? {
            Some(a) if a.status == "approved" => {}
            Some(a) => return void(&format!("approval_{}", a.status)),
            None => return void("approval_missing"),
        }
    }
    // The policy that was live at the approval still is.
    let policy = crate::policy_binding::resolve_live_fresh(c, cfg)?;
    if !policy.digest.eq_ignore_ascii_case(&s.policy_digest) {
        return void("policy_changed");
    }
    if crate::policy_binding::require_captured_if_configured(cfg, &policy).is_err() {
        return void("policy_uncaptured");
    }
    // The people and agents are still who they were.
    if !crate::people::is_hub_owner(c, cfg, &s.owner_user_id)? {
        return void("approver_not_owner");
    }
    if live_agent(c, cfg, org, &s.lead_label)?.as_deref() != Ok(s.lead_agent_id.as_str()) {
        return void("lead_changed");
    }
    if live_agent(c, cfg, org, &s.worker_label)?.as_deref() != Ok(s.worker_agent_id.as_str()) {
        return void("worker_changed");
    }
    // The task is still the approved work, in the approved place.
    match proposals::task_contract(c, org, s.task_id) {
        Ok(Some(_)) => {}
        Ok(None) => return void("contract_changed"),
        Err(e) if e.reason_code() == Some("contract_mismatch") => return void("contract_changed"),
        Err(e) => return Err(e),
    }
    if !proposals::item_is_approved(c, org, &s.proposal_id, s.idx, s.task_id, &s.contract_digest)? {
        return void("plan_changed");
    }
    let Some(task) = store::task_facts(c, org, s.task_id)? else { return void("task_missing") };
    if !matches!(task.status.as_str(), "open" | "doing") || task.parked {
        return void("task_closed");
    }
    if task.worktree_path.as_deref() != Some(s.cwd.as_str()) {
        return void("task_folder_changed");
    }
    if task.next_owner.as_deref() != Some(s.worker_label.as_str()) {
        return void("task_owner_changed");
    }
    if !claiming && task.runs > 0 {
        return void("task_already_started");
    }
    // The node is still the one that was shown.
    let Some(row) = node_queue::load_node(c, org, &s.node)? else { return void("node_missing") };
    let backend = match approved_payload(c, s)?.as_ref().and_then(|p| p.get("backend")) {
        Some(Value::String(b)) => b.clone(),
        _ => return void("approval_unreadable"),
    };
    if row.retired
        || row.node_id.as_deref() != Some(s.node_id.as_str())
        || launch_digest(&row, &s.node_id, &backend) != s.launch_digest
    {
        return void("node_changed");
    }
    Ok(None)
}

/// End `s` when a fact it depends on changed. The caller commits the ending
/// together with its refusal.
pub(crate) fn end_if_drifted(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    s: &PlanStart,
    by: &str,
) -> UaResult<Option<(&'static str, String)>> {
    let Some((state, reason)) = drift(tx, cfg, s, false)? else { return Ok(None) };
    store::end(tx, s, state, &reason, by, &now())?;
    Ok(Some((state, reason)))
}

/// End `s` when what would run is not what was approved, though every
/// argument is: something the call resolves changed.
pub(crate) fn end_if_payload_changed(
    tx: &mut WriteTx<'_>,
    s: &PlanStart,
    payload: &Value,
    by: &str,
) -> UaResult<Option<(&'static str, String)>> {
    if approvals::payload_sha256(TOOL, payload) == s.payload_sha256 {
        return Ok(None);
    }
    let changed =
        approved_payload(tx, s)?.map(|old| approvals::changed_fields(&old, payload)).unwrap_or_default();
    let reason = format!("run_changed ({})", changed.join(", "));
    store::end(tx, s, "void", &reason, by, &now())?;
    Ok(Some(("void", reason)))
}

/// Refuse, for now, a start that would overlap live work.
pub(crate) fn check_busy(c: &Connection, s: &PlanStart) -> UaResult<()> {
    let live = store::live_around(c, s)?;
    let wait = |code: &str, why: String| {
        Err(UaError::conflict_code(
            code,
            format!("{why}; the start stays approved, try again when it is done"),
        ))
    };
    if live.worker > 0 {
        return wait("plan_start_worker_busy", format!("{} already has a run", s.worker_label));
    }
    if live.folder > 0 {
        return wait("plan_start_folder_busy", "another run is using this folder".into());
    }
    if live.plan >= MAX_LIVE_PER_PLAN {
        return wait("plan_start_limit", format!("{} runs of this plan are live", live.plan));
    }
    Ok(())
}

/// After the approval gate: a plan start must have consumed its own approval,
/// and nothing else may have consumed a plan start's. An error rolls the
/// whole transaction back, including anything the gate parked.
pub(crate) fn check_gate(
    c: &Connection,
    org: &str,
    plan: Option<&PlanStart>,
    outcome: &GateOutcome,
) -> UaResult<()> {
    match (plan, outcome) {
        (Some(s), GateOutcome::Pass { approval_id }) if *approval_id == s.approval_id => Ok(()),
        (Some(s), _) => Err(UaError::denied(
            "plan_start_binding_changed",
            format!("the start of task {} did not match its own approval; nothing was requested", s.task_id),
        )),
        (None, GateOutcome::Pass { approval_id }) if store::for_approval(c, org, *approval_id)?.is_some() => {
            Err(UaError::denied(
                "plan_start_binding_changed",
                "this approval belongs to a plan's start and only its lead may spend it",
            ))
        }
        (None, _) => Ok(()),
    }
}

/// A run of `task_id` was just recorded: spend the plan start behind it, and
/// end any other unspent start of the task.
pub(crate) fn run_created(
    tx: &mut WriteTx<'_>,
    caller: &Caller,
    plan: Option<&PlanStart>,
    task_id: i64,
    run_id: &str,
) -> UaResult<()> {
    let ts = now();
    if let Some(s) = plan {
        store::mark_spent(tx, s, run_id, &ts)?;
        let mut payload = store::event(s, "spent", None);
        payload["run_id"] = json!(run_id);
        store::append_event(tx, &s.org_id, "start_spent", payload, &caller.label)?;
    }
    for other in store::active_for_task(tx, &caller.org_id, task_id)? {
        store::end(tx, &other, "void", "task_already_started", &caller.label, &ts)?;
    }
    Ok(())
}

// --- claiming ---------------------------------------------------------------------

/// The node's second check of the plan start behind a queued run: why the
/// work may not begin, if it may not.
pub(crate) fn claim_drift(
    c: &Connection,
    cfg: &Config,
    org: &str,
    run_id: &str,
) -> UaResult<Option<(PlanStart, String)>> {
    let Some(s) = store::for_run(c, org, run_id)? else { return Ok(None) };
    if s.state != "spent" {
        let why = s.state_reason.clone().unwrap_or_else(|| s.state.clone());
        return Ok(Some((s, why)));
    }
    Ok(drift(c, cfg, &s, true)?.map(|(_, why)| (s, why)))
}

// --- ending -----------------------------------------------------------------------

/// The serve sweep: end every unspent start whose facts changed or whose time
/// is up, so no approval stays listed that nobody can use.
pub(crate) fn sweep(tx: &mut WriteTx<'_>, cfg: &Config) -> UaResult<usize> {
    let mut ended = 0;
    for s in store::active(tx)? {
        match end_if_drifted(tx, cfg, &s, SWEEP_ACTOR) {
            Ok(Some(_)) => ended += 1,
            Ok(None) => {}
            // A policy file that cannot be read now: the spend refuses too.
            Err(e) => tracing::warn!(error = %e, start = s.id, "plan start could not be checked"),
        }
    }
    Ok(ended)
}

/// A person revoked a start's approval directly: its start ends with it.
pub(crate) fn approval_revoked(tx: &mut WriteTx<'_>, org: &str, approval_id: i64, by: &str) -> UaResult<()> {
    if let Some(s) = store::for_approval(tx, org, approval_id)? {
        store::settle(tx, &s, "stopped", "approval_revoked", by, &now())?;
    }
    Ok(())
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StopArgs {
    /// The proposal.
    pub proposal_id: String,
    /// Why, at most 500 characters.
    pub reason: Option<String>,
}

/// `coordination_manage(action="work_proposal_starts_stop")`: end every start
/// of a plan that has not begun. Works while the switch is off.
pub(crate) async fn work_proposal_starts_stop(ctx: ToolCtx, a: StopArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let who = proposals::approver(&ctx, None)?;
    proposals::require_decider(&ctx, &org)?;
    let reason = super::clean_reason(a.reason.as_deref(), None)?;
    let caller = ctx.caller.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            crate::families::tasks::require_org(tx, &org)?;
            let p = proposals::load(tx, &org, &a.proposal_id)?;
            let ts = now();
            let (mut stopped, mut cancelled, mut running) = (Vec::new(), Vec::new(), Vec::new());
            for s in store::for_proposal(tx, &org, &p.id)? {
                match s.state.as_str() {
                    "active" => {
                        approvals::revoke_plan_start(tx, &caller, &s, &reason)?;
                        store::settle(tx, &s, "stopped", "stopped", &who, &ts)?;
                        stopped.push(s.task_id);
                    }
                    "spent" => {
                        let run_id = s.run_id.clone().unwrap_or_default();
                        match store::item_of_run(tx, &org, &run_id)? {
                            Some((item, status)) if status == "queued" => {
                                store::stop_spent(tx, &s, "stopped", &who, &ts)?;
                                node_queue::cancel_item(
                                    tx,
                                    &org,
                                    &item,
                                    &who,
                                    "the plan's starts were stopped",
                                )?;
                                cancelled.push(json!({ "task_id": s.task_id, "run_id": run_id }));
                            }
                            Some((_, status)) if status == "claimed" => {
                                running.push(json!({ "task_id": s.task_id, "run_id": run_id }));
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            if !stopped.is_empty() || !cancelled.is_empty() {
                store::append_event(
                    tx,
                    &org,
                    "starts_stopped",
                    json!({ "proposal_id": p.id, "stopped": stopped.len(), "cancelled": cancelled.len(),
                            "running": running.len() }),
                    &who,
                )?;
            }
            Ok(json!({
                "ok": true,
                "proposal_id": p.id,
                "stopped_tasks": stopped,
                "cancelled": cancelled,
                "running": running,
                "starts": public(tx, &org, &p.id)?,
            }))
        })
        .await
}

// --- reads ------------------------------------------------------------------------

/// A proposal's starts for `work_proposal_get`, with the exact arguments that
/// spend each unspent one.
pub(super) fn public(c: &Connection, org: &str, proposal_id: &str) -> UaResult<Vec<Value>> {
    store::for_proposal(c, org, proposal_id)?
        .iter()
        .map(|s| {
            let args = match s.state.as_str() {
                "active" => approved_payload(c, s)?.map(|p| start_args(&p)),
                _ => None,
            };
            Ok(json!({
                "index": s.idx,
                "task_id": s.task_id,
                "approval_id": s.approval_id,
                "lead": s.lead_label,
                "agent": s.worker_label,
                "node": s.node,
                "state": s.state,
                "state_reason": s.state_reason,
                "run_id": s.run_id,
                "expires_at": s.expires_at,
                "start_args": args,
            }))
        })
        .collect()
}
