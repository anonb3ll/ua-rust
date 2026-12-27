//! Links between code symbols and the tasks whose merges changed them
//! (`docs/graph.md`, "Code symbols").
//!
//! - **Queue** ([`matches`], [`queue`]): close-on-merge hands over every
//!   merged pull request; each task that links it gets one queued merge,
//!   whether or not the task can be closed.
//! - **Record** ([`record_pending`]): reads each queued merge outside any
//!   transaction ([`collect`]) and writes its links in one. It runs in the
//!   background after a merge is queued and after each poll, never inside a
//!   webhook's answer, and its failure never touches the task.
//! - **Read** ([`history`]): the `fs_symbol_history` tool.
//! - **Repair**: `coordination_manage` actions `code_links_withdraw` and
//!   `code_links_retry`, for the same callers as a real `queue_close_merged`.

mod collect;
pub mod history;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_graph::code_links::{self as graph, Caps, ChangeSet, Outcome};
use ua_store::WriteTx;
use ua_store::code_links::{self as store, MergeRecord, MergeState};

use crate::Hub;
use crate::families::github::client::full_sha;
use crate::registry::{Registry, ToolCtx};

/// Attempts at a merge whose failure may pass before an operator must retry it.
const MAX_ATTEMPTS: u32 = 3;
/// Merges recorded in one pass; the next pass takes the rest.
const MAX_PER_PASS: usize = 50;

/// The task's project is bound to no repository.
const REPO_UNBOUND: &str = "repo_unbound";
/// The task no longer exists.
const TASK_DELETED: &str = "task_deleted";
/// A graph limit has no room for the whole merge.
const GRAPH_QUOTA: &str = "graph_quota";
/// The database refused the read or the write; the log has the error.
const WRITE_FAILED: &str = "write_failed";

pub fn register(r: &mut Registry) {
    history::register(r);
}

/// A merge matched to a task: task id, full merge commit, pull request.
pub(crate) type Match = (i64, String, u64);

/// Queue `matches` in the caller's write transaction.
pub(crate) fn queue(tx: &mut WriteTx<'_>, org: &str, matches: &[Match]) -> UaResult<usize> {
    let mut queued = 0;
    for (task, commit, pr) in matches {
        queued += usize::from(graph::queue_merge(tx, org, *task, commit, *pr)?);
    }
    Ok(queued)
}

/// Record `org`'s queued merges in the background.
pub(crate) fn spawn_recording(hub: &Hub, org: &str) {
    let (hub, org) = (hub.clone(), org.to_string());
    tokio::spawn(async move {
        if let Err(e) = record_pending(&hub, &org, None).await {
            tracing::warn!(org = %org, error = %e, "code links were not recorded");
        }
    });
}

/// Which unrecorded merges an operator's retry takes.
#[derive(Debug, Clone, Copy)]
pub struct Retry {
    /// Only this task's merges.
    pub task_id: Option<i64>,
}

/// Whether a pass takes this merge. Without `retry`: one never attempted, or
/// one whose last failure may pass and that has attempts left.
fn eligible(r: &MergeRecord, retry: Option<Retry>) -> bool {
    match r.state {
        MergeState::Recorded | MergeState::Withdrawn => false,
        MergeState::Pending => true,
        MergeState::Skipped if retry.is_some() => true,
        MergeState::Skipped => {
            r.attempts < MAX_ATTEMPTS
                && matches!(
                    r.reason.as_deref(),
                    Some(collect::UNAVAILABLE | collect::FORGE_ERROR | WRITE_FAILED)
                )
        }
    }
}

/// The lock that keeps `org`'s passes apart. One organization's slow merges
/// never hold up another's.
fn pass_lock(org: &str) -> Arc<tokio::sync::Mutex<()>> {
    static PASSES: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>> = Mutex::new(BTreeMap::new());
    PASSES.lock().unwrap_or_else(PoisonError::into_inner).entry(org.to_string()).or_default().clone()
}

/// Record organization `org`'s unrecorded merges, one after another. Its
/// passes never overlap, so two triggers cannot read the same merge twice at
/// once. A merge that fails is recorded as skipped and the pass goes on.
/// Returns each merge taken and what became of it.
pub async fn record_pending(hub: &Hub, org: &str, retry: Option<Retry>) -> UaResult<Value> {
    let lock = pass_lock(org);
    let _pass = lock.lock().await;
    let (o, only) = (org.to_string(), retry.and_then(|r| r.task_id));
    let records = hub.db().read_async(move |c| store::merge_records(c, &o, only)).await?;
    let mut wanted: Vec<MergeRecord> = records.into_iter().filter(|r| eligible(r, retry)).collect();
    let remaining = wanted.len().saturating_sub(MAX_PER_PASS);
    wanted.truncate(MAX_PER_PASS);
    let mut merges = Vec::with_capacity(wanted.len());
    for r in wanted {
        let outcome = match record_one(hub, org, &r).await {
            Ok(outcome) => outcome,
            Err(e) => {
                tracing::warn!(org = %org, task_id = r.task_id, commit = %r.commit, error = %e,
                               "a merge's code links were not written");
                let (o, sha) = (org.to_string(), r.commit.clone());
                let noted = hub
                    .db()
                    .write_async(move |tx| graph::skip_merge(tx, &o, r.task_id, &sha, WRITE_FAILED))
                    .await;
                if let Err(e) = noted {
                    tracing::warn!(org = %org, task_id = r.task_id, error = %e, "nor was the failure recorded");
                }
                Err(WRITE_FAILED)
            }
        };
        let mut entry = json!({ "task_id": r.task_id, "commit": r.commit });
        match outcome {
            Ok(Outcome::Recorded { edges }) => {
                entry["outcome"] = json!("recorded");
                entry["links"] = json!(edges);
            }
            Ok(Outcome::AlreadyRecorded) => entry["outcome"] = json!("already_recorded"),
            Ok(Outcome::Withdrawn) => entry["outcome"] = json!("withdrawn"),
            Ok(Outcome::Quota) => {
                entry["outcome"] = json!("skipped");
                entry["reason"] = json!(GRAPH_QUOTA);
            }
            Err(reason) => {
                entry["outcome"] = json!("skipped");
                entry["reason"] = json!(reason);
            }
        }
        merges.push(entry);
    }
    Ok(json!({ "merges": merges, "remaining": remaining }))
}

/// Read one merge and write its links, or the reason there are none.
async fn record_one(hub: &Hub, org: &str, r: &MergeRecord) -> UaResult<Result<Outcome, &'static str>> {
    let (task_id, commit) = (r.task_id, r.commit.as_str());
    // The last attempt settles for what it can read.
    let insist = r.attempts + 1 < MAX_ATTEMPTS;
    let o = org.to_string();
    let (exists, repo) = hub.db().read_async(move |c| store::task_repo(c, &o, task_id)).await?;
    let read = match repo {
        _ if !exists => Err(TASK_DELETED),
        None => Err(REPO_UNBOUND),
        Some(repo) => collect::collect(hub, org, &repo, commit, r.pr, insist).await.map(|c| (repo, c)),
    };
    let (o, sha) = (org.to_string(), commit.to_string());
    let cfg = hub.cfg();
    let caps = Caps {
        max_nodes_per_org: cfg.graph_max_nodes_per_org,
        max_edges_per_org: cfg.graph_max_edges_per_org,
        max_live_edges_per_node: cfg.graph_max_live_edges_per_node,
    };
    hub.db()
        .write_async(move |tx| {
            let (repo, c) = match read {
                Ok(read) => read,
                Err(reason) => {
                    graph::skip_merge(tx, &o, task_id, &sha, reason)?;
                    return Ok(Err(reason));
                }
            };
            // The task or its binding may have changed while the merge was read.
            let (exists, bound) = store::task_repo(tx, &o, task_id)?;
            if !exists || bound.as_deref() != Some(repo.as_str()) {
                let reason = if exists { REPO_UNBOUND } else { TASK_DELETED };
                graph::skip_merge(tx, &o, task_id, &sha, reason)?;
                return Ok(Err(reason));
            }
            let set = ChangeSet {
                org_id: o.clone(),
                task_id,
                commit: sha.clone(),
                repo,
                committed_at: c.committed_at,
                evidence: c.evidence,
                files: c.files,
                skipped_paths: c.skipped_paths,
                changes: c.changes,
            };
            let outcome = graph::record_changes(tx, &set, caps)?;
            if outcome == Outcome::Quota {
                graph::skip_merge(tx, &o, task_id, &sha, GRAPH_QUOTA)?;
            }
            Ok(Ok(outcome))
        })
        .await
}

// --- operator actions ------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WithdrawArgs {
    /// The task the merge was wrongly matched to.
    pub task_id: i64,
    /// The full 40-character merge commit.
    pub commit: String,
    /// Why the match is wrong.
    pub reason: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetryArgs {
    /// Only this task's merges.
    pub task_id: Option<i64>,
}

pub(crate) fn require_operator(ctx: &ToolCtx, verb: &str) -> UaResult<()> {
    use ua_org::authz::{Authority, Authz};
    let org = &ctx.caller.org_id;
    crate::families::governance::verified_actor(&ctx.caller, verb)?;
    let hub_op = Authz::new(ctx.hub.cfg()).holds(
        &ctx.caller,
        &[Authority::Operator, Authority::LifecycleOperator],
        org,
    );
    if !hub_op && !ctx.org_operator(org)? {
        return Err(UaError::denied(
            "operator_required",
            format!("{verb} is for a lifecycle operator or a human"),
        ));
    }
    Ok(())
}

/// `coordination_manage(action="code_links_withdraw")`.
pub(crate) async fn withdraw(ctx: ToolCtx, a: WithdrawArgs) -> UaResult<Value> {
    require_operator(&ctx, "withdraw code links")?;
    let commit =
        full_sha(&a.commit).ok_or_else(|| UaError::invalid("commit must be the full 40-character id"))?;
    let reason = a.reason.trim();
    if reason.is_empty() || reason.len() > 500 {
        return Err(UaError::invalid("reason must be 1 to 500 bytes"));
    }
    let org = ctx.caller.org_id.clone();
    let reason = crate::families::plans::ledger_text(&org, reason);
    let (by, task_id, sha) = (ctx.caller.label.clone(), a.task_id, commit.clone());
    let (cfg, caller) = (ctx.hub.cfg().clone(), ctx.caller.clone());
    let closed = ctx
        .hub
        .db()
        .write_async(move |tx| {
            // An owner's authority is a row that may have changed since the check.
            if ua_org::authz::ordinary_person(&caller)
                && !ua_org::authz::holds_org_operator(tx, &cfg, &caller, &org)?
            {
                return Err(UaError::denied("operator_required", "withdrawing code links needs an operator"));
            }
            graph::withdraw(tx, &org, task_id, &sha, reason, &by)
        })
        .await?;
    Ok(json!({
        "task_id": a.task_id,
        "commit": commit,
        "withdrawn": true,
        "already_withdrawn": closed.is_none(),
        "links_closed": closed.unwrap_or(0),
    }))
}

/// `coordination_manage(action="code_links_retry")`.
pub(crate) async fn retry(ctx: ToolCtx, a: RetryArgs) -> UaResult<Value> {
    require_operator(&ctx, "retry code links")?;
    record_pending(&ctx.hub, &ctx.caller.org_id, Some(Retry { task_id: a.task_id })).await
}

// --- doctor ------------------------------------------------------------------------

/// What `system_doctor` says of organization `org`'s code links.
pub(crate) struct DoctorFacts {
    pub recorded: usize,
    /// Merges waiting for their first attempt.
    pub pending: usize,
    /// Merges whose last attempt was skipped, by reason.
    pub skipped: BTreeMap<String, usize>,
    pub links: i64,
    pub whole_file: i64,
    pub last_recorded_at: Option<String>,
}

pub(crate) fn doctor_facts(c: &Connection, org: &str) -> UaResult<DoctorFacts> {
    let mut f = DoctorFacts {
        recorded: 0,
        pending: 0,
        skipped: BTreeMap::new(),
        links: 0,
        whole_file: 0,
        last_recorded_at: None,
    };
    for r in store::merge_records(c, org, None)? {
        match r.state {
            MergeState::Recorded => {
                f.recorded += 1;
                f.links += r.symbols;
                f.whole_file += r.whole_file;
                f.last_recorded_at = f.last_recorded_at.max(Some(r.at));
            }
            MergeState::Pending => f.pending += 1,
            MergeState::Skipped => {
                *f.skipped.entry(r.reason.unwrap_or_else(|| "unknown".into())).or_default() += 1;
            }
            MergeState::Withdrawn => {}
        }
    }
    Ok(f)
}

impl DoctorFacts {
    pub(crate) fn detail(&self) -> String {
        let Some(last) = &self.last_recorded_at else {
            return format!(
                "no merge recorded yet; {} waiting{}; links come from merged pull requests that a task links",
                self.pending,
                self.skipped_text()
            );
        };
        let share = if self.links > 0 { self.whole_file * 100 / self.links } else { 0 };
        format!(
            "{} merge(s) recorded, {} link(s), {share}% to whole files, last at {last}; {} waiting{}",
            self.recorded,
            self.links,
            self.pending,
            self.skipped_text()
        )
    }

    fn skipped_text(&self) -> String {
        if self.skipped.is_empty() {
            return String::new();
        }
        let by: Vec<String> = self.skipped.iter().map(|(r, n)| format!("{r} {n}")).collect();
        format!("; skipped: {} (retry with coordination_manage code_links_retry)", by.join(", "))
    }
}
