//! Close-on-merge: a task whose work merged closes with the merge commit as
//! its evidence.
//!
//! A task is matched to a merged pull request only by an explicit link:
//!
//! - its `evidence_ref` names the PR (`https://<host>/<owner>/<name>/pull/<n>`
//!   or `<owner>/<name>#<n>`), or
//! - its notes carry a `closes: <owner>/<name>#<n>` marker (or `closes:`
//!   followed by the PR URL). Free text such as "blocked by owner/name#3"
//!   is never a match.
//!
//! A URL must name the configured GitHub web host (`github_web_host`, by
//! default `github.com` or the GHES host). Only links into the task
//! project's bound repository count, and the task's project must be bound to
//! the PR's repository. It closes only when nothing argues against it:
//!
//! - it links exactly one pull request in that repository (two are `ambiguous`),
//! - the PR merged into the project's merge branch: `github_merge_branches`
//!   for the project, else the repository's default branch. A PR merged
//!   anywhere else (a stacked PR into a feature branch) is ledgered as
//!   `agent.github.merged_to_non_default` and the task stays open,
//! - the PR did not merge before the task was created,
//! - it is unfinished and nobody is working it (no live claim, open or live
//!   dispatch run, pending delegation or node work),
//! - it is not human-gated (`operator-only`/`interactive-only` lane,
//!   `waiting_review`, a `[waiting-for: ...]` marker, red tier) and not in the
//!   `tracking` lane,
//! - it has no open descendants,
//! - when both are known, the PR's head branch is the task's recorded branch,
//! - the merge commit is a full 40-character SHA.
//!
//! Closing goes through the governed `task_update` (status `done`,
//! `evidence_ref` = the merge commit, one `[github: closed-on-merge ...]`
//! notes line), fenced on the task's `updated_at` as it was matched, so a
//! task edited in between is skipped. Each close appends an
//! `agent.github.closed_on_merge` event.
//!
//! Unless it is a dry run, every matched task's claimant and `next_owner`
//! hear that the PR merged: one `inform` from the hub service `pr-watch`
//! each, idempotent per (repository, PR, merge commit, task, recipient), so a
//! repeated poll or redelivery replays the first notice (`notify_merged`).
//!
//! Merged PRs come from three places: the webhook (`pull_request` closed and
//! merged), the poller (an open PR that left the open list and is merged),
//! and `coordination_manage(action="queue_close_merged")`, which looks every
//! PR that an unfinished task links up on GitHub. `dry_run` defaults to true
//! there and only reports; `dry_run=false` is for a lifecycle operator or a
//! human.
//!
//! Everything runs in one organization: the acting caller's
//! ([`close_merged`] takes it from the actor; the webhook and the poller act
//! as [`crate::families::github::github_caller_for`] the delivery's or the
//! poll's organization). Only that organization's bindings, tasks,
//! descendants and protections are read, only its tasks close, and
//! `queue_close_merged` looks PRs up with that organization's own token. A
//! repository two organizations bind is reconciled for each separately.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{Caller, UaError, UaResult};

use super::queue::{Row, descendants, is_active, protection, task_rows};
use crate::Hub;
use crate::families::github::client::{BoundRepo, GhError, GitHub, full_sha};
use crate::families::tasks::{emit, int_field, ledger_text, str_field};
use crate::registry::ToolCtx;
use ua_org::authz::{Authority, Authz};
use ua_store::handoff_bindings as handoff;

const CHANNEL: &str = "agent.github.closed_on_merge";
const OFF_BRANCH_CHANNEL: &str = "agent.github.merged_to_non_default";
/// Pull requests one on-demand pass looks up.
const LOOKUP_CAP: usize = 50;

/// A merged pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MergedPr {
    /// Lowercase `owner/name`.
    pub repo: String,
    pub number: u64,
    /// The merge commit, 40 hex.
    pub merge_sha: String,
    /// The PR's head commit (`pull_request.head.sha`), 40 hex, when reported.
    pub head_sha: Option<String>,
    /// The PR's head branch, when known.
    pub head_ref: Option<String>,
    /// The branch the PR merged into (`pull_request.base.ref`).
    pub base_ref: Option<String>,
    /// The repository's default branch, as the payload or API reported it.
    pub default_branch: Option<String>,
    /// When it merged (RFC 3339), when known.
    pub merged_at: Option<String>,
    pub url: String,
}

/// The configuration close-on-merge matches with.
#[derive(Debug, Clone)]
struct Rules {
    /// Lowercase web host PR URLs must name.
    host: String,
    /// Merge branch by project.
    branches: std::collections::BTreeMap<String, String>,
}

impl Rules {
    fn of(cfg: &ua_core::Config) -> Self {
        Rules { host: cfg.github_web_host(), branches: cfg.github_merge_branches.clone() }
    }
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseMergedArgs {
    /// Report what would close and write nothing (default true).
    pub dry_run: Option<bool>,
    /// Only this bound repository (`owner/name`).
    pub repo: Option<String>,
}

fn url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:https?://)?([a-z0-9.-]+\.[a-z]{2,}|localhost)(?::\d+)?/([a-z0-9_.-]+/[a-z0-9_.-]+)/pull/(\d{1,9})\b")
            .expect("valid regex")
    })
}

/// A `closes: <link>` marker in task notes.
fn marker_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(?:^|[^a-z0-9_-])closes:[ \t]*(\S+)").expect("valid regex"))
}

fn short_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^a-z0-9_./-])([a-z0-9_.-]+/[a-z0-9_.-]+)#(\d{1,9})\b").expect("valid regex")
    })
}

/// Pull requests as `(owner/name, number)`.
type PrLinks = BTreeSet<(String, u64)>;

/// Every pull request `text` links, as `(owner/name, number)`. A URL counts
/// only when it names `host`.
pub(crate) fn pr_links(text: &str, host: &str) -> BTreeSet<(String, u64)> {
    let mut out = BTreeSet::new();
    for c in url_re().captures_iter(text) {
        if let (Some(h), Some(repo), Some(n)) =
            (c.get(1), c.get(2), c.get(3).and_then(|n| n.as_str().parse::<u64>().ok()))
            && h.as_str().eq_ignore_ascii_case(host)
        {
            out.insert((repo.as_str().to_ascii_lowercase(), n));
        }
    }
    for c in short_re().captures_iter(text) {
        if let (Some(repo), Some(n)) = (c.get(1), c.get(2).and_then(|n| n.as_str().parse::<u64>().ok())) {
            out.insert((repo.as_str().to_ascii_lowercase(), n));
        }
    }
    out
}

/// The pull requests `closes:` markers in `notes` name.
pub(crate) fn closes_markers(notes: &str, host: &str) -> BTreeSet<(String, u64)> {
    let mut out = BTreeSet::new();
    for c in marker_re().captures_iter(notes) {
        if let Some(target) = c.get(1) {
            // The marker names one link: the token right after `closes:`.
            let token = target.as_str().trim_end_matches(['.', ',', ';', ')', ']']);
            out.extend(pr_links(&format!(" {token}"), host));
        }
    }
    out
}

/// The links a task's fields name: its `evidence_ref` and its notes'
/// `closes:` markers, each marked with where it was found.
fn links_of(evidence_ref: Option<&str>, notes: Option<&str>, host: &str) -> (PrLinks, PrLinks) {
    (pr_links(evidence_ref.unwrap_or_default(), host), closes_markers(notes.unwrap_or_default(), host))
}

/// The links that tie a task to a PR: its `evidence_ref` and its notes'
/// `closes:` markers, each marked with where it was found.
fn task_links(row: &Row, host: &str) -> (PrLinks, PrLinks) {
    let (evidence, notes) = (str_field(row, "evidence_ref"), str_field(row, "notes"));
    links_of(evidence, notes, host)
}

/// A merged pull request resolved to one task through the task's own PR link
/// (`evidence_ref` or `closes:` marker) — never through a handoff binding —
/// ignoring task state and protection, on the project's merge branch.
struct ResolvedMerge {
    task_id: i64,
    claimed_by: Option<String>,
    next_owner: Option<String>,
}

/// The one task a merged PR resolves to, when there is exactly one and the
/// merge is on the task's project merge branch with a full head and commit.
fn resolve_merge_task(
    conn: &rusqlite::Connection,
    org: &str,
    pr: &MergedPr,
    rules: &Rules,
) -> UaResult<Option<ResolvedMerge>> {
    let Some(head) = pr.head_sha.as_deref() else { return Ok(None) };
    if full_sha(head).is_none() || full_sha(&pr.merge_sha).is_none() {
        return Ok(None);
    }
    let mut found = Vec::new();
    for row in handoff::project_tasks_for_repo(conn, org, &pr.repo)? {
        let (evidence, markers) = links_of(row.evidence_ref.as_deref(), row.notes.as_deref(), &rules.host);
        if evidence.union(&markers).any(|(r, n)| *r == pr.repo && *n == pr.number) {
            found.push(row);
        }
    }
    if found.len() != 1 {
        return Ok(None);
    }
    let t = found.remove(0);
    let want = rules.branches.get(&t.project).cloned().or_else(|| pr.default_branch.clone());
    if want.is_none() || pr.base_ref.is_none() || want != pr.base_ref {
        return Ok(None);
    }
    Ok(Some(ResolvedMerge { task_id: t.id, claimed_by: t.claimed_by, next_owner: t.next_owner }))
}

/// Who hears about an unlinked release: its claimant and its `next_owner`,
/// once each, never the notice sender itself.
fn notice_recipients_for(claimed_by: Option<&str>, next_owner: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for label in [claimed_by, next_owner].into_iter().flatten().map(str::trim) {
        if !label.is_empty() && label != NOTICE_SENDER && !out.iter().any(|o| o == label) {
            out.push(label.to_string());
        }
    }
    out
}

/// The id of one unlinked-release notice: one per (task, PR, merge commit,
/// recipient), so a repeated delivery sends nothing more.
fn unlinked_notice_id(task: i64, repo: &str, pr: u64, merge: &str, recipient: &str) -> String {
    let raw = format!("handoff-unlinked:{repo}:{pr}:{merge}:t{task}:{recipient}");
    let id = raw.replacen('/', ":", 1);
    if id.len() <= 200 && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
    {
        return id;
    }
    use sha2::Digest;
    format!("handoff-unlinked:{}", hex::encode(sha2::Sha256::digest(raw.as_bytes())))
}

/// Organization `org`'s unfinished tasks in its projects bound to `repo`.
/// Another organization's tasks and bindings never join.
fn candidates(conn: &rusqlite::Connection, org: &str, repo: &str) -> UaResult<Vec<Row>> {
    task_rows(
        conn,
        "SELECT t.* FROM tasks t JOIN project_repo_bindings b ON b.org_id = ?2 AND b.project = t.project \
         WHERE t.org_id = ?2 AND lower(b.repo) = ?1 AND t.status IN ('open','doing','waiting_review','blocked') \
         ORDER BY t.id",
        [repo, org],
    )
}

/// One task's verdict for one merged PR.
fn assess(
    conn: &rusqlite::Connection,
    org: &str,
    row: &Row,
    pr: &MergedPr,
    now: jiff::Timestamp,
    rules: &Rules,
) -> UaResult<Option<Value>> {
    let (evidence, markers) = task_links(row, &rules.host);
    // Only links into the PR's (the project's bound) repository count, so a
    // mention of another repository's PR never makes a task ambiguous.
    let links: BTreeSet<(String, u64)> =
        evidence.union(&markers).filter(|(r, _)| *r == pr.repo).cloned().collect();
    let key = (pr.repo.clone(), pr.number);
    if !links.contains(&key) {
        return Ok(None);
    }
    let id = int_field(row, "id").unwrap_or_default();
    let in_evidence = evidence.contains(&key);
    let mut entry = json!({
        "task_id": id,
        "title": str_field(row, "title"),
        "status": str_field(row, "status"),
        "repo": pr.repo,
        "pr": pr.number,
        "pr_url": pr.url,
        "merge_sha": pr.merge_sha,
        "matched_by": if in_evidence { "evidence_ref" } else { "closes_marker" },
        "prior_evidence_ref": str_field(row, "evidence_ref"),
        "task_revision": str_field(row, "updated_at"),
        "base_ref": pr.base_ref,
        "claimed_by": str_field(row, "claimed_by"),
        "next_owner": str_field(row, "next_owner"),
    });
    if links.len() > 1 {
        entry["outcome"] = json!("ambiguous");
        entry["reason"] = json!(format!("the task links {} pull requests", links.len()));
        entry["candidates"] = json!(links.iter().map(|(r, n)| format!("{r}#{n}")).collect::<Vec<_>>());
        return Ok(Some(entry));
    }
    // The PR must have merged into the project's merge branch.
    let project = str_field(row, "project").unwrap_or("default");
    let want = rules.branches.get(project).cloned().or_else(|| pr.default_branch.clone());
    entry["merge_branch"] = json!(want);
    if want.is_none() || pr.base_ref.is_none() || want != pr.base_ref {
        entry["outcome"] = json!("merged_to_non_default");
        entry["reason"] = json!(format!(
            "the PR merged into {:?}, not the merge branch {:?}; the merge commit is not on it, so the task stays open",
            pr.base_ref.as_deref().unwrap_or("unknown"),
            want.as_deref().unwrap_or("unknown")
        ));
        return Ok(Some(entry));
    }
    let mut reasons = protection(conn, org, row, now)?;
    if let (Some(merged), Some(created)) = (
        pr.merged_at.as_deref().and_then(ua_core::time::parse_ts),
        str_field(row, "created_at").and_then(ua_core::time::parse_ts),
    ) && merged < created
    {
        reasons.push("the pull request merged before the task was created".into());
    }
    let open_children: Vec<String> = descendants(conn, org, id)?
        .iter()
        .filter(|c| is_active(c))
        .filter_map(|c| int_field(c, "id").map(|i| format!("#{i}")))
        .take(10)
        .collect();
    if !open_children.is_empty() {
        reasons.push(format!("open child task(s): {}", open_children.join(", ")));
    }
    if let (Some(branch), Some(head)) =
        (str_field(row, "branch").filter(|b| !b.trim().is_empty()), &pr.head_ref)
        && branch.trim() != head
    {
        reasons.push(format!("the PR's head branch {head:?} is not the task's branch {branch:?}"));
    }
    if full_sha(&pr.merge_sha).is_none() {
        reasons.push("the merge commit is not a full SHA".into());
    }
    if reasons.is_empty() {
        entry["outcome"] = json!("close");
    } else {
        entry["outcome"] = json!("blocked");
        entry["reason"] = json!(reasons.join("; "));
    }
    Ok(Some(entry))
}

/// Match `prs` to tasks of `actor`'s organization and, unless `dry_run`,
/// close the clear matches as `actor` through `task_update`.
pub(crate) async fn close_merged(
    hub: &Hub,
    actor: &Caller,
    prs: Vec<MergedPr>,
    dry_run: bool,
    merge_source: &'static str,
) -> UaResult<Value> {
    let considered = prs.len();
    let rules = Rules::of(hub.cfg());
    let org = actor.org_id.clone();
    let (forge_prs, forge_rules) = (prs.clone(), rules.clone());
    let o = org.clone();
    let matches: Vec<Value> = hub
        .db()
        .read_async(move |c| {
            let now = jiff::Timestamp::now();
            let mut out = Vec::new();
            for pr in &prs {
                for row in candidates(c, &o, &pr.repo)? {
                    if let Some(m) = assess(c, &o, &row, pr, now, &rules)? {
                        out.push(m);
                    }
                }
            }
            Ok(out)
        })
        .await?;
    // Resolve the forge links BEFORE any close runs: close_one replaces
    // `evidence_ref` with the merge commit and clears `next_owner`, so a
    // snapshot taken afterwards would lose the pull-request link (D4) and the
    // warning recipients (D9) of the very tasks this pass closes.
    let (o2, prs2) = (org.clone(), forge_prs.clone());
    let resolved: Vec<Option<ResolvedMerge>> = hub
        .db()
        .read_async(move |c| prs2.iter().map(|pr| resolve_merge_task(c, &o2, pr, &forge_rules)).collect())
        .await?;
    let (mut ambiguous, mut blocked, mut would_close, mut closed, mut skipped) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut off_branch = Vec::new();
    let mut seen = BTreeSet::new();
    for m in matches {
        match m["outcome"].as_str() {
            Some("ambiguous") => ambiguous.push(m),
            Some("blocked") => blocked.push(m),
            Some("merged_to_non_default") => off_branch.push(m),
            _ if !seen.insert(m["task_id"].as_i64()) => {}
            _ if dry_run => would_close.push(m),
            _ => {
                if ua_org::authz::ordinary_person(actor)
                    && !hub
                        .db()
                        .read(|c| ua_org::authz::holds_org_operator(c, hub.cfg(), actor, &actor.org_id))?
                {
                    return Err(UaError::denied(
                        "operator_required",
                        "queue_close_merged with dry_run=false is for a lifecycle operator or a human; a dry run is open to all",
                    ));
                }
                match close_one(hub, actor, &m).await {
                    Ok(()) => closed.push(m),
                    Err(e) => {
                        let mut m = m;
                        m["outcome"] = json!("skipped");
                        m["reason"] = json!(e.to_string());
                        skipped.push(m);
                    }
                }
            }
        }
    }
    if !dry_run && !off_branch.is_empty() {
        let (events, by, org) = (off_branch.clone(), actor.label.clone(), org.clone());
        let cfg = hub.cfg().clone();
        let actor_clone = actor.clone();
        hub.db()
            .write_async(move |tx| {
                if ua_org::authz::ordinary_person(&actor_clone)
                    && !ua_org::authz::holds_org_operator(tx, &cfg, &actor_clone, &org)?
                {
                    return Err(UaError::denied(
                        "operator_required",
                        "queue_close_merged with dry_run=false is for a lifecycle operator or a human; a dry run is open to all",
                    ));
                }
                for m in &events {
                    let payload = json!({
                        "org_id": org, "task_id": m["task_id"], "repo": text_of(&org, &m["repo"]), "pr": m["pr"],
                        "merge_sha": m["merge_sha"], "base_ref": text_of(&org, &m["base_ref"]),
                        "merge_branch": text_of(&org, &m["merge_branch"]),
                    });
                    emit(tx, &org, OFF_BRANCH_CHANNEL, payload, &by)?;
                }
                Ok(())
            })
            .await?;
    }
    // Pull requests merged on the forge: the task snapshot is the one taken
    // before the close loop; the merge row is written for every resolved merge
    // whether or not a handoff links, and the cited sealed binding is frozen
    // when it still stands (task #3221, docs/artifact-handoff.md).
    let mut forge_merges: Vec<Value> = Vec::new();
    let (mut handoff_notified, mut handoff_notice_errors) = (Vec::new(), Vec::new());
    let ledger_actor = ua_store::ledger::LedgerActor::of(actor);
    for (pr, r) in forge_prs.iter().zip(resolved.iter()) {
        let Some(r) = r else { continue };
        let task = r.task_id;
        let (claimed_by, next_owner) = (r.claimed_by.clone(), r.next_owner.clone());
        let head = pr.head_sha.clone().unwrap_or_default();
        if dry_run {
            let (o, repo, h, merge) = (org.clone(), pr.repo.clone(), head.clone(), pr.merge_sha.clone());
            let linked = hub
                .db()
                .read_async(move |c| handoff::forge_link_state(c, &o, task, &h, &repo, &merge))
                .await?;
            let mut entry = json!({
                "repo": pr.repo, "pr": pr.number, "task_id": task,
                "head": pr.head_sha, "merge_commit": pr.merge_sha,
                "handoff_linked": linked, "dry_run": true,
            });
            if !linked {
                entry["handoff_warning"] = json!(super::binding::UNLINKED_WARNING);
            }
            forge_merges.push(entry);
            continue;
        }
        let (o, repo, h, merge, by) =
            (org.clone(), pr.repo.clone(), head.clone(), pr.merge_sha.clone(), actor.label.clone());
        let (number, base_ref) = (pr.number, pr.base_ref.clone().unwrap_or_default());
        let (cfg_check, actor_check) = (hub.cfg().clone(), actor.clone());
        let outcome = ua_store::ledger::scope_actor(
            ledger_actor.clone(),
            hub.db().write_async(move |tx| {
                if ua_org::authz::ordinary_person(&actor_check)
                    && !ua_org::authz::holds_org_operator(tx, &cfg_check, &actor_check, &o)?
                {
                    return Err(UaError::denied(
                        "operator_required",
                        "queue_close_merged with dry_run=false is for a lifecycle operator or a human; a dry run is open to all",
                    ));
                }
                handoff::record_forge_merge(
                    tx,
                    task,
                    &handoff::ForgeMerge {
                        org: &o,
                        repo: &repo,
                        pr: number,
                        head: &h,
                        merge_commit: &merge,
                        base_ref: &base_ref,
                        merge_source,
                        by: &by,
                        now: &ua_core::time::now(),
                    },
                )
            }),
        )
        .await;
        let mut entry = json!({
            "repo": pr.repo, "pr": pr.number, "task_id": task,
            "head": pr.head_sha, "merge_commit": pr.merge_sha,
        });
        match outcome {
            Ok(out) => {
                entry["handoff_linked"] = json!(out.linked);
                entry["recorded"] = json!(out.recorded);
                if !out.linked {
                    entry["handoff_warning"] = json!(super::binding::UNLINKED_WARNING);
                    // Idempotent ids: a redelivery retries notices the first
                    // pass did not get to send and repeats nothing.
                    for to in notice_recipients_for(claimed_by.as_deref(), next_owner.as_deref()) {
                        let mid = unlinked_notice_id(task, &pr.repo, pr.number, &pr.merge_sha, &to);
                        let (o4, t2, id, body) =
                            (org.clone(), to.clone(), mid.clone(), super::binding::UNLINKED_WARNING);
                        let minimize = hub.cfg().retention.messages_days_for(&o4).is_some();
                        let res = hub
                            .db()
                            .write_async(move |tx| {
                                crate::families::messaging::send_system(
                                    tx,
                                    &o4,
                                    NOTICE_SENDER,
                                    &t2,
                                    None,
                                    &id,
                                    body,
                                    Some(task),
                                    minimize,
                                )
                            })
                            .await;
                        match res {
                            Ok(v) => handoff_notified.push(json!({
                                "task_id": task, "to_agent": to, "message_id": v["message_id"]
                            })),
                            Err(e) => handoff_notice_errors.push(json!({
                                "task_id": task, "to_agent": to, "error": e.to_string()
                            })),
                        }
                    }
                }
            }
            Err(e) => {
                if e.reason_code() == Some("operator_required") {
                    return Err(e);
                }
                tracing::warn!(task_id = task, error = %e, "forge merge row not recorded");
                entry["handoff_linked"] = json!(false);
                entry["error"] = json!(e.to_string());
            }
        }
        forge_merges.push(entry);
    }
    let (notified, notice_errors) = if dry_run {
        (Vec::new(), Vec::new())
    } else {
        let all: Vec<&Value> =
            closed.iter().chain(&skipped).chain(&ambiguous).chain(&blocked).chain(&off_branch).collect();
        notify_merged(hub, &org, &all).await
    };
    Ok(json!({
        "dry_run": dry_run,
        "prs_considered": considered,
        "notified": notified,
        "notice_errors": notice_errors,
        "forge_merges": forge_merges,
        "handoff_notified": handoff_notified,
        "handoff_notice_errors": handoff_notice_errors,
        "would_close": would_close,
        "closed": closed,
        "skipped": skipped,
        "ambiguous": ambiguous,
        "blocked": blocked,
        "merged_to_non_default": off_branch,
    }))
}

/// A text field of a match as an event of organization `org` carries it:
/// `null` outside the default organization (`ledger_text`).
fn text_of(org: &str, v: &Value) -> Value {
    match v.as_str() {
        Some(t) => ledger_text(org, t),
        None => Value::Null,
    }
}

/// The hub service that tells a task's people its pull request merged.
pub(crate) const NOTICE_SENDER: &str = "pr-watch";

/// Who hears that a task's pull request merged: its claimant and its
/// `next_owner`, once each, never the notice sender itself.
fn notice_recipients(m: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for key in ["claimed_by", "next_owner"] {
        if let Some(label) = m[key].as_str().map(str::trim).filter(|l| !l.is_empty())
            && label != NOTICE_SENDER
            && !out.iter().any(|o| o == label)
        {
            out.push(label.to_string());
        }
    }
    out
}

/// The notice's client id: one per (repository, PR, merge commit, task,
/// recipient), so a repeated poll, a webhook redelivery or an on-demand pass
/// over the same merge replays the first send instead of sending again.
/// Message ids allow letters, digits, `.`, `_`, `:` and `-` up to 200
/// characters; an id that would break either rule is replaced by the SHA-256
/// of its raw form.
fn notice_id(m: &Value, recipient: &str) -> String {
    let raw = format!(
        "pr-merged:{}:{}:{}:t{}:{recipient}",
        m["repo"].as_str().unwrap_or_default(),
        m["pr"].as_u64().unwrap_or_default(),
        m["merge_sha"].as_str().unwrap_or_default(),
        m["task_id"].as_i64().unwrap_or_default(),
    );
    // The repository's `/` is the one character mapped (to `:`); any other
    // character outside the allowed set, or an id over 200 characters, takes
    // the hash, so two labels that differ only there never share an id.
    let id = raw.replacen('/', ":", 1);
    if id.len() <= 200 && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
    {
        return id;
    }
    use sha2::Digest;
    format!("pr-merged:{}", hex::encode(sha2::Sha256::digest(raw.as_bytes())))
}

/// The notice body, in the shape the Python hub's pr-watch sent.
fn notice_body(m: &Value) -> String {
    let (url, id, sha) = (
        m["pr_url"].as_str().unwrap_or_default(),
        m["task_id"].as_i64().unwrap_or_default(),
        m["merge_sha"].as_str().unwrap_or_default(),
    );
    if m["outcome"] == "close" {
        return format!(
            "PR {url}, task #{id} merged as {sha}. The hub closed the task with the merge commit as its evidence."
        );
    }
    if m["outcome"] == "merged_to_non_default" {
        // Lead with where it merged: that commit is not on the merge branch,
        // so this is no close order.
        let (base, want) = (
            m["base_ref"].as_str().unwrap_or("an unknown branch"),
            m["merge_branch"].as_str().unwrap_or("unknown"),
        );
        return format!(
            "PR {url} merged into {base} as {sha}, not the merge branch {want}. Task #{id} stays open until its work lands on {want}."
        );
    }
    let mut body = format!("PR {url}, task #{id} merged as {sha}. Close the task once its proof is in.");
    if let Some(reason) = m["reason"].as_str().filter(|r| !r.trim().is_empty()) {
        let reason: String = reason.chars().take(300).collect();
        body.push_str(&format!(" It was not closed on merge: {reason}."));
    }
    body
}

/// Tell each matched task's claimant and `next_owner` that its pull request
/// merged, as [`NOTICE_SENDER`] in organization `org`. A failed send is
/// reported and never undoes a close.
async fn notify_merged(hub: &Hub, org: &str, matches: &[&Value]) -> (Vec<Value>, Vec<Value>) {
    let (mut sent, mut errors) = (Vec::new(), Vec::new());
    let mut seen = BTreeSet::new();
    for m in matches {
        let task = m["task_id"].as_i64();
        for to in notice_recipients(m) {
            let mid = notice_id(m, &to);
            if !seen.insert(mid.clone()) {
                continue;
            }
            let (o, t, id, body) = (org.to_string(), to.clone(), mid.clone(), notice_body(m));
            let minimize = hub.cfg().retention.messages_days_for(&o).is_some();
            let res = hub
                .db()
                .write_async(move |tx| {
                    crate::families::messaging::send_system(
                        tx,
                        &o,
                        NOTICE_SENDER,
                        &t,
                        None,
                        &id,
                        &body,
                        task,
                        minimize,
                    )
                })
                .await;
            match res {
                Ok(v) => sent.push(json!({ "task_id": task, "to_agent": to, "message_id": v["message_id"] })),
                Err(e) => errors.push(json!({ "task_id": task, "to_agent": to, "error": e.to_string() })),
            }
        }
    }
    (sent, errors)
}

async fn close_one(hub: &Hub, actor: &Caller, m: &Value) -> UaResult<()> {
    let id = m["task_id"].as_i64().unwrap_or_default();
    let sha = m["merge_sha"].as_str().unwrap_or_default().to_string();
    let prior = m["prior_evidence_ref"]
        .as_str()
        .filter(|p| !p.trim().is_empty())
        .map(|p| format!("; prior evidence_ref: {}", p.chars().take(200).collect::<String>()))
        .unwrap_or_default();
    let note = format!(
        "[github: closed-on-merge @ {}] PR {} merge_sha={sha} (matched by {}{prior})",
        ua_core::time::now(),
        m["pr_url"].as_str().unwrap_or_default(),
        m["matched_by"].as_str().unwrap_or_default(),
    );
    let mut args = json!({
        "id": id,
        "status": "done",
        "evidence_ref": sha,
        "append_note": note,
    });
    if let Some(rev) = m["task_revision"].as_str() {
        args["expected_updated_at"] = json!(rev);
    }
    crate::builtin_registry_shared().call(hub, actor, "task_update", args).await?;
    let org = actor.org_id.clone();
    let payload = json!({
        "org_id": org, "task_id": id, "repo": text_of(&org, &m["repo"]), "pr": m["pr"], "merge_sha": sha,
        "matched_by": m["matched_by"],
    });
    let by = actor.label.clone();
    hub.db().write_async(move |tx| emit(tx, &org, CHANNEL, payload, &by)).await
}

/// `coordination_manage(action="queue_close_merged")`: in the caller's
/// organization, with its bindings, its tasks and its own GitHub token.
pub(crate) async fn queue_close_merged(ctx: ToolCtx, a: CloseMergedArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let dry_run = a.dry_run.unwrap_or(true);
    if !dry_run {
        // Closing other agents' tasks in bulk is an operator act: a lifecycle
        // operator, a human, or the caller's organization's owner. Each close
        // is a task_update as them.
        crate::families::governance::verified_actor(&ctx.caller, "close merged tasks")?;
        let hub_op = Authz::new(ctx.hub.cfg()).holds(
            &ctx.caller,
            &[Authority::Operator, Authority::LifecycleOperator],
            &org,
        );
        if !hub_op && !ctx.org_operator(&org)? {
            return Err(UaError::denied(
                "operator_required",
                "queue_close_merged with dry_run=false is for a lifecycle operator or a human; a dry run is open to all",
            ));
        }
    }
    let host = ctx.hub.cfg().github_web_host();
    let only = a.repo.as_deref().map(crate::families::governance::normalize_repo).transpose()?;
    let (cfg, o) = (ctx.hub.cfg().clone(), org.clone());
    let gh = ctx
        .hub
        .db()
        .read_async(move |c| {
            GitHub::require_for(c, &cfg, &o).map_err(|e| match e {
                GhError::CredentialOff(_) => UaError::denied("github_credential_off", e.detail()),
                GhError::Unusable(_) => UaError::denied("github_credential_unusable", e.detail()),
                e => UaError::invalid(e.detail()),
            })
        })
        .await?;
    // Every PR an unfinished task in a bound project of the organization
    // links, in that repository.
    let wanted: Vec<(BoundRepo, u64)> = ctx
        .hub
        .db()
        .read_async(move |c| {
            let mut out: BTreeSet<(BoundRepo, u64)> = BTreeSet::new();
            for repo in BoundRepo::all(c, &org)? {
                if only.as_deref().is_some_and(|o| o != repo.as_str()) {
                    continue;
                }
                for row in candidates(c, &org, repo.as_str())? {
                    let (evidence, markers) = task_links(&row, &host);
                    for (r, n) in evidence.into_iter().chain(markers) {
                        if r == repo.as_str() {
                            out.insert((repo.clone(), n));
                        }
                    }
                }
            }
            Ok(out.into_iter().collect())
        })
        .await?;
    let truncated = wanted.len() > LOOKUP_CAP;
    let mut prs = Vec::new();
    let mut lookups = Vec::new();
    for (repo, n) in wanted.into_iter().take(LOOKUP_CAP) {
        match gh.get_json(&repo, &format!("pulls/{n}")).await {
            Ok(v) => match merged_from_api(repo.as_str(), &v) {
                Some(pr) => prs.push(pr),
                None => lookups.push(json!({ "repo": repo.as_str(), "pr": n, "merged": false })),
            },
            Err(e) => lookups.push(json!({ "repo": repo.as_str(), "pr": n, "error": e.detail() })),
        }
    }
    if !dry_run && ua_org::authz::ordinary_person(&ctx.caller) && !ctx.org_operator(&ctx.caller.org_id)? {
        return Err(UaError::denied(
            "operator_required",
            "queue_close_merged with dry_run=false is for a lifecycle operator or a human; a dry run is open to all",
        ));
    }
    let mut out = close_merged(&ctx.hub, &ctx.caller, prs, dry_run, "queue").await?;
    out["not_merged_or_failed"] = json!(lookups);
    out["truncated"] = json!(truncated);
    Ok(out)
}

/// A merged PR from a GitHub pull request object, else `None`.
pub(crate) fn merged_from_api(repo: &str, pr: &Value) -> Option<MergedPr> {
    let merged = pr["merged"].as_bool() == Some(true) || pr["merged_at"].as_str().is_some();
    if !merged {
        return None;
    }
    let number = pr["number"].as_u64()?;
    Some(MergedPr {
        repo: repo.to_ascii_lowercase(),
        number,
        merge_sha: full_sha(pr["merge_commit_sha"].as_str()?)?,
        head_sha: pr["head"]["sha"].as_str().and_then(full_sha),
        head_ref: pr["head"]["ref"].as_str().map(str::to_string),
        base_ref: pr["base"]["ref"].as_str().map(str::to_string),
        default_branch: pr["base"]["repo"]["default_branch"].as_str().map(str::to_string),
        merged_at: pr["merged_at"].as_str().map(str::to_string),
        url: pr["html_url"].as_str().map(str::to_string).unwrap_or_else(|| format!("{repo}#{number}")),
    })
}

#[cfg(test)]
mod tests {
    use super::{closes_markers, notice_id, pr_links};
    use serde_json::json;

    #[test]
    fn notice_ids_are_stable_valid_and_distinct() {
        let m = json!({ "repo": "owner/repo", "pr": 7, "merge_sha": "a".repeat(40), "task_id": 3 });
        let plain = notice_id(&m, "builder-1");
        assert_eq!(plain, format!("pr-merged:owner:repo:7:{}:t3:builder-1", "a".repeat(40)));
        assert_eq!(plain, notice_id(&m, "builder-1"), "the same merge and recipient give the same id");
        // Labels that differ only in a character the id cannot carry still differ.
        let (at, colon) = (notice_id(&m, "a@b"), notice_id(&m, "a:b"));
        assert_ne!(at, colon);
        let long = notice_id(&m, &"x".repeat(190));
        for id in [&plain, &at, &colon, &long] {
            assert!(id.len() <= 200, "{id}");
            assert!(
                id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-')),
                "{id}"
            );
        }
    }

    #[test]
    fn links_are_urls_or_short_references() {
        let found = pr_links(
            "see https://github.com/Owner/Repo/pull/12 and owner/other#7, not #9 or a/b/c#4 or path/x#\n\
             github.com/owner/repo/pull/12/files",
            "github.com",
        );
        let want: Vec<(String, u64)> = vec![("owner/other".into(), 7), ("owner/repo".into(), 12)];
        assert_eq!(found.into_iter().collect::<Vec<_>>(), want);
        assert!(pr_links("owner/repo#12345678901", "github.com").is_empty(), "absurd numbers are not links");
    }

    #[test]
    fn a_url_must_name_the_configured_host() {
        assert!(pr_links("https://evil.example.com/owner/repo/pull/3", "github.com").is_empty());
        assert_eq!(pr_links("https://GHE.example.com/owner/repo/pull/3", "ghe.example.com").len(), 1);
    }

    #[test]
    fn only_closes_markers_count_in_notes() {
        let notes = "blocked by owner/repo#3; see owner/repo#4\ncloses: owner/repo#5.\nCloses: https://github.com/owner/repo/pull/6\nencloses: owner/repo#8";
        let got: Vec<u64> = closes_markers(notes, "github.com").into_iter().map(|(_, n)| n).collect();
        assert_eq!(got, vec![5, 6]);
    }
}
