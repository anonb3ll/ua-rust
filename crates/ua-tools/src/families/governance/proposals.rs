//! Batch work proposals with frozen authority.
//!
//! An agent files a proposal of 1-50 work items; a human operator approves
//! or rejects each item; every approved item becomes one task.
//!
//! - **Authority**: any verified identity may file (an agent as itself; a
//!   human for anyone). Only a verified human caller may decide (the
//!   `approval_resolve` rule); an `approver` named by the caller grants
//!   nothing and must match the caller when given. Only the proposer may
//!   withdraw, and only while nothing is decided.
//! - **Item states**: `pending` -> `approved` | `rejected` | `withdrawn`
//!   (`approving` exists only in data from the original hub, where approval
//!   spanned two transactions; `work_proposal_recover` settles it). The
//!   operator may edit an item while approving it; the contract frozen is the
//!   edited one (`filed_digest` keeps the digest as filed). The proposal's
//!   status rolls up from its items.
//! - **Frozen contract**: `contract_digest` is SHA-256 over the canonical
//!   JSON of the item's title, notes and scope. The spawned task's notes
//!   start with the contract block: the item notes, then
//!   `[proposal: <id>#<index>]`, `[contract: <digest>]`, `[scope: <json>]`,
//!   `[reporting: <mode>]` and the closing delimiter `[end contract]`.
//!   Every path that hands the task out re-checks the block with
//!   [`check_contract`] and refuses (`contract_mismatch`) when the item, the
//!   task title or the block drifted, or when a task an approval spawned
//!   lost its markers altogether: `task_claim`, `task_update` into `doing`,
//!   `dispatch_task` (local and node-routed), `dispatch_resume` and every
//!   node enqueue bound to the task.
//! - **The work order is the block, nothing after it.** Lines appended after
//!   `[end contract]` (the hub's `claimed-by:` line, an `append_note`
//!   progress note) do not break the check, but they are not part of the
//!   approved work: a prompt the hub builds from the task (`dispatch_task`
//!   without `prompt`) carries the block only, and a claimant reading the
//!   notes treats anything after the delimiter as commentary, never as
//!   instructions.
//!
//! An approval creates its task and marks the item approved in one write
//! transaction. Every transition appends an `agent.work_proposal.*` event in
//! the same transaction; payloads carry ids, statuses and digests only (and
//! no digest for another organization's proposal, [`ledger_digest`]).
//!
//! **Organizations.** A proposal and its items carry the `org_id` of the
//! caller that filed them, and every read and write is the caller's
//! organization's: another organization's proposal answers exactly as a
//! missing one. An approved item's task is created in the proposal's
//! organization, and the contract check reads only the task organization's
//! items. Deciding also needs the organization half of authority
//! (`ua_org::authz`), which admits only the default organization today, so
//! another organization's proposals can be filed, read and withdrawn but not
//! yet decided (`org_mismatch`).

use std::collections::BTreeSet;

use regex::Regex;
use rusqlite::{Connection, OptionalExtension, Row, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{UaError, UaResult};
use ua_org::authz::{Authority, Authz};
use ua_store::{EventInput, Procedure, SchemaPart, WriteTx, ledger};

use super::{now, plan_starts};
use crate::families::agents::verified;
use crate::families::dispatch::{NODE_PROMPT_MAX_NOTES_CHARS, validate_safe_posix_path};
use crate::families::node_queue::{DEFAULT_TIMEOUT_S, MAX_TIMEOUT_S, NODE_BACKENDS};
use crate::families::nodes::validate_node_name;
use crate::families::tasks::{NewTask, PRIORITIES, check_slug, insert_task, ledger_text, require_org};
use crate::registry::ToolCtx;

/// `organization.v1.tools.proposals`: `org_id` on `work_proposals` and
/// `work_proposal_items` (existing rows filled with the default organization,
/// whose proposals they all were) and their generated `*_org_exists` /
/// `*_org_immutable` triggers. No key rebuild: a proposal id is a
/// hub-generated `wp_<uuid12>`, never chosen by a caller, and an item's key
/// `(proposal_id, idx)` is led by it. Applied after the governance parts and
/// `tasks.v2.org_scope`.
pub const PROPOSALS_TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.tools.proposals", &["work_proposals", "work_proposal_items"]);

/// `governance.v4.proposals_org_scope`: items move to their proposal's
/// organization (every proposal stays in the default organization); indexes
/// led by `org_id` for the proposal list and for the contract check's lookup
/// of the item that spawned a task; and triggers that keep an item's
/// proposal and its spawned task inside the item's organization
/// (`task_id` has no foreign key, and the proposal's foreign key alone would
/// accept another organization's proposal). The backfill drops the generated
/// `work_proposal_items_org_immutable` trigger for its one `UPDATE` and puts
/// the same trigger back, in this part's transaction.
pub const PROPOSALS_ORG_SCOPE: SchemaPart = SchemaPart {
    name: "governance.v4.proposals_org_scope",
    sql: concat!(
        "
DROP TRIGGER work_proposal_items_org_immutable;
UPDATE work_proposal_items
SET org_id = (SELECT p.org_id FROM work_proposals p WHERE p.id = work_proposal_items.proposal_id)
WHERE EXISTS (
    SELECT 1 FROM work_proposals p
    WHERE p.id = work_proposal_items.proposal_id AND p.org_id IS NOT work_proposal_items.org_id
);
",
        crate::families::continuity::org_immutable!("work_proposal_items"),
        "
CREATE INDEX IF NOT EXISTS idx_work_proposals_org_status ON work_proposals(org_id, status, created_at);
CREATE INDEX IF NOT EXISTS idx_work_proposal_items_org_task ON work_proposal_items(org_id, task_id)
    WHERE task_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS work_proposal_items_org_parent BEFORE INSERT ON work_proposal_items
WHEN EXISTS (SELECT 1 FROM work_proposals WHERE id = NEW.proposal_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'proposal or task belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS work_proposal_items_org_parent_update
BEFORE UPDATE OF proposal_id, task_id ON work_proposal_items
WHEN EXISTS (SELECT 1 FROM work_proposals WHERE id = NEW.proposal_id AND org_id IS NOT NEW.org_id)
  OR EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'proposal or task belongs to another organization'); END;
"
    ),
};

/// `governance.v6.proposal_planned_run`: optional `goal` on `work_proposals`
/// and optional `planned_run_json` on `work_proposal_items` (task `#3490`,
/// Part B step 1). Strictly additive nullable columns; existing rows get
/// `NULL` and keep their `contract_digest` byte for byte.
pub const PROPOSAL_PLANNED_RUN_PART: SchemaPart = SchemaPart {
    name: "governance.v6.proposal_planned_run",
    sql: "
ALTER TABLE work_proposals ADD COLUMN goal TEXT;
ALTER TABLE work_proposal_items ADD COLUMN planned_run_json TEXT;
",
};

const STATUSES: [&str; 5] = ["pending", "approving", "approved", "rejected", "withdrawn"];
const REPORTING_MODES: [&str; 2] = ["final_only", "milestones"];
const MAX_ITEMS: usize = 50;
const MAX_TITLE: usize = 200;
const MAX_GOAL: usize = 2000;
const MAX_NOTES: usize = 8000;
const MAX_FILES: usize = 200;
const MAX_PATH: usize = 500;
const MAX_REPO: usize = 200;
const MAX_LIST: i64 = 200;
const DEFAULT_STALE_S: i64 = 300;

// --- canonical form and digest --------------------------------------------------

/// Compact JSON with sorted keys (the original hub's canonical form).
fn canonical(v: &Value) -> String {
    ua_core::canonical::to_string(v)
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScopeIn {
    /// Repository the work touches, at most 200 characters.
    pub repo: Option<String>,
    /// Paths the work touches (deduplicated and sorted), at most 200.
    pub files: Option<Vec<String>>,
}

fn scope_value(s: Option<&ScopeIn>) -> UaResult<Value> {
    let Some(s) = s else { return Ok(json!({ "files": [], "repo": null })) };
    if let Some(r) = &s.repo
        && (r.trim().is_empty() || r.chars().count() > MAX_REPO)
    {
        return Err(UaError::invalid(format!(
            "scope.repo must be a non-empty string of at most {MAX_REPO} chars"
        )));
    }
    let mut files = BTreeSet::new();
    for f in s.files.iter().flatten() {
        if f.trim().is_empty() || f.chars().count() > MAX_PATH {
            return Err(UaError::invalid(format!(
                "each scope.files entry must be a non-empty string of at most {MAX_PATH} chars"
            )));
        }
        files.insert(f.clone());
    }
    if files.len() > MAX_FILES {
        return Err(UaError::invalid(format!("scope.files may list at most {MAX_FILES} paths")));
    }
    Ok(json!({ "files": files.into_iter().collect::<Vec<_>>(), "repo": s.repo }))
}

fn scope_from_value(v: &Value) -> ScopeIn {
    ScopeIn {
        repo: v.get("repo").and_then(Value::as_str).map(str::to_string),
        files: v
            .get("files")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlannedRunIn {
    /// Agent slug to run the task (sets `next_owner` on approval).
    pub agent: String,
    /// Node name that will execute the task.
    pub node: String,
    /// Agent backend on the node (as in `dispatch_task`; not `acceptance` or `command`).
    pub backend: String,
    /// Safe absolute POSIX working directory on the node (sets `worktree_path` on approval).
    pub cwd: String,
    /// Run timeout in seconds, 1-21600 (default 3600).
    pub timeout_s: Option<i64>,
}

fn planned_run_value(pr: Option<&PlannedRunIn>) -> UaResult<Option<Value>> {
    let Some(pr) = pr else { return Ok(None) };
    let agent = check_slug("planned_run.agent", &pr.agent)?;
    let node = validate_node_name(&pr.node)?;
    let backend = pr.backend.trim().to_ascii_lowercase();
    if !NODE_BACKENDS.contains(&backend.as_str()) {
        let allowed = NODE_BACKENDS
            .iter()
            .filter(|b| !matches!(**b, "acceptance" | "command"))
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        return Err(UaError::invalid(format!("planned_run.backend must be one of {allowed}")));
    }
    if matches!(backend.as_str(), "acceptance" | "command") {
        return Err(UaError::invalid("planned_run.backend cannot use the acceptance or command backend"));
    }
    let cwd = validate_safe_posix_path("planned_run.cwd", &pr.cwd)?;
    let timeout_s = pr.timeout_s.unwrap_or(DEFAULT_TIMEOUT_S);
    if !(1..=MAX_TIMEOUT_S).contains(&timeout_s) {
        return Err(UaError::invalid(format!("planned_run.timeout_s must be 1-{MAX_TIMEOUT_S}")));
    }
    Ok(Some(json!({
        "agent": agent,
        "backend": backend,
        "cwd": cwd,
        "node": node,
        "timeout_s": timeout_s,
    })))
}

fn planned_run_from_json(raw: &str) -> UaResult<PlannedRunIn> {
    serde_json::from_str::<PlannedRunIn>(raw)
        .map_err(|e| UaError::internal(format!("stored planned_run_json is invalid: {e}")))
}

/// SHA-256 over the canonical JSON of an item's title, notes, scope and
/// (when present) planned run. Items without a planned run hash only
/// `{notes, scope, title}`, keeping pre-planned-run digests byte for byte.
pub(crate) fn contract_digest(
    title: &str,
    notes: &str,
    scope: &Value,
    planned_run: Option<&Value>,
) -> String {
    let body = match planned_run {
        Some(pr) => json!({ "notes": notes, "planned_run": pr, "scope": scope, "title": title }),
        None => json!({ "notes": notes, "scope": scope, "title": title }),
    };
    hex::encode(Sha256::digest(canonical(&body).as_bytes()))
}

fn check_goal(v: Option<&str>) -> UaResult<Option<String>> {
    let Some(g) = v else { return Ok(None) };
    if g.chars().count() > MAX_GOAL {
        return Err(UaError::invalid(format!("goal must be a string of at most {MAX_GOAL} chars")));
    }
    let trimmed = g.trim();
    Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
}

fn check_title(v: &str, field: &str) -> UaResult<String> {
    let t = v.trim();
    if t.is_empty() {
        return Err(UaError::invalid(format!("{field} must be a non-empty string")));
    }
    if t.chars().count() > MAX_TITLE {
        return Err(UaError::invalid(format!("{field} must be at most {MAX_TITLE} chars")));
    }
    if t.contains('\n') || t.starts_with('#') {
        return Err(UaError::invalid(format!("{field} must be a one-line summary, not a heading or a body")));
    }
    Ok(t.to_string())
}

fn check_notes(v: Option<&str>) -> UaResult<String> {
    let n = v.unwrap_or("");
    if n.chars().count() > MAX_NOTES {
        return Err(UaError::invalid(format!("notes must be a string of at most {MAX_NOTES} chars")));
    }
    Ok(n.trim().to_string())
}

fn check_priority(v: Option<&str>) -> UaResult<String> {
    let p = v.unwrap_or("med");
    if !PRIORITIES.contains(&p) {
        return Err(UaError::invalid(format!("priority must be one of {PRIORITIES:?}")));
    }
    Ok(p.to_string())
}

/// A validated item with its digest.
#[derive(Debug, Clone)]
pub(super) struct Clean {
    pub(super) title: String,
    notes: String,
    scope: Value,
    priority: String,
    pub(super) planned_run: Option<Value>,
    pub(super) digest: String,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ItemIn {
    /// One-line summary, at most 200 characters.
    pub title: String,
    /// The work's specification, at most 8000 characters.
    pub notes: Option<String>,
    /// What the work touches: `{repo, files}`.
    pub scope: Option<ScopeIn>,
    /// `high`, `med` (default) or `low`.
    pub priority: Option<String>,
    /// Optional planned run `{agent, node, backend, cwd, timeout_s}`.
    pub planned_run: Option<PlannedRunIn>,
}

fn clean_item(i: &ItemIn, index: usize) -> UaResult<Clean> {
    let title = check_title(&i.title, &format!("item {index} title"))?;
    let notes = check_notes(i.notes.as_deref())?;
    let scope = scope_value(i.scope.as_ref())?;
    let priority = check_priority(i.priority.as_deref())?;
    let planned_run = planned_run_value(i.planned_run.as_ref())?;
    let digest = contract_digest(&title, &notes, &scope, planned_run.as_ref());
    Ok(Clean { title, notes, scope, priority, planned_run, digest })
}

/// Closes the contract block in a spawned task's notes. Anything after it is
/// outside the approved work order.
pub(crate) const CONTRACT_END: &str = "[end contract]";

/// The notes a spawned task starts with (the contract block): the item
/// notes, then the markers, then [`CONTRACT_END`].
fn compose_task_notes(
    notes: &str,
    scope_json: &str,
    planned_run_json: Option<&str>,
    proposal_id: &str,
    index: i64,
    digest: &str,
    mode: &str,
) -> String {
    let markers = match planned_run_json {
        Some(pr) => format!(
            "[proposal: {proposal_id}#{index}]\n[contract: {digest}]\n[scope: {scope_json}]\n\
             [planned_run: {pr}]\n[reporting: {mode}]\n{CONTRACT_END}"
        ),
        None => format!(
            "[proposal: {proposal_id}#{index}]\n[contract: {digest}]\n[scope: {scope_json}]\n\
             [reporting: {mode}]\n{CONTRACT_END}"
        ),
    };
    if notes.is_empty() { markers } else { format!("{notes}\n\n{markers}") }
}

/// Refuse an item with a planned run whose composed contract block would be
/// truncated by `node_prompt` (which keeps at most `NODE_PROMPT_MAX_NOTES_CHARS`
/// characters, cutting trailing contract markers if exceeded).
fn check_planned_run_prompt_fit(
    notes: &str,
    scope_json: &str,
    planned_run_json: Option<&str>,
    proposal_id: &str,
    index: i64,
    digest: &str,
    mode: &str,
) -> UaResult<()> {
    if planned_run_json.is_none() {
        return Ok(());
    }
    let composed = compose_task_notes(notes, scope_json, planned_run_json, proposal_id, index, digest, mode);
    let len = composed.chars().count();
    if len > NODE_PROMPT_MAX_NOTES_CHARS {
        return Err(UaError::invalid(format!(
            "item {index} with a planned run produces a {len}-character contract block, exceeding the \
             {NODE_PROMPT_MAX_NOTES_CHARS}-character node prompt limit (shorten notes or scope so the \
             contract markers are not cut)"
        )));
    }
    Ok(())
}

// --- rows -----------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(super) struct Proposal {
    pub(super) id: String,
    title: String,
    goal: Option<String>,
    pub(super) proposer: String,
    proposer_user_id: Option<String>,
    legacy_proposer_ambiguous: bool,
    status: String,
    reporting_mode: String,
    created_at: String,
    updated_at: String,
    withdrawn_at: Option<String>,
}

fn proposal_from(r: &Row<'_>) -> rusqlite::Result<Proposal> {
    Ok(Proposal {
        id: r.get("id")?,
        title: r.get("title")?,
        goal: r.get("goal")?,
        proposer: r.get("proposer")?,
        proposer_user_id: r.get("proposer_user_id")?,
        legacy_proposer_ambiguous: r.get::<_, i64>("legacy_proposer_ambiguous")? != 0,
        status: r.get("status")?,
        reporting_mode: r.get("reporting_mode")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
        withdrawn_at: r.get("withdrawn_at")?,
    })
}

#[derive(Debug, Clone)]
struct Item {
    idx: i64,
    title: String,
    notes: String,
    scope_json: String,
    priority: String,
    planned_run_json: Option<String>,
    status: String,
    filed_digest: String,
    contract_digest: String,
    edited: bool,
    approving_by: Option<String>,
    approving_at: Option<String>,
    decided_by: Option<String>,
    decided_at: Option<String>,
    task_id: Option<i64>,
}

fn item_from(r: &Row<'_>) -> rusqlite::Result<Item> {
    Ok(Item {
        idx: r.get("idx")?,
        title: r.get("title")?,
        notes: r.get("notes")?,
        scope_json: r.get("scope_json")?,
        priority: r.get("priority")?,
        planned_run_json: r.get("planned_run_json")?,
        status: r.get("status")?,
        filed_digest: r.get("filed_digest")?,
        contract_digest: r.get("contract_digest")?,
        edited: r.get::<_, i64>("edited")? != 0,
        approving_by: r.get("approving_by")?,
        approving_at: r.get("approving_at")?,
        decided_by: r.get("decided_by")?,
        decided_at: r.get("decided_at")?,
        task_id: r.get("task_id")?,
    })
}

fn valid_id(id: &str) -> bool {
    id.len() == 15 && id.starts_with("wp_") && id[3..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Proposal `id` of organization `org`. Another organization's proposal
/// answers exactly as a missing one.
pub(super) fn load(c: &Connection, org: &str, id: &str) -> UaResult<Proposal> {
    let id = id.trim();
    let row = if valid_id(id) {
        c.query_row(
            "SELECT * FROM work_proposals WHERE org_id = ?1 AND id = ?2",
            params![org, id],
            proposal_from,
        )
        .optional()?
    } else {
        None
    };
    row.ok_or_else(|| UaError::not_found(format!("unknown work proposal {id:?}")))
}

fn items(c: &Connection, org: &str, id: &str) -> UaResult<Vec<Item>> {
    let mut stmt =
        c.prepare("SELECT * FROM work_proposal_items WHERE org_id = ?1 AND proposal_id = ?2 ORDER BY idx")?;
    let rows = stmt.query_map(params![org, id], item_from)?.collect::<Result<_, _>>()?;
    Ok(rows)
}

fn rollup(statuses: &[String]) -> &'static str {
    if !statuses.is_empty() && statuses.iter().all(|s| s == "withdrawn") {
        return "withdrawn";
    }
    for s in ["approving", "pending", "approved"] {
        if statuses.iter().any(|x| x == s) {
            return s;
        }
    }
    "rejected"
}

fn refresh(tx: &WriteTx<'_>, org: &str, id: &str) -> UaResult<&'static str> {
    let statuses: Vec<String> = items(tx, org, id)?.into_iter().map(|i| i.status).collect();
    let status = rollup(&statuses);
    tx.execute(
        "UPDATE work_proposals SET status = ?2, updated_at = ?3 WHERE org_id = ?4 AND id = ?1",
        params![id, status, now(), org],
    )?;
    Ok(status)
}

fn public_item(i: &Item) -> Value {
    let planned_run = i
        .planned_run_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .unwrap_or(Value::Null);
    json!({
        "index": i.idx,
        "title": i.title,
        "notes": i.notes,
        "scope": serde_json::from_str::<Value>(&i.scope_json).unwrap_or(Value::Null),
        "priority": i.priority,
        "planned_run": planned_run,
        "status": i.status,
        "filed_digest": i.filed_digest,
        "contract_digest": i.contract_digest,
        "edited": i.edited,
        "approving_by": i.approving_by,
        "approving_at": i.approving_at,
        "decided_by": i.decided_by,
        "decided_at": i.decided_at,
        "task_id": i.task_id,
    })
}

fn public(c: &Connection, org: &str, p: &Proposal, with_items: bool) -> UaResult<Value> {
    let its = items(c, org, &p.id)?;
    let mut out = json!({
        "id": p.id,
        "title": p.title,
        "goal": p.goal,
        "proposer": p.proposer,
        "status": p.status,
        "reporting_mode": p.reporting_mode,
        "created_at": p.created_at,
        "updated_at": p.updated_at,
        "withdrawn_at": p.withdrawn_at,
    });
    if with_items {
        let mut rows: Vec<Value> = its.iter().map(public_item).collect();
        for (idx, status) in ua_store::plan_starts::task_statuses(c, org, &p.id)? {
            if let Some(row) = rows.iter_mut().find(|r| r["index"] == json!(idx)) {
                row["task_status"] = json!(status);
            }
        }
        out["items"] = json!(rows);
        let starts = plan_starts::public(c, org, &p.id)?;
        if !starts.is_empty() {
            out["starts"] = json!(starts);
        }
    } else {
        let mut counts = serde_json::Map::new();
        for i in &its {
            let n = counts.get(&i.status).and_then(Value::as_i64).unwrap_or(0);
            counts.insert(i.status.clone(), json!(n + 1));
        }
        out["item_counts"] = Value::Object(counts);
    }
    Ok(out)
}

/// Append an `agent.work_proposal.<kind>` event. Events stay in the default
/// organization's ledger (`ORG-EVENT-DEFAULT`), so for a proposal of another
/// organization the originator is the neutral `system` and the caller passes
/// its labels and free text through [`ledger_text`]: only ids, indexes,
/// statuses, modes and digests reach the ledger.
fn emit(tx: &mut WriteTx<'_>, org: &str, kind: &str, by: &str, payload: Value) -> UaResult<()> {
    let by = if org == ua_core::DEFAULT_ORG { by } else { "system" };
    ledger::append(
        tx,
        EventInput::new(ua_core::DEFAULT_ORG, format!("agent.work_proposal.{kind}"), payload)
            .by(by.to_string()),
    )?;
    Ok(())
}

/// A contract digest for an `agent.work_proposal.*` event: the digest for
/// the default organization, `null` for another. The digest is an unsalted
/// SHA-256 of the item's title, notes and scope, so in the default
/// organization's ledger it would let anyone who can guess another
/// organization's text confirm it. That organization still reads its digests
/// on its own rows (`work_proposal_items`) and in its tasks' notes.
fn ledger_digest(org: &str, digest: &str) -> Value {
    if org == ua_core::DEFAULT_ORG { json!(digest) } else { Value::Null }
}

// --- file -----------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileArgs {
    /// The proposal's one-line title.
    pub title: String,
    /// Optional plain-text goal describing why the plan exists, at most 2000 characters.
    pub goal: Option<String>,
    /// 1-50 items `{title, notes, scope: {repo, files}, priority, planned_run?}`.
    pub items: Vec<ItemIn>,
    /// File for another identity (a human caller only); defaults to the caller.
    pub proposer: Option<String>,
    /// `final_only` (default) or `milestones`.
    pub reporting_mode: Option<String>,
}

/// `coordination_manage(action="work_proposal_file")`.
pub(crate) async fn work_proposal_file(ctx: ToolCtx, a: FileArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let named = a.proposer.as_deref().map(str::trim).filter(|p| !p.is_empty());
    let (who, filing_for_self) = match verified(&ctx.caller) {
        Some(v) => {
            // Filing for another identity is operator authority in the
            // caller's organization: the hub operator in the default
            // organization, the organization's owner in any other.
            let human = ctx.org_operator(&org)?;
            match named {
                Some(p) if !p.eq_ignore_ascii_case(v) && !human => {
                    return Err(UaError::denied(
                        "identity_mismatch",
                        format!("caller {v:?} cannot file a work proposal as {p:?}"),
                    ));
                }
                Some(p) => (p.to_string(), p.eq_ignore_ascii_case(v)),
                None => (v.to_string(), true),
            }
        }
        None => (named.unwrap_or(ctx.caller.label.as_str()).to_string(), true),
    };
    let proposer_user_id =
        if filing_for_self { ua_org::authz::person_user_id(&ctx.caller).map(str::to_string) } else { None };
    // The verified agent that files a plan as itself is the plan's lead.
    let proposer_agent_id = if filing_for_self && !ua_org::authz::person(&ctx.caller) {
        ctx.caller.actor_agent_id(&who).map(str::to_string)
    } else {
        None
    };
    let title = check_title(&a.title, "title")?;
    let goal = check_goal(a.goal.as_deref())?;
    let mode = a.reporting_mode.unwrap_or_else(|| "final_only".into());
    if !REPORTING_MODES.contains(&mode.as_str()) {
        return Err(UaError::invalid(format!("reporting_mode must be one of {REPORTING_MODES:?}")));
    }
    if a.items.is_empty() {
        return Err(UaError::invalid("a work proposal needs at least one item"));
    }
    if a.items.len() > MAX_ITEMS {
        return Err(UaError::invalid(format!("a work proposal may carry at most {MAX_ITEMS} items")));
    }
    let clean = a.items.iter().enumerate().map(|(i, it)| clean_item(it, i)).collect::<UaResult<Vec<_>>>()?;
    let id = format!("wp_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    for (i, it) in clean.iter().enumerate() {
        let scope_json = canonical(&it.scope);
        let planned_run_json = it.planned_run.as_ref().map(canonical);
        check_planned_run_prompt_fit(
            &it.notes,
            &scope_json,
            planned_run_json.as_deref(),
            &id,
            i as i64,
            &it.digest,
            &mode,
        )?;
    }
    let (cfg, caller) = (ctx.hub.cfg().clone(), ctx.caller.clone());
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            // Filing for another identity rested on operator authority:
            // re-read it on the writing transaction.
            if !filing_for_self && !ua_org::authz::holds_org_operator(tx, &cfg, &caller, &org)? {
                return Err(UaError::denied(
                    "identity_mismatch",
                    format!("caller {:?} no longer holds operator authority to file as {who:?}", caller.label),
                ));
            }
            let ts = now();
            tx.execute(
                "INSERT INTO work_proposals (org_id, id, title, goal, proposer, status, reporting_mode, created_at, \
                 updated_at, proposer_user_id) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?7, ?8)",
                params![org, id, title, goal, who, mode, ts, proposer_user_id],
            )?;
            if let Some(agent_id) = &proposer_agent_id {
                ua_store::plan_starts::set_proposer_agent_id(tx, &org, &id, agent_id)?;
            }
            for (i, it) in clean.iter().enumerate() {
                let planned_run_json = it.planned_run.as_ref().map(canonical);
                tx.execute(
                    "INSERT INTO work_proposal_items (org_id, proposal_id, idx, title, notes, scope_json, priority, \
                     planned_run_json, status, filed_digest, contract_digest) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?9)",
                    params![
                        org,
                        id,
                        i as i64,
                        it.title,
                        it.notes,
                        canonical(&it.scope),
                        it.priority,
                        planned_run_json,
                        it.digest
                    ],
                )?;
            }
            emit(
                tx,
                &org,
                "filed",
                &who,
                json!({
                    "proposal_id": id,
                    "proposer": ledger_text(&org, &who),
                    "status": "pending",
                    "items": clean.len(),
                    "digests": clean.iter().map(|c| ledger_digest(&org, &c.digest)).collect::<Vec<_>>(),
                    "reporting_mode": mode,
                }),
            )?;
            Ok(json!({ "ok": true, "proposal": public(tx, &org, &load(tx, &org, &id)?, true)? }))
        })
        .await
}

// --- decide ---------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ItemEdits {
    pub title: Option<String>,
    pub notes: Option<String>,
    pub scope: Option<ScopeIn>,
    pub priority: Option<String>,
    /// Set or replace the item's planned run `{agent, node, backend, cwd, timeout_s}`.
    pub planned_run: Option<PlannedRunIn>,
    /// Set to `true` to remove an existing planned run from the item.
    #[serde(default)]
    pub clear_planned_run: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    /// Item index (0-based).
    pub index: i64,
    /// Approve (spawns one task) or reject.
    pub approve: bool,
    /// Approval only: change title, notes, scope, priority or planned_run;
    /// the contract is re-frozen over the edited item.
    pub edits: Option<ItemEdits>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecideArgs {
    /// The proposal (`wp_` + 12 hex).
    pub proposal_id: String,
    /// One or more `{index, approve, edits?}`.
    pub decisions: Vec<Decision>,
    /// Optional; when given it must be the verified human caller. It never
    /// grants authority.
    pub approver: Option<String>,
    /// Also approve one start of every approved item's planned run, exactly as
    /// `work_proposal_start_preview` showed it. A hub owner signed in to the
    /// Control Center only; omitted, approving creates tasks and starts nothing.
    pub starts: Option<plan_starts::StartsIn>,
}

/// Whether `ctx` holds the identity, organization authority and profile
/// required to decide work proposals in its own organization (the exact check
/// `work_proposal_decide` runs). Used by `needs_you` to surface the `plans`
/// source only to callers who may decide them.
pub(crate) fn can_decide_work_proposals(ctx: &ToolCtx) -> bool {
    ctx.allows_action("coordination_manage", "work_proposal_decide")
        && verified(&ctx.caller).is_some()
        && ua_org::authz::human(&ctx.caller)
        && Authz::new(ctx.hub.cfg())
            .require(&ctx.caller, &[Authority::TransitionalHuman], &ctx.caller.org_id)
            .is_ok()
}

/// The verified human deciding. The same rule as `approval_resolve`: the
/// caller must be a verified human identity. An `approver` named in the
/// arguments is never trusted; it must match the caller when given.
pub(super) fn approver(ctx: &ToolCtx, named: Option<&str>) -> UaResult<String> {
    let refusal = "only a verified human operator may approve or reject work proposal items; agents may file \
                   proposals but not decide them";
    let named = named.map(str::trim).filter(|n| !n.is_empty());
    let Some(v) = verified(&ctx.caller).filter(|_| ua_org::authz::human(&ctx.caller)) else {
        return Err(UaError::denied(
            "human_required",
            format!(
                "{refusal} ({:?} is not a verified human identity; naming an approver does not make it one)",
                ctx.caller.label
            ),
        ));
    };
    if let Some(n) = named
        && !n.eq_ignore_ascii_case(v)
    {
        return Err(UaError::invalid(format!("approver must be the verified caller {v:?}, not {n:?}")));
    }
    Ok(v.to_string())
}

fn apply_edits(i: &Item, edits: Option<&ItemEdits>) -> UaResult<(Clean, bool)> {
    let scope: Value = serde_json::from_str(&i.scope_json).unwrap_or(json!({ "files": [], "repo": null }));
    let existing_pr_in = i.planned_run_json.as_deref().map(planned_run_from_json).transpose()?;
    let Some(e) = edits else {
        let planned_run = planned_run_value(existing_pr_in.as_ref())?;
        return Ok((
            Clean {
                title: i.title.clone(),
                notes: i.notes.clone(),
                scope,
                priority: i.priority.clone(),
                planned_run,
                digest: i.contract_digest.clone(),
            },
            i.edited,
        ));
    };
    if e.planned_run.is_some() && e.clear_planned_run {
        return Err(UaError::invalid(format!(
            "edits for item {} must pass either planned_run or clear_planned_run=true, not both",
            i.idx
        )));
    }
    if e.title.is_none()
        && e.notes.is_none()
        && e.scope.is_none()
        && e.priority.is_none()
        && e.planned_run.is_none()
        && !e.clear_planned_run
    {
        return Err(UaError::invalid(format!("edits for item {} must change something", i.idx)));
    }
    let merged_planned_run = if e.clear_planned_run {
        None
    } else if e.planned_run.is_some() {
        e.planned_run.clone()
    } else {
        existing_pr_in
    };
    let merged = ItemIn {
        title: e.title.clone().unwrap_or_else(|| i.title.clone()),
        notes: Some(e.notes.clone().unwrap_or_else(|| i.notes.clone())),
        scope: Some(e.scope.clone().unwrap_or_else(|| scope_from_value(&scope))),
        priority: Some(e.priority.clone().unwrap_or_else(|| i.priority.clone())),
        planned_run: merged_planned_run,
    };
    Ok((clean_item(&merged, i.idx as usize)?, true))
}

/// The organization half of a decider's authority.
pub(super) fn require_decider(ctx: &ToolCtx, org: &str) -> UaResult<()> {
    Authz::new(ctx.hub.cfg()).require(&ctx.caller, &[Authority::TransitionalHuman], org)?;
    Ok(())
}

/// Refuse a malformed list of decisions.
pub(super) fn check_decisions(decisions: &[Decision]) -> UaResult<()> {
    if decisions.is_empty() {
        return Err(UaError::invalid("decide needs at least one decision {index, approve, edits?}"));
    }
    let mut seen = BTreeSet::new();
    for d in decisions {
        if d.index < 0 {
            return Err(UaError::invalid("decision index must be a non-negative integer"));
        }
        if !seen.insert(d.index) {
            return Err(UaError::invalid(format!("item {} is decided twice in one call", d.index)));
        }
        if d.edits.is_some() && !d.approve {
            return Err(UaError::invalid(format!("only an approval may carry edits (item {})", d.index)));
        }
    }
    Ok(())
}

/// The proposal and its items, refused unless every decided item is pending.
fn pending_items(
    c: &Connection,
    org: &str,
    pid: &str,
    decisions: &[Decision],
) -> UaResult<(Proposal, Vec<Item>)> {
    let p = load(c, org, pid)?;
    let pid = &p.id;
    if p.status == "withdrawn" {
        return Err(UaError::conflict(format!("work proposal {pid} is withdrawn")));
    }
    let rows = items(c, org, pid)?;
    for d in decisions {
        let Some(row) = rows.iter().find(|r| r.idx == d.index) else {
            return Err(UaError::invalid(format!("work proposal {pid} has no item {}", d.index)));
        };
        if row.status != "pending" {
            return Err(UaError::conflict(format!("item {} is {}, not pending", d.index, row.status)));
        }
    }
    Ok((p, rows))
}

/// Each approved item as the decisions would freeze it.
fn frozen_items(rows: &[Item], decisions: &[Decision]) -> UaResult<Vec<(i64, Clean)>> {
    let mut out = Vec::new();
    for d in decisions.iter().filter(|d| d.approve) {
        let Some(row) = rows.iter().find(|r| r.idx == d.index) else { continue };
        out.push((d.index, apply_edits(row, d.edits.as_ref())?.0));
    }
    Ok(out)
}

/// The proposal and the items `decisions` would approve, as they would be
/// frozen (the start preview's input).
pub(super) fn approved_items(
    c: &Connection,
    org: &str,
    pid: &str,
    decisions: &[Decision],
) -> UaResult<(Proposal, Vec<(i64, Clean)>)> {
    let (p, rows) = pending_items(c, org, pid, decisions)?;
    let frozen = frozen_items(&rows, decisions)?;
    Ok((p, frozen))
}

/// The contract block the task of item `idx` will start with.
pub(super) fn task_notes(p: &Proposal, idx: i64, item: &Clean) -> String {
    compose_task_notes(
        &item.notes,
        &canonical(&item.scope),
        item.planned_run.as_ref().map(canonical).as_deref(),
        &p.id,
        idx,
        &item.digest,
        &p.reporting_mode,
    )
}

/// Whether item `idx` still stands approved for `task_id` under `digest`, in
/// a proposal nobody withdrew.
pub(super) fn item_is_approved(
    c: &Connection,
    org: &str,
    pid: &str,
    idx: i64,
    task_id: i64,
    digest: &str,
) -> UaResult<bool> {
    let p = load(c, org, pid)?;
    Ok(p.withdrawn_at.is_none()
        && items(c, org, pid)?.iter().any(|i| {
            i.idx == idx
                && i.status == "approved"
                && i.task_id == Some(task_id)
                && i.contract_digest == digest
        }))
}

/// `coordination_manage(action="work_proposal_decide")`.
pub(crate) async fn work_proposal_decide(ctx: ToolCtx, a: DecideArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let who = approver(&ctx, a.approver.as_deref())?;
    // The organization half of authority: a decision acts on the caller's
    // organization's proposal, which `authz` admits only for the default
    // organization today, so another organization's human is refused
    // (`org_mismatch`) before anything is read.
    require_decider(&ctx, &org)?;
    check_decisions(&a.decisions)?;
    let proof = a.starts.as_ref().map(|_| plan_starts::OwnerProof::of(&ctx)).transpose()?;
    let cfg = ctx.hub.cfg().clone();
    let pid = a.proposal_id.trim().to_string();
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            let (p, rows) = pending_items(tx, &org, &pid, &a.decisions)?;
            // What would start, resolved again here: it must be what the
            // approver was shown, or nothing is decided.
            let offer = match (&a.starts, &proof) {
                (Some(asked), Some(proof)) => {
                    let approved = frozen_items(&rows, &a.decisions)?;
                    Some((plan_starts::offer_as_shown(tx, &cfg, proof, &org, &p, &approved, asked)?, proof))
                }
                _ => None,
            };
            let mut started = Vec::new();
            let ts = now();
            for d in a.decisions.iter().filter(|d| !d.approve) {
                let Some(row) = rows.iter().find(|r| r.idx == d.index) else { continue };
                tx.execute(
                    "UPDATE work_proposal_items SET status = 'rejected', decided_by = ?3, decided_at = ?4 \
                     WHERE org_id = ?5 AND proposal_id = ?1 AND idx = ?2 AND status = 'pending'",
                    params![pid, d.index, who, ts, org],
                )?;
                emit(
                    tx,
                    &org,
                    "item_rejected",
                    &who,
                    json!({ "proposal_id": pid, "index": d.index, "status": "rejected",
                            "contract_digest": ledger_digest(&org, &row.contract_digest) }),
                )?;
            }
            for d in a.decisions.iter().filter(|d| d.approve) {
                let Some(row) = rows.iter().find(|r| r.idx == d.index) else { continue };
                let (frozen, edited) = apply_edits(row, d.edits.as_ref())?;
                let scope_json = canonical(&frozen.scope);
                let planned_run_json = frozen.planned_run.as_ref().map(canonical);
                check_planned_run_prompt_fit(
                    &frozen.notes,
                    &scope_json,
                    planned_run_json.as_deref(),
                    &pid,
                    d.index,
                    &frozen.digest,
                    &p.reporting_mode,
                )?;
                let notes = compose_task_notes(
                    &frozen.notes,
                    &scope_json,
                    planned_run_json.as_deref(),
                    &pid,
                    d.index,
                    &frozen.digest,
                    &p.reporting_mode,
                );
                // The task is created in the proposal's organization. When the
                // approved item carries a planned run, set `next_owner` and
                // `worktree_path` atomically in the same transaction — no claim,
                // no dispatch.
                let mut new_task = NewTask::simple(frozen.title.clone(), notes, &frozen.priority);
                if let Some(pr) = &frozen.planned_run {
                    new_task.next_owner = pr.get("agent").and_then(Value::as_str).map(str::to_string);
                    new_task.worktree_path = pr.get("cwd").and_then(Value::as_str).map(str::to_string);
                }
                let task_id = insert_task(tx, &org, new_task, &who)?;
                tx.execute(
                    "UPDATE work_proposal_items SET title = ?3, notes = ?4, scope_json = ?5, priority = ?6, \
                     planned_run_json = ?7, contract_digest = ?8, edited = ?9, status = 'approved', \
                     approving_by = ?10, approving_at = ?11, decided_by = ?10, decided_at = ?11, task_id = ?12 \
                     WHERE org_id = ?13 AND proposal_id = ?1 AND idx = ?2 AND status = 'pending'",
                    params![
                        pid,
                        d.index,
                        frozen.title,
                        frozen.notes,
                        scope_json,
                        frozen.priority,
                        planned_run_json,
                        frozen.digest,
                        edited as i64,
                        who,
                        ts,
                        task_id,
                        org
                    ],
                )?;
                emit(
                    tx,
                    &org,
                    "item_approved",
                    &who,
                    json!({ "proposal_id": pid, "index": d.index, "status": "approved",
                            "contract_digest": ledger_digest(&org, &frozen.digest), "edited": edited,
                            "task_id": task_id }),
                )?;
                if let Some((offer, proof)) = &offer {
                    plan_starts::approve(tx, &cfg, proof, &org, &pid, offer, d.index, task_id)?;
                    started.push(task_id);
                }
            }
            if let Some((offer, proof)) = &offer {
                plan_starts::tell_lead(tx, &cfg, proof, &org, &pid, offer, &started)?;
            }
            refresh(tx, &org, &pid)?;
            Ok(json!({ "ok": true, "proposal": public(tx, &org, &load(tx, &org, &pid)?, true)? }))
        })
        .await
}

// --- withdraw -------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WithdrawArgs {
    /// The proposal.
    pub proposal_id: String,
    /// Attribution for an unverified caller; a verified caller acts as itself.
    pub actor: Option<String>,
    /// Why, at most 500 characters.
    pub reason: Option<String>,
}

/// `coordination_manage(action="work_proposal_withdraw")`.
pub(crate) async fn work_proposal_withdraw(ctx: ToolCtx, a: WithdrawArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let caller = ctx.caller.clone();
    let who = crate::families::tasks::acting_identity(&ctx.caller, a.actor.as_deref())?;
    let reason = super::clean_reason(a.reason.as_deref(), None)?;
    let pid = a.proposal_id.trim().to_string();
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            let p = load(tx, &org, &pid)?;
            let is_proposer = match p.proposer_user_id.as_deref() {
                Some(uid) => ua_org::authz::person_user_id(&caller) == Some(uid),
                None => {
                    !p.legacy_proposer_ambiguous
                        && !ua_org::authz::ordinary_person(&caller)
                        && ua_org::authz::person_user_id(&caller).is_none()
                        && who.eq_ignore_ascii_case(&p.proposer)
                }
            };
            if !is_proposer {
                return Err(UaError::denied(
                    "not_proposer",
                    format!("only the proposer {:?} may withdraw work proposal {pid}", p.proposer),
                ));
            }
            if p.status == "withdrawn" {
                return Err(UaError::conflict(format!("work proposal {pid} is already withdrawn")));
            }
            let statuses: Vec<String> = items(tx, &org, &pid)?.into_iter().map(|i| i.status).collect();
            if statuses.iter().any(|s| s == "approving") {
                return Err(UaError::conflict(format!("work proposal {pid} has an approval in progress")));
            }
            if statuses.iter().any(|s| s != "pending") {
                return Err(UaError::conflict(format!(
                    "work proposal {pid} already has decided items; it can no longer be withdrawn"
                )));
            }
            let ts = now();
            tx.execute(
                "UPDATE work_proposal_items SET status = 'withdrawn', decided_by = ?2, decided_at = ?3 \
                 WHERE org_id = ?4 AND proposal_id = ?1 AND status = 'pending'",
                params![pid, who, ts, org],
            )?;
            tx.execute(
                "UPDATE work_proposals SET withdrawn_at = ?2 WHERE org_id = ?3 AND id = ?1",
                params![pid, ts, org],
            )?;
            refresh(tx, &org, &pid)?;
            emit(
                tx,
                &org,
                "withdrawn",
                &who,
                json!({ "proposal_id": pid, "status": "withdrawn", "reason": ledger_text(&org, &reason) }),
            )?;
            Ok(json!({ "ok": true, "proposal": public(tx, &org, &load(tx, &org, &pid)?, true)? }))
        })
        .await
}

// --- reads ----------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetArgs {
    /// The proposal.
    pub proposal_id: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    /// Only proposals in this status.
    pub status: Option<String>,
    /// Only this proposer's proposals.
    pub proposer: Option<String>,
    /// Rows, newest first: 1-200 (default 50).
    pub limit: Option<i64>,
}

/// `coordination_manage(action="work_proposal_get")`.
pub(crate) async fn work_proposal_get(ctx: ToolCtx, a: GetArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    ctx.hub
        .db()
        .read_async(move |c| {
            Ok(json!({ "proposal": public(c, &org, &load(c, &org, &a.proposal_id)?, true)? }))
        })
        .await
}

/// `coordination_manage(action="work_proposal_list")`.
pub(crate) async fn work_proposal_list(ctx: ToolCtx, a: ListArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    if let Some(s) = &a.status
        && !STATUSES.contains(&s.as_str())
    {
        return Err(UaError::invalid(format!("status must be one of {STATUSES:?}")));
    }
    let limit = a.limit.unwrap_or(50);
    if !(1..=MAX_LIST).contains(&limit) {
        return Err(UaError::invalid(format!("limit must be an integer from 1 to {MAX_LIST}")));
    }
    ctx.hub
        .db()
        .read_async(move |c| {
            let mut stmt = c.prepare(
                "SELECT * FROM work_proposals WHERE org_id = ?4 AND (?1 IS NULL OR status = ?1) \
                 AND (?2 IS NULL OR proposer = ?2 COLLATE NOCASE) ORDER BY created_at DESC, rowid DESC LIMIT ?3",
            )?;
            let rows: Vec<Proposal> = stmt
                .query_map(params![a.status, a.proposer, limit, org], proposal_from)?
                .collect::<Result<_, _>>()?;
            let out = rows.iter().map(|p| public(c, &org, p, false)).collect::<UaResult<Vec<_>>>()?;
            Ok(json!({ "proposals": out }))
        })
        .await
}

// --- recovery -------------------------------------------------------------------

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoverArgs {
    /// Only items stuck in `approving` at least this long (default 300 s).
    pub older_than_s: Option<i64>,
}

/// The task spawned for this item's current contract, if one exists. A
/// proposal's task is in the proposal's organization `org`.
fn find_task(c: &Connection, org: &str, pid: &str, idx: i64, digest: &str) -> UaResult<Option<i64>> {
    let marker = format!("[proposal: {pid}#{idx}]");
    let contract = format!("[contract: {digest}]");
    let mut stmt =
        c.prepare("SELECT id, notes FROM tasks WHERE org_id = ?2 AND instr(notes, ?1) > 0 ORDER BY id")?;
    let rows: Vec<(i64, Option<String>)> =
        stmt.query_map(params![&marker, org], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    Ok(rows.into_iter().find(|(_, n)| n.as_deref().unwrap_or("").contains(&contract)).map(|(id, _)| id))
}

/// `coordination_manage(action="work_proposal_recover")`: settle items left
/// in `approving`: forward to `approved` when the task for the item's current
/// contract exists, else back to `pending`. Idempotent. Only the caller's
/// organization's items are settled.
pub(crate) async fn work_proposal_recover(ctx: ToolCtx, a: RecoverArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let older = a.older_than_s.unwrap_or(DEFAULT_STALE_S);
    if older < 0 {
        return Err(UaError::invalid("older_than_s must be a non-negative number"));
    }
    let actor = verified(&ctx.caller).unwrap_or("work-proposal-recovery").to_string();
    let now_ts = jiff::Timestamp::now();
    let cutoff = ua_core::time::format_ts(
        now_ts.checked_sub(jiff::SignedDuration::from_secs(older)).unwrap_or(now_ts),
    );
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            let mut stmt = tx.prepare(
                "SELECT proposal_id, idx FROM work_proposal_items WHERE org_id = ?2 AND status = 'approving' \
                 AND (approving_at IS NULL OR approving_at <= ?1) ORDER BY proposal_id, idx",
            )?;
            let stale: Vec<(String, i64)> = stmt
                .query_map(params![&cutoff, &org], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?;
            drop(stmt);
            let mut forward = Vec::new();
            let mut back = Vec::new();
            let mut touched = BTreeSet::new();
            for (pid, idx) in stale {
                let digest: String = tx.query_row(
                    "SELECT contract_digest FROM work_proposal_items WHERE org_id = ?3 AND proposal_id = ?1 AND idx = ?2",
                    params![pid, idx, org],
                    |r| r.get(0),
                )?;
                match find_task(tx, &org, &pid, idx, &digest)? {
                    Some(task_id) => {
                        tx.execute(
                            "UPDATE work_proposal_items SET status = 'approved', task_id = ?3, \
                             decided_by = approving_by, decided_at = ?4 \
                             WHERE org_id = ?5 AND proposal_id = ?1 AND idx = ?2 AND status = 'approving'",
                            params![pid, idx, task_id, now(), org],
                        )?;
                        emit(
                            tx,
                            &org,
                            "item_recovered",
                            &actor,
                            json!({ "proposal_id": pid, "index": idx, "status": "approved",
                                    "contract_digest": ledger_digest(&org, &digest), "task_id": task_id }),
                        )?;
                        forward.push(json!({ "proposal_id": pid, "index": idx, "task_id": task_id }));
                    }
                    None => {
                        tx.execute(
                            "UPDATE work_proposal_items SET status = 'pending', approving_by = NULL, approving_at = NULL \
                             WHERE org_id = ?3 AND proposal_id = ?1 AND idx = ?2 AND status = 'approving'",
                            params![pid, idx, org],
                        )?;
                        emit(
                            tx,
                            &org,
                            "item_rolled_back",
                            &actor,
                            json!({ "proposal_id": pid, "index": idx, "status": "pending",
                                    "contract_digest": ledger_digest(&org, &digest) }),
                        )?;
                        back.push(json!({ "proposal_id": pid, "index": idx }));
                    }
                }
                touched.insert(pid);
            }
            for pid in touched {
                refresh(tx, &org, &pid)?;
            }
            Ok(json!({ "recovered_forward": forward, "rolled_back": back }))
        })
        .await
}

// --- the claim-time check ---------------------------------------------------------

static PROPOSAL_MARK: std::sync::LazyLock<Option<Regex>> =
    std::sync::LazyLock::new(|| Regex::new(r"\[proposal: (wp_[0-9a-f]{12})#(\d+)\]").ok());
static CONTRACT_MARK: std::sync::LazyLock<Option<Regex>> =
    std::sync::LazyLock::new(|| Regex::new(r"\[contract: ([^\]]*)\]").ok());

fn mismatch(msg: String) -> UaError {
    UaError::denied("contract_mismatch", msg)
}

/// [`check_contract`] over the task's stored title and notes. `None` for a
/// task that does not exist (the caller reports that) or carries no
/// contract.
pub(crate) fn task_contract(c: &Connection, org: &str, task_id: i64) -> UaResult<Option<String>> {
    let row: Option<(String, Option<String>)> = c
        .query_row(
            "SELECT title, notes FROM tasks WHERE org_id = ?1 AND id = ?2",
            params![org, task_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        Some((title, notes)) => check_contract(c, org, task_id, &title, notes.as_deref().unwrap_or("")),
        None => Ok(None),
    }
}

/// Fail closed when a proposal-spawned task no longer matches its frozen
/// contract. A task with neither a proposal nor a contract marker passes
/// (`None`). For a task that matches, returns its contract block: the
/// approved work order, without anything appended after [`CONTRACT_END`].
///
/// `org` is the task's organization, and only its proposals and items are
/// read: a marker naming another organization's proposal answers as an
/// unknown item, and another organization's approved item never claims the
/// task.
pub(crate) fn check_contract(
    c: &Connection,
    org: &str,
    task_id: i64,
    title: &str,
    notes: &str,
) -> UaResult<Option<String>> {
    let (Some(prx), Some(crx)) = (PROPOSAL_MARK.as_ref(), CONTRACT_MARK.as_ref()) else {
        return Err(UaError::internal("contract marker patterns failed to compile"));
    };
    let proposals: BTreeSet<(String, String)> =
        prx.captures_iter(notes).map(|m| (m[1].to_string(), m[2].to_string())).collect();
    let contracts: Vec<String> = crx.captures_iter(notes).map(|m| m[1].to_string()).collect();
    if proposals.is_empty() && contracts.is_empty() {
        // A task an approval spawned must keep its markers: rewriting the
        // notes away does not take it out of its contract.
        let owner: Option<(String, i64)> = c
            .query_row(
                "SELECT proposal_id, idx FROM work_proposal_items \
                 WHERE org_id = ?2 AND task_id = ?1 AND status = 'approved' LIMIT 1",
                params![task_id, org],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        return match owner {
            Some((pid, idx)) => Err(mismatch(format!(
                "task {task_id} was spawned by work proposal item {pid}#{idx} but its notes lost the contract \
                 markers; restore the approved notes before claiming it"
            ))),
            None => Ok(None),
        };
    }
    if proposals.is_empty() {
        return Err(mismatch(format!(
            "task {task_id} carries a [contract: ...] marker but no [proposal: ...] marker; its contract cannot be \
             verified, so the claim is refused"
        )));
    }
    if proposals.len() > 1 {
        return Err(mismatch(format!("task {task_id} names more than one proposal; contract refused")));
    }
    let Some((pid, raw_idx)) = proposals.into_iter().next() else { return Ok(None) };
    let idx: i64 =
        raw_idx.parse().map_err(|_| mismatch(format!("task {task_id} names a malformed item index")))?;
    let row = c
        .query_row(
            "SELECT * FROM work_proposal_items WHERE org_id = ?3 AND proposal_id = ?1 AND idx = ?2",
            params![pid, idx, org],
            item_from,
        )
        .optional()?;
    let mode: Option<String> = c
        .query_row(
            "SELECT reporting_mode FROM work_proposals WHERE org_id = ?2 AND id = ?1",
            params![&pid, org],
            |r| r.get(0),
        )
        .optional()?;
    let (Some(row), Some(mode)) = (row, mode) else {
        return Err(mismatch(format!("task {task_id} names unknown work proposal item {pid}#{idx}")));
    };
    let at = format!("task {task_id} (proposal {pid}#{idx})");
    if row.status != "approved" {
        return Err(mismatch(format!(
            "{at}: item is {}, not approved; its contract is not in force",
            row.status
        )));
    }
    if let Some(owner) = row.task_id
        && owner != task_id
    {
        return Err(mismatch(format!("{at}: the contract belongs to task {owner}")));
    }
    let scope: Value = serde_json::from_str(&row.scope_json).unwrap_or(Value::Null);
    let scope = scope_value(Some(&scope_from_value(&scope)))?;
    let planned_run = match row.planned_run_json.as_deref() {
        Some(raw) => {
            let parsed = serde_json::from_str::<PlannedRunIn>(raw)
                .map_err(|_| mismatch(format!("{at}: the frozen item's planned_run is malformed")))?;
            planned_run_value(Some(&parsed))
                .map_err(|_| mismatch(format!("{at}: the frozen item's planned_run is invalid")))?
        }
        None => None,
    };
    if contract_digest(&row.title, &row.notes, &scope, planned_run.as_ref()) != row.contract_digest {
        return Err(mismatch(format!("{at}: the frozen item no longer matches its contract digest")));
    }
    if contracts != [row.contract_digest.clone()] {
        return Err(mismatch(format!("{at}: the task's [contract: ...] marker does not match the item")));
    }
    if title != row.title {
        return Err(mismatch(format!("{at}: the task title differs from the approved contract")));
    }
    // The whole block, closing delimiter included, must stand at the start
    // of the notes; text after it is commentary outside the work order.
    let expected = compose_task_notes(
        &row.notes,
        &row.scope_json,
        row.planned_run_json.as_deref(),
        &pid,
        idx,
        &row.contract_digest,
        &mode,
    );
    if !(notes == expected || notes.starts_with(&format!("{expected}\n"))) {
        return Err(mismatch(format!("{at}: the task notes differ from the approved contract")));
    }
    Ok(Some(expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_digest_is_over_sorted_compact_json() {
        let scope = scope_value(Some(&ScopeIn {
            repo: Some("o/r".into()),
            files: Some(vec!["b.rs".into(), "a.rs".into(), "a.rs".into()]),
        }))
        .unwrap();
        assert_eq!(canonical(&scope), r#"{"files":["a.rs","b.rs"],"repo":"o/r"}"#);
        let body = json!({ "notes": "n", "scope": scope, "title": "t" });
        assert_eq!(
            canonical(&body),
            r#"{"notes":"n","scope":{"files":["a.rs","b.rs"],"repo":"o/r"},"title":"t"}"#
        );
        assert_eq!(contract_digest("t", "n", &scope, None).len(), 64);
    }

    /// The digest sorts keys itself: a scope object built in another key
    /// order (as serde_json's `preserve_order` would keep it) digests the same.
    #[test]
    fn the_digest_does_not_depend_on_key_insertion_order() {
        let mut fwd = serde_json::Map::new();
        fwd.insert("files".into(), json!(["a.rs"]));
        fwd.insert("repo".into(), json!("o/r"));
        let mut rev = serde_json::Map::new();
        rev.insert("repo".into(), json!("o/r"));
        rev.insert("files".into(), json!(["a.rs"]));
        let (fwd, rev) = (Value::Object(fwd), Value::Object(rev));
        assert_eq!(canonical(&fwd), canonical(&rev));
        assert_eq!(contract_digest("t", "n", &fwd, None), contract_digest("t", "n", &rev, None));
    }

    #[test]
    fn the_contract_block_ends_with_its_delimiter() {
        let block = compose_task_notes("do it", "{}", None, "wp_0123456789ab", 0, "d", "final_only");
        assert!(block.starts_with("do it\n\n[proposal: wp_0123456789ab#0]\n"), "{block}");
        assert!(block.ends_with(&format!("[reporting: final_only]\n{CONTRACT_END}")), "{block}");
        assert!(
            compose_task_notes("", "{}", None, "wp_0123456789ab", 0, "d", "final_only")
                .starts_with("[proposal:")
        );
        let with_pr = compose_task_notes(
            "do it",
            "{}",
            Some(
                r#"{"agent":"builder-1","backend":"agy","cwd":"/repo","node":"workstation","timeout_s":180}"#,
            ),
            "wp_0123456789ab",
            0,
            "d",
            "final_only",
        );
        assert!(with_pr.contains("[planned_run: "), "{with_pr}");
        assert!(with_pr.ends_with(&format!("[reporting: final_only]\n{CONTRACT_END}")), "{with_pr}");
    }

    #[test]
    fn the_rollup_follows_the_items() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(rollup(&s(&["withdrawn", "withdrawn"])), "withdrawn");
        assert_eq!(rollup(&s(&["approved", "pending"])), "pending");
        assert_eq!(rollup(&s(&["approved", "rejected"])), "approved");
        assert_eq!(rollup(&s(&["rejected"])), "rejected");
    }
}
