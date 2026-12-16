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

use super::now;
use crate::families::agents::verified;
use crate::families::tasks::{NewTask, PRIORITIES, insert_task, ledger_text, require_org};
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

const STATUSES: [&str; 5] = ["pending", "approving", "approved", "rejected", "withdrawn"];
const REPORTING_MODES: [&str; 2] = ["final_only", "milestones"];
const MAX_ITEMS: usize = 50;
const MAX_TITLE: usize = 200;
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

/// SHA-256 over the canonical JSON of an item's title, notes and scope.
pub(crate) fn contract_digest(title: &str, notes: &str, scope: &Value) -> String {
    let body = json!({ "notes": notes, "scope": scope, "title": title });
    hex::encode(Sha256::digest(canonical(&body).as_bytes()))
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
struct Clean {
    title: String,
    notes: String,
    scope: Value,
    priority: String,
    digest: String,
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
}

fn clean_item(i: &ItemIn, index: usize) -> UaResult<Clean> {
    let title = check_title(&i.title, &format!("item {index} title"))?;
    let notes = check_notes(i.notes.as_deref())?;
    let scope = scope_value(i.scope.as_ref())?;
    let priority = check_priority(i.priority.as_deref())?;
    let digest = contract_digest(&title, &notes, &scope);
    Ok(Clean { title, notes, scope, priority, digest })
}

/// Closes the contract block in a spawned task's notes. Anything after it is
/// outside the approved work order.
pub(crate) const CONTRACT_END: &str = "[end contract]";

/// The notes a spawned task starts with (the contract block): the item
/// notes, then the markers, then [`CONTRACT_END`].
fn compose_task_notes(
    notes: &str,
    scope_json: &str,
    proposal_id: &str,
    index: i64,
    digest: &str,
    mode: &str,
) -> String {
    let markers = format!(
        "[proposal: {proposal_id}#{index}]\n[contract: {digest}]\n[scope: {scope_json}]\n[reporting: {mode}]\n\
         {CONTRACT_END}"
    );
    if notes.is_empty() { markers } else { format!("{notes}\n\n{markers}") }
}

// --- rows -----------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Proposal {
    id: String,
    title: String,
    proposer: String,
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
fn load(c: &Connection, org: &str, id: &str) -> UaResult<Proposal> {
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
    json!({
        "index": i.idx,
        "title": i.title,
        "notes": i.notes,
        "scope": serde_json::from_str::<Value>(&i.scope_json).unwrap_or(Value::Null),
        "priority": i.priority,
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
        "proposer": p.proposer,
        "status": p.status,
        "reporting_mode": p.reporting_mode,
        "created_at": p.created_at,
        "updated_at": p.updated_at,
        "withdrawn_at": p.withdrawn_at,
    });
    if with_items {
        out["items"] = json!(its.iter().map(public_item).collect::<Vec<_>>());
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
    /// 1-50 items `{title, notes, scope: {repo, files}, priority}`.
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
    let title = check_title(&a.title, "title")?;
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
                "INSERT INTO work_proposals (org_id, id, title, proposer, status, reporting_mode, created_at, \
                 updated_at, proposer_user_id) VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?6, ?6, ?7)",
                params![org, id, title, who, mode, ts, proposer_user_id],
            )?;
            for (i, it) in clean.iter().enumerate() {
                tx.execute(
                    "INSERT INTO work_proposal_items (org_id, proposal_id, idx, title, notes, scope_json, priority, \
                     status, filed_digest, contract_digest) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?8)",
                    params![org, id, i as i64, it.title, it.notes, canonical(&it.scope), it.priority, it.digest],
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
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    /// Item index (0-based).
    pub index: i64,
    /// Approve (spawns one task) or reject.
    pub approve: bool,
    /// Approval only: change title, notes, scope or priority; the contract
    /// is re-frozen over the edited item.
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
}

/// The verified human deciding. The same rule as `approval_resolve`: the
/// caller must be a verified human identity. An `approver` named in the
/// arguments is never trusted; it must match the caller when given.
fn approver(ctx: &ToolCtx, named: Option<&str>) -> UaResult<String> {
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
    let Some(e) = edits else {
        return Ok((
            Clean {
                title: i.title.clone(),
                notes: i.notes.clone(),
                scope,
                priority: i.priority.clone(),
                digest: i.contract_digest.clone(),
            },
            i.edited,
        ));
    };
    if e.title.is_none() && e.notes.is_none() && e.scope.is_none() && e.priority.is_none() {
        return Err(UaError::invalid(format!("edits for item {} must change something", i.idx)));
    }
    let merged = ItemIn {
        title: e.title.clone().unwrap_or_else(|| i.title.clone()),
        notes: Some(e.notes.clone().unwrap_or_else(|| i.notes.clone())),
        scope: Some(e.scope.clone().unwrap_or_else(|| scope_from_value(&scope))),
        priority: Some(e.priority.clone().unwrap_or_else(|| i.priority.clone())),
    };
    Ok((clean_item(&merged, i.idx as usize)?, true))
}

/// `coordination_manage(action="work_proposal_decide")`.
pub(crate) async fn work_proposal_decide(ctx: ToolCtx, a: DecideArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    let who = approver(&ctx, a.approver.as_deref())?;
    // The organization half of authority: a decision acts on the caller's
    // organization's proposal, which `authz` admits only for the default
    // organization today, so another organization's human is refused
    // (`org_mismatch`) before anything is read.
    Authz::new(ctx.hub.cfg()).require(&ctx.caller, &[Authority::TransitionalHuman], &org)?;
    if a.decisions.is_empty() {
        return Err(UaError::invalid("decide needs at least one decision {index, approve, edits?}"));
    }
    let mut seen = BTreeSet::new();
    for d in &a.decisions {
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
    let pid = a.proposal_id.trim().to_string();
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            let p = load(tx, &org, &pid)?;
            if p.status == "withdrawn" {
                return Err(UaError::conflict(format!("work proposal {pid} is withdrawn")));
            }
            let rows = items(tx, &org, &pid)?;
            for d in &a.decisions {
                let Some(row) = rows.iter().find(|r| r.idx == d.index) else {
                    return Err(UaError::invalid(format!("work proposal {pid} has no item {}", d.index)));
                };
                if row.status != "pending" {
                    return Err(UaError::conflict(format!("item {} is {}, not pending", d.index, row.status)));
                }
            }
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
                let notes =
                    compose_task_notes(&frozen.notes, &scope_json, &pid, d.index, &frozen.digest, &p.reporting_mode);
                // The task is created in the proposal's organization.
                let task_id = insert_task(
                    tx,
                    &org,
                    NewTask::simple(frozen.title.clone(), notes, &frozen.priority),
                    &who,
                )?;
                tx.execute(
                    "UPDATE work_proposal_items SET title = ?3, notes = ?4, scope_json = ?5, priority = ?6, \
                     contract_digest = ?7, edited = ?8, status = 'approved', approving_by = ?9, approving_at = ?10, \
                     decided_by = ?9, decided_at = ?10, task_id = ?11 \
                     WHERE org_id = ?12 AND proposal_id = ?1 AND idx = ?2 AND status = 'pending'",
                    params![
                        pid,
                        d.index,
                        frozen.title,
                        frozen.notes,
                        scope_json,
                        frozen.priority,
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
    if contract_digest(&row.title, &row.notes, &scope) != row.contract_digest {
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
    let expected = compose_task_notes(&row.notes, &row.scope_json, &pid, idx, &row.contract_digest, &mode);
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
        assert_eq!(contract_digest("t", "n", &scope).len(), 64);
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
        assert_eq!(contract_digest("t", "n", &fwd), contract_digest("t", "n", &rev));
    }

    #[test]
    fn the_contract_block_ends_with_its_delimiter() {
        let block = compose_task_notes("do it", "{}", "wp_0123456789ab", 0, "d", "final_only");
        assert!(block.starts_with("do it\n\n[proposal: wp_0123456789ab#0]\n"), "{block}");
        assert!(block.ends_with(&format!("[reporting: final_only]\n{CONTRACT_END}")), "{block}");
        assert!(
            compose_task_notes("", "{}", "wp_0123456789ab", 0, "d", "final_only").starts_with("[proposal:")
        );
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
