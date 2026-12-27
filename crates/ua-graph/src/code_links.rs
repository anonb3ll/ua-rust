//! Links between code symbols and the tasks whose merges changed them
//! (`docs/graph.md`, "Code symbols").
//!
//! One merge is recorded in one write transaction with one
//! `agent.code.changes_recorded` event, however many symbols it touched, so
//! this module writes its nodes and edges in a batch and enforces the domain
//! rules itself: closed kinds, `system` provenance, the graph quotas, and that
//! a merge is recorded at most once and never after it was withdrawn.
//!
//! What changed in a merge is worked out in `ua-tools`
//! (`families/code_links.rs`), outside the transaction.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use sha2::{Digest, Sha256};
use ua_core::{UaError, UaResult};
use ua_store::WriteTx;
use ua_store::code_links::{
    self as store, CHANNEL_QUEUED, CHANNEL_RECORDED, CHANNEL_SKIPPED, CHANNEL_WITHDRAWN, MergeState,
    SCOPE_PREFIX,
};
use ua_store::graph::{GraphRead, GraphRepo, NewGraphEdge, NewGraphNode};
use ua_store::ledger::{self, EventInput};
use ulid::Ulid;

use crate::types::{AssertedByKind, DISPLAY_LABEL_MAX_BYTES, EdgeKind, NodeKind, SourceKind, Visibility};

/// Most symbol links one merge writes; past it every link names a whole file.
pub const MAX_SYMBOLS_PER_MERGE: usize = 250;
/// Most files one merge may change and still be recorded.
pub const MAX_FILES_PER_MERGE: usize = 500;
/// Longest path and longest qualified name a node may carry, in bytes.
pub const MAX_NAME_BYTES: usize = 1024;

/// What a merge did to a symbol or a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Change {
    Added,
    Modified,
    Removed,
}

impl Change {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Removed => "removed",
        }
    }
}

/// Where the changed files were read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    Git,
    Forge,
}

impl Evidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Git => "git",
            Self::Forge => "forge",
        }
    }
}

/// One changed symbol, or one changed file when `qualified_name` is empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolChange {
    pub path: String,
    pub qualified_name: String,
    /// Last segment of the qualified name; empty for a file.
    pub name: String,
    pub language: Option<String>,
    pub symbol_kind: Option<String>,
    pub change: Change,
    /// The file could not be split into symbols, so the link says only that
    /// something in it changed. `false` on a file link means the change is
    /// known to lie outside every declaration.
    pub whole_file: bool,
}

/// Everything one merge changed.
#[derive(Debug, Clone)]
pub struct ChangeSet {
    pub org_id: String,
    pub task_id: i64,
    /// Full lowercase merge commit id.
    pub commit: String,
    /// `owner/name`, lowercase.
    pub repo: String,
    /// Commit time, normalized UTC.
    pub committed_at: String,
    pub evidence: Evidence,
    pub files: usize,
    /// Files left out because their path is longer than [`MAX_NAME_BYTES`].
    pub skipped_paths: usize,
    pub changes: Vec<SymbolChange>,
}

/// The graph limits a merge honours; `0` means no limit.
#[derive(Debug, Clone, Copy)]
pub struct Caps {
    pub max_nodes_per_org: u64,
    pub max_edges_per_org: u64,
    pub max_live_edges_per_node: u64,
}

impl Caps {
    /// Most live `changes` edges one task may hold: half its edge allowance.
    /// The rest stays free for what people write on a task (dependencies, its
    /// goal, sources), which a background recorder must never crowd out.
    fn max_changes_per_task(&self) -> u64 {
        self.max_live_edges_per_node.div_ceil(2)
    }
}

/// What [`record_changes`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Recorded {
        edges: usize,
    },
    /// The merge was recorded before; nothing was written.
    AlreadyRecorded,
    /// The match was withdrawn; it stays withdrawn.
    Withdrawn,
    /// A graph limit has no room for the whole merge; nothing was written.
    Quota,
}

/// `external_id` of a `code_symbol` node: `cs1:` and the SHA-256 of the
/// canonical JSON of its repository, path and qualified name.
pub fn external_id(repo: &str, path: &str, qualified_name: &str) -> String {
    let key = json!([repo, path, qualified_name]).to_string();
    format!("cs1:{}", hex::encode(Sha256::digest(key.as_bytes())))
}

/// `s` cut to at most `max` bytes at a character boundary.
fn clip(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The state of one (task, merge) pair, from the ledger and the graph: any
/// closed link counts as a withdrawal even if its event were missing.
fn state(tx: &WriteTx<'_>, org: &str, task_id: i64, commit: &str) -> UaResult<Option<MergeState>> {
    let known = store::merge_records(tx, org, Some(task_id))?
        .into_iter()
        .find(|r| r.commit == commit)
        .map(|r| r.state);
    if known != Some(MergeState::Withdrawn) && store::has_change_edges(tx, org, task_id, commit)? {
        let live = !store::live_change_edges(tx, org, task_id, Some(commit))?.is_empty();
        return Ok(Some(if live { MergeState::Recorded } else { MergeState::Withdrawn }));
    }
    Ok(known)
}

fn append(tx: &mut WriteTx<'_>, input: EventInput) -> UaResult<Option<i64>> {
    Ok(ledger::append(tx, input)?.map(|e| e.seq))
}

/// Queue one matched merge. Idempotent: one event per (task, commit).
pub fn queue_merge(tx: &mut WriteTx<'_>, org: &str, task_id: i64, commit: &str, pr: u64) -> UaResult<bool> {
    tx.require_active_org(org)?;
    let payload = json!({ "org_id": org, "task_id": task_id, "commit": commit, "pr": pr });
    let key = format!("code_links.queued:{org}:{task_id}:{commit}");
    let event = EventInput::new(org, CHANNEL_QUEUED, payload).by("system").dedupe(key);
    Ok(append(tx, event)?.is_some())
}

/// Record why one attempt wrote nothing, unless the merge was recorded or
/// withdrawn in the meantime.
pub fn skip_merge(
    tx: &mut WriteTx<'_>,
    org: &str,
    task_id: i64,
    commit: &str,
    reason: &str,
) -> UaResult<bool> {
    tx.require_active_org(org)?;
    if matches!(state(tx, org, task_id, commit)?, Some(MergeState::Recorded | MergeState::Withdrawn)) {
        return Ok(false);
    }
    let payload = json!({ "org_id": org, "task_id": task_id, "commit": commit, "reason": reason });
    append(tx, EventInput::new(org, CHANNEL_SKIPPED, payload).by("system"))?;
    Ok(true)
}

/// Write every link of one merge, or none.
pub fn record_changes(tx: &mut WriteTx<'_>, set: &ChangeSet, caps: Caps) -> UaResult<Outcome> {
    let org = set.org_id.as_str();
    tx.require_active_org(org)?;
    match state(tx, org, set.task_id, &set.commit)? {
        Some(MergeState::Withdrawn) => return Ok(Outcome::Withdrawn),
        Some(MergeState::Recorded) => return Ok(Outcome::AlreadyRecorded),
        _ => {}
    }
    let (exists, _) = store::task_repo(tx, org, set.task_id)?;
    if !exists {
        return Err(UaError::not_found(format!("task {} not found", set.task_id)));
    }

    // One link per symbol: a name changed twice in one file is one change.
    let mut changes: BTreeMap<String, &SymbolChange> = BTreeMap::new();
    for c in &set.changes {
        if c.path.len() > MAX_NAME_BYTES || c.qualified_name.len() > MAX_NAME_BYTES {
            return Err(UaError::invalid("a changed path or symbol name is too long to link"));
        }
        changes.insert(external_id(&set.repo, &c.path, &c.qualified_name), c);
    }

    let now = ua_core::time::now();
    let kind = NodeKind::CodeSymbol.as_str();
    let task_key = set.task_id.to_string();
    let task_node = tx.find_node_by_external_internal(org, NodeKind::Task.as_str(), &task_key)?;
    let mut targets: Vec<(String, &SymbolChange)> = Vec::with_capacity(changes.len());
    let mut new_symbols: Vec<(String, String, &SymbolChange)> = Vec::new();
    for (ext, change) in &changes {
        let id = match tx.find_node_by_external_internal(org, kind, ext)? {
            Some(row) => {
                if over(
                    tx.count_node_live_edges_capped(org, &row.id, cap(caps.max_live_edges_per_node))?,
                    1,
                    caps.max_live_edges_per_node,
                ) {
                    return Ok(Outcome::Quota);
                }
                row.id
            }
            None => {
                let id = Ulid::generate().to_string();
                new_symbols.push((id.clone(), ext.clone(), change));
                id
            }
        };
        targets.push((id, change));
    }
    let new_nodes = new_symbols.len() + usize::from(task_node.is_none());
    let (task_edges, task_changes) = match &task_node {
        Some(row) => (
            tx.count_node_live_edges_capped(org, &row.id, cap(caps.max_live_edges_per_node))?,
            store::live_change_edges(tx, org, set.task_id, None)?.len(),
        ),
        None => (0, 0),
    };
    if over(
        usize::try_from(tx.count_org_nodes(org)?).unwrap_or(usize::MAX),
        new_nodes,
        caps.max_nodes_per_org,
    ) || over(
        usize::try_from(tx.count_org_edges(org)?).unwrap_or(usize::MAX),
        targets.len(),
        caps.max_edges_per_org,
    ) || over(task_edges, targets.len(), caps.max_live_edges_per_node)
        || over(task_changes, targets.len(), caps.max_changes_per_task())
    {
        return Ok(Outcome::Quota);
    }

    // The event first: every row below names it as its source.
    let edge_ids: Vec<String> = targets.iter().map(|_| Ulid::generate().to_string()).collect();
    let sorted: BTreeSet<&str> = edge_ids.iter().map(String::as_str).collect();
    let digest = hex::encode(Sha256::digest(sorted.into_iter().collect::<Vec<_>>().join("\n").as_bytes()));
    let count = |f: &dyn Fn(&SymbolChange) -> bool| changes.values().filter(|c| f(c)).count();
    let payload = json!({
        "org_id": org,
        "task_id": set.task_id,
        "commit": set.commit,
        "evidence": set.evidence.as_str(),
        "files": set.files,
        "edges": targets.len(),
        "added": count(&|c| c.change == Change::Added),
        "modified": count(&|c| c.change == Change::Modified),
        "removed": count(&|c| c.change == Change::Removed),
        "whole_file": count(&|c| c.whole_file),
        "skipped_paths": set.skipped_paths,
        "edge_ids_sha256": digest,
    });
    let seq = append(tx, EventInput::new(org, CHANNEL_RECORDED, payload).by("system"))?
        .ok_or_else(|| UaError::internal("the changes_recorded event was not appended"))?;
    let source_ref = format!("event:{seq}");

    let node =
        |id: String, kind: NodeKind, external_id: String, label: Option<String>, meta: String| NewGraphNode {
            id,
            org_id: org.to_string(),
            kind: kind.as_str().to_string(),
            external_id,
            display_label: label,
            visibility: Visibility::Org.as_str().to_string(),
            team_id: None,
            owner_type: None,
            owner_id: None,
            asserted_by: "system".to_string(),
            asserted_by_kind: AssertedByKind::System.as_str().to_string(),
            source_kind: SourceKind::Mirror.as_str().to_string(),
            source_ref: source_ref.clone(),
            meta_json: meta,
            created_at: now.clone(),
            updated_at: now.clone(),
        };
    let mut nodes = Vec::with_capacity(new_nodes);
    let task_node_id = match task_node {
        Some(row) => row.id,
        None => {
            let id = Ulid::generate().to_string();
            nodes.push(node(id.clone(), NodeKind::Task, task_key, None, "{}".to_string()));
            id
        }
    };
    for (id, ext, c) in new_symbols {
        let label = if c.qualified_name.is_empty() { &c.path } else { &c.qualified_name };
        let mut meta = json!({ "repo": set.repo, "path": c.path, "qualified_name": c.qualified_name });
        if !c.name.is_empty() {
            meta["name"] = json!(c.name);
        }
        if let Some(l) = &c.language {
            meta["language"] = json!(l);
        }
        if let Some(k) = &c.symbol_kind {
            meta["symbol_kind"] = json!(k);
        }
        let label = clip(label, DISPLAY_LABEL_MAX_BYTES).to_string();
        nodes.push(node(id, NodeKind::CodeSymbol, ext, Some(label), meta.to_string()));
    }
    tx.insert_nodes_batch(&nodes)?;

    let edges: Vec<NewGraphEdge> = targets
        .iter()
        .zip(&edge_ids)
        .map(|((dst, c), id)| {
            let mut meta = json!({
                "evidence": set.evidence.as_str(),
                "change": c.change.as_str(),
                "committed_at": set.committed_at,
            });
            if c.whole_file {
                meta["granularity"] = json!("file");
            }
            NewGraphEdge {
                id: id.clone(),
                org_id: org.to_string(),
                src_id: task_node_id.clone(),
                dst_id: dst.clone(),
                kind: EdgeKind::Changes.as_str().to_string(),
                assertion_scope: format!("{SCOPE_PREFIX}{}", set.commit),
                state: "active".to_string(),
                weight: 1.0,
                asserted_by: "system".to_string(),
                asserted_by_kind: AssertedByKind::System.as_str().to_string(),
                asserted_at: now.clone(),
                source_kind: SourceKind::Mirror.as_str().to_string(),
                source_ref: source_ref.clone(),
                valid_from: now.clone(),
                valid_to: None,
                meta_json: meta.to_string(),
            }
        })
        .collect();
    tx.insert_edges_batch(&edges)?;
    Ok(Outcome::Recorded { edges: edges.len() })
}

/// A probe limit one past `max`, so a full node is told from a nearly full one.
fn cap(max: u64) -> usize {
    usize::try_from(max).unwrap_or(usize::MAX).saturating_add(1)
}

fn over(have: usize, adding: usize, max: u64) -> bool {
    max > 0 && have.saturating_add(adding) as u64 > max
}

/// Withdraw one wrong match: close its live links and record that it must not
/// be recorded again. Returns the number of links closed, or `None` when it
/// was withdrawn already.
pub fn withdraw(
    tx: &mut WriteTx<'_>,
    org: &str,
    task_id: i64,
    commit: &str,
    reason: serde_json::Value,
    by: &str,
) -> UaResult<Option<usize>> {
    tx.require_active_org(org)?;
    match state(tx, org, task_id, commit)? {
        None => {
            return Err(UaError::not_found(format!("no merge {commit} is matched to task {task_id}")));
        }
        Some(MergeState::Withdrawn) => return Ok(None),
        _ => {}
    }
    let closed = close(tx, org, task_id, Some(commit))?;
    let payload =
        json!({ "org_id": org, "task_id": task_id, "commit": commit, "edges": closed, "reason": reason });
    append(tx, EventInput::new(org, CHANNEL_WITHDRAWN, payload).by(by))?;
    Ok(Some(closed))
}

/// Close every link of a task that is being deleted, with one event. A task
/// no merge was matched to writes nothing.
pub fn close_for_deleted_task(tx: &mut WriteTx<'_>, org: &str, task_id: i64) -> UaResult<()> {
    tx.require_active_org(org)?;
    let closed = close(tx, org, task_id, None)?;
    let matched =
        store::merge_records(tx, org, Some(task_id))?.iter().any(|r| r.state != MergeState::Withdrawn);
    if closed > 0 || matched {
        let payload = json!({ "org_id": org, "task_id": task_id, "commit": null, "edges": closed,
                              "reason": "task_deleted" });
        append(tx, EventInput::new(org, CHANNEL_WITHDRAWN, payload).by("system"))?;
    }
    Ok(())
}

fn close(tx: &mut WriteTx<'_>, org: &str, task_id: i64, commit: Option<&str>) -> UaResult<usize> {
    let ids = store::live_change_edges(tx, org, task_id, commit)?;
    let now = ua_core::time::now();
    for id in &ids {
        tx.close_edge(org, id, &now)?;
    }
    Ok(ids.len())
}
