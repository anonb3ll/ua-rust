//! Vault `vault_note` / `links_to` indexing in the shared graph store
//! (`docs/graph.md` C2, `docs/knowledge-graph.md` K4, task #3146 Slice 1).
//!
//! Projects Markdown notes in the default organization's vault into
//! `graph_nodes(kind = 'vault_note', external_id = '<rel_path>')` and
//! reconciles `[[wikilink]]` edges (`kind = 'links_to'`,
//! `assertion_scope = 'vault:wikilink'`) using `system` / `mirror` provenance.
//!
//! Full-vault syncs enforce the `#3119` fail-safe guard
//! ([`ua_graph::extract::check_replace_failsafe`]): if a sync would close
//! more than 10 live `vault:wikilink` edges AND more than 75% of them, it is
//! refused (`ingest_failsafe_triggered`) unless `force == true` (in which
//! case the override is ledgered on `agent.vault.graph_sync_forced`).
//!
//! Every sync has two steps (task #3167). *Plan* reads the index, then walks
//! the vault and reads and hashes notes, with no write transaction open.
//! *Apply* opens the transaction, checks that the plan still holds, and writes
//! rows. A plan no longer holds when a note it would index changed on disk
//! (compared by file metadata, [`FileStamp`]) or when another sync changed the
//! index ([`IndexSnapshot`]). Apply then writes nothing and the sync plans
//! again, up to [`SYNC_ATTEMPTS`] times.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::SystemTime;

use regex::Regex;
use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{DEFAULT_ORG, UaError, UaResult};
use ua_graph::{
    AssertEdgeRequest, AssertedByKind, CycleCheckPolicy, EdgeKind, EdgeState, EnsureNodeRequest, FieldPatch,
    NodeKind, PrincipalId, Provenance, RetractEdgeRequest, SourceKind, UpdateNodeRequest, Visibility,
    assert_edge, extract::check_replace_failsafe, graph_node_ensure, graph_node_update, retract_edge,
};
use ua_store::WriteTx;
use ua_store::graph::{GraphRepo, VisibilityScope};
use ua_store::kg;

use super::{SEARCH_FILE_MAX_BYTES, Vault, links, read_text_lossy, stem};
use crate::Hub;
use crate::families::workspace::beneath;

/// `assertion_scope` stamped on hub-mirrored vault wikilink edges so sync
/// never clobbers generic caller-asserted `links_to` edges.
pub const VAULT_LINK_SCOPE: &str = "vault:wikilink";

/// Ledger channel recorded when a caller explicitly forces a vault graph sync
/// past the `#3119` fail-safe threshold.
pub const EVENT_VAULT_GRAPH_SYNC_FORCED: &str = "agent.vault.graph_sync_forced";

static H1: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^#\s+(.+?)\s*$").expect("static regex"));

/// How often a sync plans before it gives up on a vault or index that keeps
/// changing. Giving up writes nothing, and `vault_query` walks the disk for any
/// note whose indexed digest is not the one on disk.
const SYNC_ATTEMPTS: usize = 4;

/// Runs this process's vault syncs one at a time, so they do not invalidate
/// each other's plans. Correctness does not rest on it: [`IndexSnapshot`]
/// catches a sync in another process.
static SYNC_LOCK: Mutex<()> = Mutex::new(());

/// Summary returned by the vault graph syncs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct VaultSyncReport {
    pub notes_seen: usize,
    pub nodes_created: usize,
    pub nodes_updated: usize,
    pub nodes_archived: usize,
    pub edges_created: usize,
    pub edges_retracted: usize,
    pub forced: bool,
}

fn mirror_provenance(rel_path: &str) -> Provenance {
    let candidate = format!("mirror:vault:{rel_path}");
    let source_ref = if candidate.len() <= ua_graph::types::SOURCE_REF_MAX_BYTES {
        candidate
    } else {
        "mirror:vault".to_string()
    };
    Provenance {
        asserted_by: PrincipalId::system(),
        asserted_by_kind: AssertedByKind::System,
        source_kind: SourceKind::Mirror,
        source_ref,
    }
}

/// `meta_json` key holding the lowercase hex SHA-256 digest of a vault note's
/// indexed Markdown content, verified by `vault_query` before trusting the
/// indexed graph.
pub(crate) const META_CONTENT_SHA256: &str = "content_sha256";

pub(crate) fn content_sha256(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

fn note_title(content: &str, fallback_stem: &str) -> String {
    let raw =
        H1.captures(content).map(|c| c[1].trim().to_string()).unwrap_or_else(|| fallback_stem.to_string());
    if raw.len() <= ua_graph::types::DISPLAY_LABEL_MAX_BYTES {
        raw
    } else {
        let mut end = ua_graph::types::DISPLAY_LABEL_MAX_BYTES;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        raw[..end].trim_end().to_string()
    }
}

struct VaultCatalog {
    files: Vec<(String, PathBuf)>,
    by_path_key: HashMap<String, String>,
    by_stem: HashMap<String, String>,
}

impl VaultCatalog {
    fn scan(v: &Vault) -> Self {
        probe::hit(&v.root, probe::Stage::DiskRead);
        let mut files = Vec::new();
        let mut by_path_key = HashMap::new();
        let mut by_stem = HashMap::new();
        for f in v.notes_under(&v.root) {
            let rel = v.rel(&f);
            if rel.is_empty() || rel.len() > ua_graph::types::EXTERNAL_ID_MAX_BYTES {
                continue;
            }
            let pkey = links::target_path(&rel);
            by_path_key.entry(pkey).or_insert_with(|| rel.clone());
            let s = stem(&f);
            by_stem.entry(s).or_insert_with(|| rel.clone());
            files.push((rel, f));
        }
        Self { files, by_path_key, by_stem }
    }

    fn resolve_target(&self, raw_target: &str) -> Option<&str> {
        let pkey = links::target_path(raw_target);
        if let Some(rel) = self.by_path_key.get(&pkey) {
            return Some(rel.as_str());
        }
        if !raw_target.contains('/') && !raw_target.contains('\\') {
            let name = links::target_name(raw_target);
            if let Some(rel) = self.by_stem.get(&name) {
                return Some(rel.as_str());
            }
        }
        None
    }

    fn resolved_links(&self, src_rel: &str, content: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for l in links::extract(content) {
            if let Some(dst_rel) = self.resolve_target(&l.target)
                && dst_rel != src_rel
            {
                out.insert(dst_rel.to_string());
            }
        }
        out
    }
}

/// Read one note for indexing.
fn read_for_index(v: &Vault, path: &Path) -> Option<String> {
    probe::hit(&v.root, probe::Stage::DiskRead);
    read_text_lossy(&v.root, path, SEARCH_FILE_MAX_BYTES)
}

/// File metadata that changes when a note is edited or replaced. Taken before
/// the note is read and compared inside the write transaction, where reading
/// and hashing the note again would hold the writer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    /// `(inode, ctime seconds, ctime nanoseconds)`: catches an edit that keeps
    /// the size and restores the modification time.
    #[cfg(unix)]
    change: (u64, i64, i64),
}

impl FileStamp {
    fn of(v: &Vault, path: &Path) -> Option<Self> {
        let meta = beneath::open_file(&v.root, path).ok()?.metadata().ok()?;
        Some(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            change: {
                use std::os::unix::fs::MetadataExt;
                (meta.ino(), meta.ctime(), meta.ctime_nsec())
            },
        })
    }
}

/// The live `vault_note` rows a plan was made against: path to node id and
/// indexed content digest. Any sync that could make a plan wrong (a note
/// added, archived or indexed with other content) changes it.
type IndexSnapshot = BTreeMap<String, (String, Option<String>)>;

/// The content digest stored in a `vault_note` row's `meta_json`.
pub(crate) fn stored_digest(meta_json: &str) -> Option<String> {
    serde_json::from_str::<Value>(meta_json)
        .ok()
        .and_then(|m| m.get(META_CONTENT_SHA256).and_then(Value::as_str).map(str::to_string))
}

/// Remove `content_sha256` from a `vault_note` row's `meta_json` when present,
/// returning the updated JSON object to write.
fn meta_without_digest(meta_json: &str) -> Option<Value> {
    let mut obj = serde_json::from_str::<Value>(meta_json).ok().and_then(|v| v.as_object().cloned())?;
    obj.remove(META_CONTENT_SHA256).map(|_| Value::Object(obj))
}

fn index_snapshot(conn: &Connection) -> UaResult<IndexSnapshot> {
    Ok(kg::live_vault_note_nodes(conn, DEFAULT_ORG)?
        .into_iter()
        .map(|n| (n.external_id, (n.id, stored_digest(&n.meta_json))))
        .collect())
}

/// Graph quotas applied to every synced row.
#[derive(Debug, Clone, Copy)]
struct Limits {
    max_nodes: u64,
    max_edges: u64,
    max_live_edges: u64,
}

impl Limits {
    fn of(hub: &Hub) -> Self {
        let cfg = hub.cfg();
        Self {
            max_nodes: cfg.graph_max_nodes_per_org,
            max_edges: cfg.graph_max_edges_per_org,
            max_live_edges: cfg.graph_max_live_edges_per_node,
        }
    }
}

/// Plan against a fresh [`IndexSnapshot`] and apply in one write transaction,
/// again while `apply` answers `None` (the plan no longer holds).
fn plan_and_apply<P>(
    hub: &Hub,
    v: &Vault,
    plan: impl Fn(&IndexSnapshot) -> P,
    apply: impl Fn(&mut WriteTx<'_>, &P) -> UaResult<Option<VaultSyncReport>>,
) -> UaResult<VaultSyncReport> {
    for _ in 0..SYNC_ATTEMPTS {
        // The index first, the disk second: a sync that commits in between
        // leaves the snapshot stale, and apply refuses the plan.
        let seen = hub.db().read(index_snapshot)?;
        let planned = plan(&seen);
        probe::hit(&v.root, probe::Stage::Planned);
        let applied = hub.db().write(|tx| {
            if index_snapshot(tx)? != seen {
                return Ok(None);
            }
            apply(tx, &planned)
        })?;
        if let Some(report) = applied {
            return Ok(report);
        }
    }
    Err(UaError::conflict("the vault kept changing while it was being indexed; nothing was indexed"))
}

/// Ensure the live `vault_note` row of `rel_path`. `title: None` means the
/// title is unknown: an existing label is kept, and a new row is labelled with
/// its path.
fn ensure_vault_node(
    tx: &mut WriteTx<'_>,
    rel_path: &str,
    title: Option<&str>,
    content_hash: Option<&str>,
    max_nodes: u64,
    report: &mut VaultSyncReport,
) -> UaResult<String> {
    let prov = mirror_provenance(rel_path);
    let initial_meta = content_hash.map(|h| json!({ META_CONTENT_SHA256: h }));
    let (node, created) = graph_node_ensure(
        tx,
        EnsureNodeRequest {
            org_id: DEFAULT_ORG.to_string(),
            kind: NodeKind::VaultNote,
            external_id: rel_path.to_string(),
            display_label: Some(title.unwrap_or(rel_path).to_string()),
            visibility: Visibility::Org,
            team_id: None,
            owner_type: None,
            owner_id: None,
            provenance: prov,
            meta_json: initial_meta,
            max_nodes_per_org: max_nodes,
        },
    )?;
    if created {
        report.nodes_created += 1;
        return Ok(node.id);
    }
    let new_label = title.filter(|t| node.display_label.as_deref() != Some(*t));
    let was_archived = node.archived_at.is_some();
    let updated_meta = match content_hash {
        Some(h) => {
            let mut obj = serde_json::from_str::<Value>(&node.meta_json)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            let same = obj.get(META_CONTENT_SHA256).and_then(Value::as_str) == Some(h);
            if same {
                None
            } else {
                obj.insert(META_CONTENT_SHA256.to_string(), Value::String(h.to_string()));
                Some(Value::Object(obj))
            }
        }
        // Unarchiving a row as a link-target stub (no content read) must never
        // carry forward a pre-archive digest, whose outgoing edges were retracted.
        None if was_archived => meta_without_digest(&node.meta_json),
        None => None,
    };
    if new_label.is_some() || was_archived || updated_meta.is_some() {
        graph_node_update(
            tx,
            UpdateNodeRequest {
                org_id: DEFAULT_ORG.to_string(),
                node_id: node.id.clone(),
                actor: PrincipalId::system(),
                actor_kind: AssertedByKind::System,
                visibility: None,
                team_id: FieldPatch::Unchanged,
                owner_type: FieldPatch::Unchanged,
                owner_id: FieldPatch::Unchanged,
                display_label: new_label.map_or(FieldPatch::Unchanged, |t| FieldPatch::Set(t.to_string())),
                meta_json: updated_meta,
                archived_at: if was_archived { FieldPatch::Clear } else { FieldPatch::Unchanged },
            },
        )?;
        report.nodes_updated += 1;
    }
    Ok(node.id)
}

fn reconcile_outgoing_links(
    tx: &mut WriteTx<'_>,
    src_rel: &str,
    src_id: &str,
    desired_dst_ids: &BTreeSet<String>,
    limits: Limits,
    report: &mut VaultSyncReport,
) -> UaResult<()> {
    let existing = kg::live_vault_links_from(tx, DEFAULT_ORG, src_id, VAULT_LINK_SCOPE)?;
    let mut kept = BTreeSet::new();
    for (edge_id, dst_id) in existing {
        if desired_dst_ids.contains(&dst_id) && kept.insert(dst_id) {
            continue;
        }
        retract_edge(
            tx,
            RetractEdgeRequest {
                org_id: DEFAULT_ORG.to_string(),
                edge_id,
                retractor: PrincipalId::system(),
                retractor_kind: AssertedByKind::System,
                valid_to: None,
                generic: false,
            },
        )?;
        report.edges_retracted += 1;
    }
    for dst_id in desired_dst_ids {
        if !kept.contains(dst_id) {
            assert_vault_link(tx, src_rel, src_id, dst_id, limits, report)?;
        }
    }
    Ok(())
}

fn assert_vault_link(
    tx: &mut WriteTx<'_>,
    src_rel: &str,
    src_id: &str,
    dst_id: &str,
    limits: Limits,
    report: &mut VaultSyncReport,
) -> UaResult<()> {
    assert_edge(
        tx,
        AssertEdgeRequest {
            org_id: DEFAULT_ORG.to_string(),
            src_id: src_id.to_string(),
            dst_id: dst_id.to_string(),
            kind: EdgeKind::LinksTo,
            assertion_scope: VAULT_LINK_SCOPE.to_string(),
            state: EdgeState::Active,
            weight: 1.0,
            provenance: mirror_provenance(src_rel),
            valid_from: None,
            valid_to: None,
            meta_json: None,
            scope: VisibilityScope::org_only(),
            generic: false,
            max_edges_per_org: limits.max_edges,
            max_live_edges_per_node: limits.max_live_edges,
            cycle_bounds: CycleCheckPolicy::default(),
        },
    )?;
    report.edges_created += 1;
    Ok(())
}

/// Archive a `vault_note` row whose file is gone, retract its `vault:wikilink`
/// edges, and drop `meta_json.content_sha256` so an unarchived target stub
/// never looks current without its outgoing links.
fn archive_vault_node(
    tx: &mut WriteTx<'_>,
    node_id: &str,
    now: &str,
    report: &mut VaultSyncReport,
) -> UaResult<()> {
    for edge_id in kg::live_vault_links_touching(tx, DEFAULT_ORG, node_id, VAULT_LINK_SCOPE)? {
        retract_edge(
            tx,
            RetractEdgeRequest {
                org_id: DEFAULT_ORG.to_string(),
                edge_id,
                retractor: PrincipalId::system(),
                retractor_kind: AssertedByKind::System,
                valid_to: None,
                generic: false,
            },
        )?;
        report.edges_retracted += 1;
    }
    let cleared_meta =
        tx.find_node_by_id_internal(DEFAULT_ORG, node_id)?.and_then(|n| meta_without_digest(&n.meta_json));
    graph_node_update(
        tx,
        UpdateNodeRequest {
            org_id: DEFAULT_ORG.to_string(),
            node_id: node_id.to_string(),
            actor: PrincipalId::system(),
            actor_kind: AssertedByKind::System,
            visibility: None,
            team_id: FieldPatch::Unchanged,
            owner_type: FieldPatch::Unchanged,
            owner_id: FieldPatch::Unchanged,
            display_label: FieldPatch::Unchanged,
            meta_json: cleared_meta,
            archived_at: FieldPatch::Set(now.to_string()),
        },
    )?;
    report.nodes_archived += 1;
    Ok(())
}

/// One note as read from disk by a full sync.
struct ScannedNote {
    path: PathBuf,
    stamp: Option<FileStamp>,
    title: String,
    digest: String,
    targets: BTreeSet<String>,
}

fn scan_vault(v: &Vault) -> BTreeMap<String, ScannedNote> {
    let catalog = VaultCatalog::scan(v);
    let mut notes = BTreeMap::new();
    for (rel, path) in &catalog.files {
        let stamp = FileStamp::of(v, path);
        let Some(content) = read_for_index(v, path) else { continue };
        notes.insert(
            rel.clone(),
            ScannedNote {
                path: path.clone(),
                stamp,
                title: note_title(&content, &stem(path)),
                digest: content_sha256(&content),
                targets: catalog.resolved_links(rel, &content),
            },
        );
    }
    notes
}

/// Full-vault projection of all Markdown notes under `v.root` into
/// `graph_nodes(kind = 'vault_note')` and `graph_edges(kind = 'links_to',
/// assertion_scope = 'vault:wikilink')`.
///
/// Runs the `#3119` fail-safe check BEFORE mutating any row: closing more than
/// 10 and more than 75% of currently live `vault:wikilink` edges is refused
/// with `ingest_failsafe_triggered` unless `force == true`.
///
/// `Ok(None)`, with nothing written, when a scanned note changed since the scan.
fn apply_vault_graph(
    tx: &mut WriteTx<'_>,
    v: &Vault,
    notes_data: &BTreeMap<String, ScannedNote>,
    force: bool,
    limits: Limits,
) -> UaResult<Option<VaultSyncReport>> {
    if notes_data.values().any(|n| FileStamp::of(v, &n.path) != n.stamp) {
        return Ok(None);
    }
    let desired_pairs: BTreeSet<(&str, &str)> = notes_data
        .iter()
        .flat_map(|(rel, n)| n.targets.iter().map(move |dst| (rel.as_str(), dst.as_str())))
        .collect();

    // Read existing live nodes & edges to evaluate `#3119` fail-safe BEFORE any write.
    let existing_nodes = kg::live_vault_note_nodes(tx, DEFAULT_ORG)?;
    let path_by_id: HashMap<String, String> =
        existing_nodes.iter().map(|n| (n.id.clone(), n.external_id.clone())).collect();
    let live_edges = kg::live_vault_links_in_scope(tx, DEFAULT_ORG, VAULT_LINK_SCOPE)?;
    let closing_count = live_edges
        .iter()
        .filter(|(_, src_id, dst_id)| match (path_by_id.get(src_id), path_by_id.get(dst_id)) {
            (Some(s), Some(d)) => !desired_pairs.contains(&(s.as_str(), d.as_str())),
            _ => true,
        })
        .count();

    let forced = check_replace_failsafe(live_edges.len(), closing_count, force)?;
    if forced {
        tx.record_event(
            EVENT_VAULT_GRAPH_SYNC_FORCED,
            json!({
                "org_id": DEFAULT_ORG,
                "live_edges": live_edges.len(),
                "closing_edges": closing_count,
                "notes_seen": notes_data.len(),
            }),
            "system",
        )?;
    }

    let mut report = VaultSyncReport { notes_seen: notes_data.len(), forced, ..Default::default() };

    // 1. Ensure/update every live vault note node.
    let mut id_by_path: HashMap<String, String> = HashMap::with_capacity(notes_data.len());
    for (rel, note) in notes_data {
        let node_id =
            ensure_vault_node(tx, rel, Some(&note.title), Some(&note.digest), limits.max_nodes, &mut report)?;
        id_by_path.insert(rel.clone(), node_id);
    }

    // 2. Archive vault_note nodes that no longer exist on disk and retract their edges.
    let now = ua_core::time::now();
    for node in &existing_nodes {
        let (node_id, ext) = (&node.id, &node.external_id);
        if notes_data.contains_key(ext) {
            continue;
        }
        archive_vault_node(tx, node_id, &now, &mut report)?;
    }

    // 3. Reconcile outgoing `links_to` edges for every live note.
    for (rel, note) in notes_data {
        let Some(src_id) = id_by_path.get(rel) else { continue };
        let dst_ids: BTreeSet<String> =
            note.targets.iter().filter_map(|t| id_by_path.get(t).cloned()).collect();
        reconcile_outgoing_links(tx, rel, src_id, &dst_ids, limits, &mut report)?;
    }

    Ok(Some(report))
}

/// What one written note needs in the index, read from disk before the write
/// transaction opens.
struct NotePlan {
    path: PathBuf,
    stamp: Option<FileStamp>,
    title: String,
    digest: String,
    /// Resolved link targets with their titles; `None` when this caller may
    /// not read the target or it cannot be read.
    targets: Vec<(String, Option<String>)>,
    /// `(path, node id)` of indexed notes that link here, collected when this
    /// note's incoming links have not been indexed yet.
    backlinks: Vec<(String, String)>,
}

fn plan_note(v: &Vault, rel_path: &str, seen: &IndexSnapshot) -> Option<NotePlan> {
    let path = v.resolve(rel_path).ok()?;
    let stamp = FileStamp::of(v, &path);
    let content = read_for_index(v, &path)?;
    let catalog = VaultCatalog::scan(v);
    let targets = catalog
        .resolved_links(rel_path, &content)
        .into_iter()
        .map(|dst| {
            let title =
                v.resolve(&dst).ok().and_then(|p| read_for_index(v, &p).map(|c| note_title(&c, &stem(&p))));
            (dst, title)
        })
        .collect();
    // A live row without a digest is a stub made by a note that links here:
    // the other notes that link here were never wired to it.
    let is_new = seen.get(rel_path).is_none_or(|(_, digest)| digest.is_none());
    let mut backlinks = Vec::new();
    if is_new {
        for (other_rel, (other_id, _)) in seen {
            if other_rel == rel_path {
                continue;
            }
            // Hub mirror indexing: `other_rel` is already an indexed org-visible
            // `vault_note`, and nothing read here is returned to the caller.
            // Keep vault-root/symlink/hidden-file confinement via
            // `resolve_in_vault` while bypassing the caller's profile scope so
            // a `remote-vault-curator` write does not leave an indexed note
            // outside `Wiki/` missing its link to `rel_path`.
            let Ok(other_path) = ua_core::safety::resolve_in_vault(other_rel, &v.root, &v.write_dirs, false)
            else {
                continue;
            };
            let Some(other) = read_for_index(v, &other_path) else { continue };
            if catalog.resolved_links(other_rel, &other).contains(rel_path) {
                backlinks.push((other_rel.clone(), other_id.clone()));
            }
        }
    }
    Some(NotePlan {
        title: note_title(&content, &stem(&path)),
        digest: content_sha256(&content),
        path,
        stamp,
        targets,
        backlinks,
    })
}

/// `Ok(false)`, with nothing written, when the note changed since the plan.
fn apply_note(
    tx: &mut WriteTx<'_>,
    v: &Vault,
    rel_path: &str,
    plan: &NotePlan,
    limits: Limits,
    report: &mut VaultSyncReport,
) -> UaResult<bool> {
    if FileStamp::of(v, &plan.path) != plan.stamp {
        return Ok(false);
    }
    report.notes_seen = 1;
    let src_id =
        ensure_vault_node(tx, rel_path, Some(&plan.title), Some(&plan.digest), limits.max_nodes, report)?;
    let mut dst_ids = BTreeSet::new();
    for (dst_rel, dst_title) in &plan.targets {
        // Pass `None` for `content_hash`: only stamp a target's digest when its
        // own outgoing links have been reconciled, so an externally created
        // target stub never tricks `vault_query` into trusting an incomplete index.
        dst_ids.insert(ensure_vault_node(tx, dst_rel, dst_title.as_deref(), None, limits.max_nodes, report)?);
    }
    reconcile_outgoing_links(tx, rel_path, &src_id, &dst_ids, limits, report)?;
    for (other_rel, other_id) in &plan.backlinks {
        let wired = kg::live_vault_links_from(tx, DEFAULT_ORG, other_id, VAULT_LINK_SCOPE)?
            .iter()
            .any(|(_, dst)| dst == &src_id);
        if !wired {
            assert_vault_link(tx, other_rel, other_id, &src_id, limits, report)?;
        }
    }
    Ok(true)
}

/// Sync `rel_path`, first archiving the row of `moved_from`, in one write
/// transaction. The caller holds [`SYNC_LOCK`].
fn sync_note(hub: &Hub, v: &Vault, rel_path: &str, moved_from: Option<&str>) -> UaResult<VaultSyncReport> {
    let limits = Limits::of(hub);
    plan_and_apply(
        hub,
        v,
        |seen| {
            let old_id = moved_from.and_then(|src| seen.get(src)).map(|(id, _)| id.clone());
            (old_id, plan_note(v, rel_path, seen))
        },
        |tx, (old_id, note)| {
            let mut report = VaultSyncReport::default();
            // The note goes first: it may find the plan stale, and nothing
            // may be written by then.
            if let Some(note) = note
                && !apply_note(tx, v, rel_path, note, limits, &mut report)?
            {
                return Ok(None);
            }
            if let Some(id) = old_id {
                archive_vault_node(tx, id, &ua_core::time::now(), &mut report)?;
            }
            Ok(Some(report))
        },
    )
}

/// Incremental graph sync for one written vault note (`vault_write` /
/// `vault_journal`): ensures the note's `vault_note` node and its resolved
/// outgoing `links_to` targets, reconciles its outgoing `vault:wikilink`
/// edges, and when the note is new to the index, wires any already-indexed
/// notes on disk that link to it. Blocking.
pub(crate) fn sync_vault_note(hub: &Hub, v: &Vault, rel_path: &str) -> UaResult<VaultSyncReport> {
    let _guard = SYNC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    sync_note(hub, v, rel_path, None)
}

/// Incremental graph sync after `vault_move(source -> destination)`: archives
/// the old `vault_note` node, retracts its `vault:wikilink` edges, and syncs
/// `destination`. Blocking.
pub(crate) fn sync_vault_move(
    hub: &Hub,
    v: &Vault,
    source_rel: &str,
    dest_rel: &str,
) -> UaResult<VaultSyncReport> {
    let _guard = SYNC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    sync_note(hub, v, dest_rel, Some(source_rel))
}

/// Public entry point for full-vault graph sync against `hub`'s configured
/// vault (used by K4 ingest pipelines, scheduled jobs, and integration tests).
/// Enforces the default-org vault fence (`org_unsupported`) and `#3119`
/// fail-safe guard.
pub fn sync_vault_for_hub(
    hub: &crate::Hub,
    caller: &ua_core::Caller,
    force: bool,
) -> UaResult<VaultSyncReport> {
    if caller.org_id != DEFAULT_ORG {
        return Err(ua_core::UaError::denied(
            "org_unsupported",
            "the vault belongs to the default organization, and this organization has no vault configured",
        ));
    }
    let cfg = hub.cfg();
    let Some(path) = cfg.vault_path.as_ref().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(ua_core::UaError::denied(
            "vault_not_configured",
            "the vault is not configured; set vault_path (UA_VAULT_PATH) to a Markdown vault root",
        ));
    };
    let root = path.canonicalize().map_err(|_| {
        ua_core::UaError::not_found(
            "the configured vault root does not exist on this host; create it or fix vault_path",
        )
    })?;
    let v = Vault {
        root,
        write_dirs: cfg.vault_write_dirs.clone(),
        inbox: cfg.vault_inbox_dir.trim().trim_matches('/').to_string(),
        caller: caller.clone(),
        operator: ua_org::authz::Authz::new(cfg).holds(
            caller,
            &[ua_org::authz::Authority::Operator],
            DEFAULT_ORG,
        ),
        vault_write_scope: match crate::registry::resolve_effective(hub, caller) {
            crate::registry::EffectiveProfile::Resolved { resolved, .. } => {
                resolved.constraints.vault_write_scope
            }
            crate::registry::EffectiveProfile::PolicyUnavailable(_)
            | crate::registry::EffectiveProfile::UnknownProfile(_) => ua_core::VaultWriteScope::CuratedOnly,
        },
    };
    let limits = Limits::of(hub);
    let _guard = SYNC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    plan_and_apply(hub, &v, |_| scan_vault(&v), |tx, notes| apply_vault_graph(tx, &v, notes, force, limits))
}

/// Read Markdown notes from the configured vault for KG episode ingestion
/// (`(rel_path, title, content)`), strictly confined beneath `vault_path`.
/// When `only_paths` is `Some`, reads only those vault-relative paths; when
/// `None`, scans up to `limit` notes under the vault root.
pub(crate) fn read_vault_notes_for_kg(
    cfg: &ua_core::Config,
    only_paths: Option<&[String]>,
    limit: usize,
) -> UaResult<Vec<(String, String, String)>> {
    let Some(path) = cfg.vault_path.as_ref().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(ua_core::UaError::denied(
            "vault_not_configured",
            "the vault is not configured; set vault_path (UA_VAULT_PATH) to a Markdown vault root",
        ));
    };
    let root = path.canonicalize().map_err(|_| {
        ua_core::UaError::not_found(
            "the configured vault root does not exist on this host; create it or fix vault_path",
        )
    })?;
    if !root.is_dir() {
        return Err(ua_core::UaError::invalid("the configured vault root is not a directory"));
    }
    let mut out = Vec::new();
    match only_paths {
        Some(paths) => {
            for raw in paths.iter().take(limit) {
                let p = ua_core::safety::resolve_in_vault(raw, &root, &cfg.vault_write_dirs, false)?;
                let Some(content) = read_text_lossy(&root, &p, SEARCH_FILE_MAX_BYTES) else {
                    return Err(ua_core::UaError::not_found(format!("vault note not found: {raw}")));
                };
                let rel = p.strip_prefix(&root).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                let title = note_title(&content, &stem(&p));
                out.push((rel, title, content));
            }
        }
        None => {
            // Walk deterministically via ignore::WalkBuilder with hidden skipped,
            // matching `Vault::notes_under`.
            let mut files = Vec::new();
            for entry in ignore::WalkBuilder::new(&root)
                .hidden(true)
                .git_ignore(false)
                .git_global(false)
                .git_exclude(false)
                .build()
                .flatten()
            {
                if entry.file_type().is_some_and(|t| t.is_file()) {
                    let p = entry.into_path();
                    if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")) {
                        files.push(p);
                    }
                }
            }
            files.sort();
            for p in files.into_iter().take(limit) {
                let Some(content) = read_text_lossy(&root, &p, SEARCH_FILE_MAX_BYTES) else {
                    continue;
                };
                let rel = p.strip_prefix(&root).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                if rel.is_empty() || rel.len() > ua_graph::types::EXTERNAL_ID_MAX_BYTES {
                    continue;
                }
                let title = note_title(&content, &stem(&p));
                out.push((rel, title, content));
            }
        }
    }
    Ok(out)
}

/// Test-only hook at the points where a sync reads the vault and where its
/// plan is ready; compiled to nothing outside tests.
mod probe {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Stage {
        /// About to walk the vault or read a note.
        DiskRead,
        /// The plan is made and the write transaction is not open yet.
        Planned,
    }

    #[cfg(not(test))]
    #[inline(always)]
    pub(super) fn hit(_root: &std::path::Path, _stage: Stage) {}

    #[cfg(test)]
    pub(super) use hooks::{hit, on};

    #[cfg(test)]
    mod hooks {
        use std::collections::HashMap;
        use std::path::{Path, PathBuf};
        use std::sync::{Arc, LazyLock, Mutex};

        use super::Stage;

        type Hook = Arc<dyn Fn(Stage) + Send + Sync>;
        /// Keyed by vault root: syncs run on blocking threads and tests in parallel.
        static HOOKS: LazyLock<Mutex<HashMap<PathBuf, Hook>>> = LazyLock::new(Default::default);

        pub(in super::super) fn on(root: &Path, hook: impl Fn(Stage) + Send + Sync + 'static) {
            HOOKS.lock().unwrap().insert(root.to_path_buf(), Arc::new(hook));
        }

        pub(in super::super) fn hit(root: &Path, stage: Stage) {
            let hook = HOOKS.lock().unwrap().get(root).cloned();
            if let Some(hook) = hook {
                hook(stage);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::{Value, json};
    use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};

    use super::probe::{self, Stage};
    use super::*;

    fn caller(kind: ActorKind, profile: Profile, label: &str) -> Caller {
        Caller {
            label: label.into(),
            kind,
            profile,
            enforce_profile: true,
            session_key: Some("s1".into()),
            transport: Transport::Mcp,
            org_id: DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        }
    }

    fn builder() -> Caller {
        caller(ActorKind::Agent, Profile::Developer, "builder-1")
    }

    fn operator() -> Caller {
        caller(ActorKind::Human, Profile::Coordinator, "operator")
    }

    struct T {
        hub: Hub,
        reg: crate::Registry,
        root: PathBuf,
        _dirs: (tempfile::TempDir, tempfile::TempDir),
    }

    impl T {
        fn new() -> Self {
            Self::with_db(|_| ua_store::Db::open_in_memory(&crate::schema_parts()).unwrap())
        }

        fn with_db(open: impl FnOnce(&Path) -> ua_store::Db) -> Self {
            let (vault, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let root = vault.path().canonicalize().unwrap();
            let mut cfg = Config::for_home(home.path().to_path_buf());
            cfg.human_identities = vec!["operator".into()];
            cfg.vault_path = Some(root.clone());
            let hub = Hub::new(cfg, open(home.path()));
            Self { hub, reg: crate::builtin_registry(), root, _dirs: (vault, home) }
        }

        fn put(&self, rel: &str, text: &str) {
            let p = self.root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }

        async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
            self.reg.call(&self.hub, who, tool, args).await.unwrap_or_else(|e| panic!("{tool}: {e}"))
        }

        async fn write(&self, rel: &str, text: &str) {
            self.ok(&builder(), "vault_write", json!({"path": rel, "content": text})).await;
        }

        fn snapshot(&self) -> IndexSnapshot {
            self.hub.db().read(index_snapshot).unwrap()
        }

        /// Paths `rel` links to in the index.
        fn links_from(&self, rel: &str) -> Vec<String> {
            let seen = self.snapshot();
            let edges = self
                .hub
                .db()
                .read(|c| kg::live_vault_links_from(c, DEFAULT_ORG, &seen[rel].0, VAULT_LINK_SCOPE))
                .unwrap();
            let mut out: Vec<String> = edges
                .iter()
                .map(|(_, dst)| seen.iter().find(|(_, (id, _))| id == dst).unwrap().0.clone())
                .collect();
            out.sort();
            out
        }

        fn vault(&self) -> Vault {
            Vault {
                root: self.root.clone(),
                write_dirs: self.hub.cfg().vault_write_dirs.clone(),
                inbox: String::new(),
                caller: builder(),
                operator: false,
                vault_write_scope: ua_core::VaultWriteScope::default(),
            }
        }
    }

    /// Run `f` the first time a sync of `t`'s vault has its plan ready.
    fn once_planned(t: &T, f: impl Fn() + Send + Sync + 'static) {
        let calls = AtomicUsize::new(0);
        probe::on(&t.root, move |stage| {
            if stage == Stage::Planned && calls.fetch_add(1, Ordering::SeqCst) == 0 {
                f();
            }
        });
    }

    #[tokio::test]
    async fn no_sync_reads_the_vault_while_a_write_transaction_is_open() {
        // On a database file, so a second connection can ask SQLite whether a
        // write transaction is open.
        let mut db = PathBuf::new();
        let t = T::with_db(|home| {
            db = home.join("hub.db");
            ua_store::Db::open(&db, &crate::schema_parts()).unwrap()
        });
        let reads = Arc::new(AtomicUsize::new(0));
        let blocked = Arc::new(AtomicUsize::new(0));
        let (r, b) = (reads.clone(), blocked.clone());
        probe::on(&t.root, move |stage| {
            if stage == Stage::DiskRead {
                r.fetch_add(1, Ordering::SeqCst);
                // SQLite grants the write lock at once, or some transaction holds it.
                let c = Connection::open(&db).unwrap();
                c.busy_timeout(std::time::Duration::ZERO).unwrap();
                if c.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").is_err() {
                    b.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        let check = |what: &str| {
            assert!(reads.swap(0, Ordering::SeqCst) > 0, "{what} read no note: the hook is not wired");
            assert_eq!(blocked.load(Ordering::SeqCst), 0, "{what} read the vault inside a write transaction");
        };

        t.write("Wiki/A.md", "# A\nSee [[B]].\n").await;
        check("vault_write");
        // B is new and A links to it: every indexed note is read.
        t.write("Wiki/B.md", "# B\n").await;
        check("vault_write of a new note");
        assert_eq!(t.links_from("Wiki/A.md"), ["Wiki/B.md"]);
        t.ok(&builder(), "vault_journal", json!({"entry": "noted", "agent": "builder-1"})).await;
        check("vault_journal");
        t.ok(&operator(), "vault_move", json!({"source": "Wiki/B.md", "destination": "Wiki/C.md"})).await;
        check("vault_move");
        sync_vault_for_hub(&t.hub, &operator(), false).unwrap();
        check("full sync");
    }

    #[tokio::test]
    async fn a_note_changed_between_scan_and_write_is_indexed_as_it_is_on_disk() {
        let t = T::new();
        t.write("Wiki/Old.md", "# Old\n").await;
        t.write("Wiki/New.md", "# New\n").await;

        // Same length, so the size alone does not give the edit away.
        let after = "# B\nSee [[New]].\n";
        let note = t.root.join("Wiki/Note.md");
        once_planned(&t, move || std::fs::write(&note, after).unwrap());
        t.write("Wiki/Note.md", "# A\nSee [[Old]].\n").await;
        assert_eq!(t.snapshot()["Wiki/Note.md"].1.as_deref(), Some(content_sha256(after).as_str()));
        assert_eq!(t.links_from("Wiki/Note.md"), ["Wiki/New.md"]);

        // The full sync too.
        let last = "# C\nSee [[Old]].\n";
        let note = t.root.join("Wiki/Note.md");
        once_planned(&t, move || std::fs::write(&note, last).unwrap());
        sync_vault_for_hub(&t.hub, &operator(), false).unwrap();
        assert_eq!(t.snapshot()["Wiki/Note.md"].1.as_deref(), Some(content_sha256(last).as_str()));
        assert_eq!(t.links_from("Wiki/Note.md"), ["Wiki/Old.md"]);
    }

    #[tokio::test]
    async fn a_note_that_never_settles_is_not_indexed() {
        let t = T::new();
        let (note, n) = (t.root.join("Wiki/Note.md"), AtomicUsize::new(0));
        probe::on(&t.root, move |stage| {
            if stage == Stage::Planned {
                let i = n.fetch_add(1, Ordering::SeqCst);
                std::fs::write(&note, format!("# Edit {i}\n{}\n", "x".repeat(i))).unwrap();
            }
        });
        t.put("Wiki/Note.md", "# Note\n");
        let err = sync_vault_note(&t.hub, &t.vault(), "Wiki/Note.md").unwrap_err();
        assert_eq!(err.code(), "conflict");
        assert!(t.snapshot().is_empty());
    }

    /// Another process may sync between this one's scan and its write. Here it
    /// indexes `B`, which did not exist when the scan of `A` ran, so `A`'s
    /// link to it would be lost under a digest that says `A` is current.
    #[tokio::test]
    async fn a_sync_committed_between_scan_and_write_is_not_overwritten() {
        let t = T::new();
        t.put("Wiki/A.md", "# A\nSee [[B]].\n");
        let (hub, v, b) = (t.hub.clone(), t.vault(), t.root.join("Wiki/B.md"));
        once_planned(&t, move || {
            std::fs::write(&b, "# B\n").unwrap();
            // Without SYNC_LOCK, which another process would not share.
            sync_note(&hub, &v, "Wiki/B.md", None).unwrap();
        });
        sync_vault_note(&t.hub, &t.vault(), "Wiki/A.md").unwrap();
        assert_eq!(t.links_from("Wiki/A.md"), ["Wiki/B.md"]);
    }

    /// `B` is first indexed as the target of `C`'s link, without its own
    /// content. `A` was indexed before `B` existed and links to it too.
    #[tokio::test]
    async fn syncing_a_note_first_indexed_as_a_link_target_wires_its_other_backlinks() {
        let t = T::new();
        t.write("Wiki/A.md", "# A\nSee [[B]].\n").await;
        t.put("Wiki/B.md", "# B\n");
        t.write("Wiki/C.md", "# C\nSee [[B]].\n").await;
        t.write("Wiki/B.md", "# B\nNow written.\n").await;
        assert_eq!(t.links_from("Wiki/A.md"), ["Wiki/B.md"]);
    }

    #[tokio::test]
    async fn a_curator_write_keeps_the_label_of_a_target_it_cannot_read() {
        let t = T::new();
        let curator = caller(ActorKind::Agent, Profile::RemoteVaultCurator, "curator-1");
        t.put("Projects/Plan.md", "# Launch plan\n");
        t.write("Wiki/Seed.md", "# Seed\nSee [[Plan]].\n").await;
        let label = || -> Option<String> {
            let rows = t.hub.db().read(|c| kg::live_vault_note_nodes(c, DEFAULT_ORG)).unwrap();
            rows.into_iter().find(|n| n.external_id == "Projects/Plan.md").unwrap().display_label
        };
        assert_eq!(label().as_deref(), Some("Launch plan"));

        t.ok(&curator, "vault_write", json!({"path": "Wiki/Page.md", "content": "# Page\nSee [[Plan]].\n"}))
            .await;
        assert_eq!(t.links_from("Wiki/Page.md"), ["Projects/Plan.md"]);
        assert_eq!(label().as_deref(), Some("Launch plan"));
    }

    #[tokio::test]
    async fn curator_write_wires_backlinks_from_indexed_notes_outside_wiki() {
        let t = T::new();
        let curator = caller(ActorKind::Agent, Profile::RemoteVaultCurator, "curator-1");
        t.put("Projects/Plan.md", "# Launch plan\nSee [[NewPage]].\n");
        sync_vault_for_hub(&t.hub, &operator(), false).unwrap();
        assert!(t.links_from("Projects/Plan.md").is_empty());

        t.ok(&curator, "vault_write", json!({"path": "Wiki/NewPage.md", "content": "# NewPage\nNotes.\n"}))
            .await;
        assert_eq!(t.links_from("Projects/Plan.md"), ["Wiki/NewPage.md"]);

        let q = t.ok(&builder(), "vault_query", json!({"query": "launch"})).await;
        assert_eq!(q["graph"]["source"], "graph", "{q}");
        assert_eq!(q["graph"]["edges"], 1, "{q}");
        let plan = q["results"].as_array().unwrap().iter().find(|r| r["path"] == "Projects/Plan.md").unwrap();
        assert_eq!(plan["links_out"], 1, "{plan}");
    }

    #[tokio::test]
    async fn archived_note_recreated_as_link_target_drops_digest_until_resynced() {
        let t = T::new();
        let text_a = "# Alpha\nSee [[Beta]].\n";
        t.write("Wiki/Beta.md", "# Beta\nTarget note.\n").await;
        t.write("Wiki/Alpha.md", text_a).await;
        assert_eq!(t.links_from("Wiki/Alpha.md"), ["Wiki/Beta.md"]);

        // Delete Alpha and archive it via full sync; digest must be cleared.
        std::fs::remove_file(t.root.join("Wiki/Alpha.md")).unwrap();
        sync_vault_for_hub(&t.hub, &operator(), false).unwrap();
        assert!(!t.snapshot().contains_key("Wiki/Alpha.md"));
        let archived_digest: Option<String> = t
            .hub
            .db()
            .read(|c| {
                let meta: String = c.query_row(
                    "SELECT meta_json FROM graph_nodes WHERE org_id = ?1 AND kind = 'vault_note' AND external_id = 'Wiki/Alpha.md'",
                    [DEFAULT_ORG],
                    |r| r.get(0),
                )?;
                Ok(stored_digest(&meta))
            })
            .unwrap();
        assert_eq!(archived_digest, None, "archiving must drop content_sha256");

        // Recreate Alpha with identical bytes, then unarchive it only as a link
        // target of Gamma. Its digest must stay absent so `vault_query` does
        // not trust an index missing Alpha -> Beta.
        t.put("Wiki/Alpha.md", text_a);
        t.write("Wiki/Gamma.md", "# Gamma\nSee [[Alpha]].\n").await;
        assert_eq!(t.snapshot()["Wiki/Alpha.md"].1, None);
        let q = t.ok(&builder(), "vault_query", json!({"query": "alpha"})).await;
        assert!(q["graph"].get("source").is_none(), "must fall back to disk: {q}");
        assert_eq!(q["graph"]["edges"], 2, "{q}");

        // Writing Alpha reconciles its outgoing link and restores indexed reads.
        t.write("Wiki/Alpha.md", text_a).await;
        assert_eq!(t.links_from("Wiki/Alpha.md"), ["Wiki/Beta.md"]);
        assert_eq!(t.snapshot()["Wiki/Alpha.md"].1.as_deref(), Some(content_sha256(text_a).as_str()));
        let q = t.ok(&builder(), "vault_query", json!({"query": "alpha"})).await;
        assert_eq!(q["graph"]["source"], "graph", "{q}");
        assert_eq!(q["graph"]["edges"], 2, "{q}");
    }

    #[tokio::test]
    async fn legacy_archived_note_with_digest_drops_it_when_unarchived_as_target() {
        let t = T::new();
        let text_a = "# Alpha\nSee [[Beta]].\n";
        t.write("Wiki/Beta.md", "# Beta\nTarget note.\n").await;
        t.write("Wiki/Alpha.md", text_a).await;
        std::fs::remove_file(t.root.join("Wiki/Alpha.md")).unwrap();
        sync_vault_for_hub(&t.hub, &operator(), false).unwrap();

        // Simulate a row archived before this fix that still carries its digest.
        let stale_meta = json!({ META_CONTENT_SHA256: content_sha256(text_a) }).to_string();
        t.hub
            .db()
            .write(move |tx| {
                tx.execute(
                    "UPDATE graph_nodes SET meta_json = ?1 WHERE org_id = ?2 AND kind = 'vault_note' AND external_id = 'Wiki/Alpha.md'",
                    rusqlite::params![stale_meta, DEFAULT_ORG],
                )?;
                Ok(())
            })
            .unwrap();

        t.put("Wiki/Alpha.md", text_a);
        t.write("Wiki/Gamma.md", "# Gamma\nSee [[Alpha]].\n").await;
        assert_eq!(t.snapshot()["Wiki/Alpha.md"].1, None);
        let q = t.ok(&builder(), "vault_query", json!({"query": "alpha"})).await;
        assert!(q["graph"].get("source").is_none(), "must fall back to disk: {q}");
        assert_eq!(q["graph"]["edges"], 2, "{q}");
    }

    #[test]
    fn note_title_truncates_multibyte_utf8_within_display_label_byte_limit() {
        // 100 four-byte emoji = 400 bytes (> DISPLAY_LABEL_MAX_BYTES = 256).
        let long_h1 = format!("# {}\n\nbody\n", "🚀".repeat(100));
        let title = note_title(&long_h1, "fallback");
        assert!(title.len() <= ua_graph::types::DISPLAY_LABEL_MAX_BYTES, "len={}", title.len());
        assert_eq!(title.chars().count(), ua_graph::types::DISPLAY_LABEL_MAX_BYTES / 4);

        // 3-byte CJK characters where byte 256 falls mid-character.
        let cjk_h1 = format!("# {}\n", "漢".repeat(100));
        let cjk_title = note_title(&cjk_h1, "fallback");
        assert!(cjk_title.len() <= ua_graph::types::DISPLAY_LABEL_MAX_BYTES, "len={}", cjk_title.len());
        assert_eq!(cjk_title.len(), 255);
    }
}
