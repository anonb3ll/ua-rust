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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{DEFAULT_ORG, UaResult};
use ua_graph::{
    AssertEdgeRequest, AssertedByKind, CycleCheckPolicy, EdgeKind, EdgeState, EnsureNodeRequest, FieldPatch,
    NodeKind, PrincipalId, Provenance, RetractEdgeRequest, SourceKind, UpdateNodeRequest, Visibility,
    assert_edge, extract::check_replace_failsafe, graph_node_ensure, graph_node_update, retract_edge,
};
use ua_store::WriteTx;
use ua_store::graph::{GraphRepo, VisibilityScope};
use ua_store::kg;

use super::{SEARCH_FILE_MAX_BYTES, Vault, links, read_text_lossy, stem};

/// `assertion_scope` stamped on hub-mirrored vault wikilink edges so sync
/// never clobbers generic caller-asserted `links_to` edges.
pub const VAULT_LINK_SCOPE: &str = "vault:wikilink";

/// Ledger channel recorded when a caller explicitly forces a vault graph sync
/// past the `#3119` fail-safe threshold.
pub const EVENT_VAULT_GRAPH_SYNC_FORCED: &str = "agent.vault.graph_sync_forced";

static H1: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^#\s+(.+?)\s*$").expect("static regex"));

/// Summary returned by [`sync_vault_graph`] and [`sync_vault_note`].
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

fn ensure_vault_node(
    tx: &mut WriteTx<'_>,
    rel_path: &str,
    title: &str,
    content_hash: Option<&str>,
    max_nodes: u64,
    report: &mut VaultSyncReport,
) -> UaResult<(String, bool)> {
    let prov = mirror_provenance(rel_path);
    let initial_meta = content_hash.map(|h| json!({ META_CONTENT_SHA256: h }));
    let (node, created) = graph_node_ensure(
        tx,
        EnsureNodeRequest {
            org_id: DEFAULT_ORG.to_string(),
            kind: NodeKind::VaultNote,
            external_id: rel_path.to_string(),
            display_label: Some(title.to_string()),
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
        return Ok((node.id, true));
    }
    let label_changed = node.display_label.as_deref() != Some(title);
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
        None => None,
    };
    if label_changed || was_archived || updated_meta.is_some() {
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
                display_label: if label_changed {
                    FieldPatch::Set(title.to_string())
                } else {
                    FieldPatch::Unchanged
                },
                meta_json: updated_meta,
                archived_at: if was_archived { FieldPatch::Clear } else { FieldPatch::Unchanged },
            },
        )?;
        report.nodes_updated += 1;
    }
    Ok((node.id, false))
}

fn reconcile_outgoing_links(
    tx: &mut WriteTx<'_>,
    src_rel: &str,
    src_id: &str,
    desired_dst_ids: &BTreeSet<String>,
    max_edges: u64,
    max_live_edges: u64,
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
    let prov = mirror_provenance(src_rel);
    for dst_id in desired_dst_ids {
        if kept.contains(dst_id) {
            continue;
        }
        assert_edge(
            tx,
            AssertEdgeRequest {
                org_id: DEFAULT_ORG.to_string(),
                src_id: src_id.to_string(),
                dst_id: dst_id.clone(),
                kind: EdgeKind::LinksTo,
                assertion_scope: VAULT_LINK_SCOPE.to_string(),
                state: EdgeState::Active,
                weight: 1.0,
                provenance: prov.clone(),
                valid_from: None,
                valid_to: None,
                meta_json: None,
                scope: VisibilityScope::org_only(),
                generic: false,
                max_edges_per_org: max_edges,
                max_live_edges_per_node: max_live_edges,
                cycle_bounds: CycleCheckPolicy::default(),
            },
        )?;
        report.edges_created += 1;
    }
    Ok(())
}

/// Full-vault projection of all Markdown notes under `v.root` into
/// `graph_nodes(kind = 'vault_note')` and `graph_edges(kind = 'links_to',
/// assertion_scope = 'vault:wikilink')`.
///
/// Runs the `#3119` fail-safe check BEFORE mutating any row: closing more than
/// 10 and more than 75% of currently live `vault:wikilink` edges is refused
/// with `ingest_failsafe_triggered` unless `force == true`.
pub(crate) fn sync_vault_graph(
    tx: &mut WriteTx<'_>,
    v: &Vault,
    force: bool,
    max_nodes: u64,
    max_edges: u64,
    max_live_edges: u64,
) -> UaResult<VaultSyncReport> {
    let catalog = VaultCatalog::scan(v);
    let mut notes_data: BTreeMap<String, (String, String, BTreeSet<String>)> = BTreeMap::new();
    let mut desired_pairs: BTreeSet<(String, String)> = BTreeSet::new();

    for (rel, path) in &catalog.files {
        let Some(content) = read_text_lossy(&v.root, path, SEARCH_FILE_MAX_BYTES) else {
            continue;
        };
        let title = note_title(&content, &stem(path));
        let digest = content_sha256(&content);
        let targets = catalog.resolved_links(rel, &content);
        for dst in &targets {
            desired_pairs.insert((rel.clone(), dst.clone()));
        }
        notes_data.insert(rel.clone(), (title, digest, targets));
    }

    // Read existing live nodes & edges to evaluate `#3119` fail-safe BEFORE any write.
    let existing_nodes = kg::live_vault_note_nodes(tx, DEFAULT_ORG)?;
    let path_by_id: HashMap<String, String> =
        existing_nodes.iter().map(|n| (n.id.clone(), n.external_id.clone())).collect();
    let live_edges = kg::live_vault_links_in_scope(tx, DEFAULT_ORG, VAULT_LINK_SCOPE)?;
    let closing_count = live_edges
        .iter()
        .filter(|(_, src_id, dst_id)| match (path_by_id.get(src_id), path_by_id.get(dst_id)) {
            (Some(s), Some(d)) => !desired_pairs.contains(&(s.clone(), d.clone())),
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
    for (rel, (title, digest, _)) in &notes_data {
        let (node_id, _) = ensure_vault_node(tx, rel, title, Some(digest.as_str()), max_nodes, &mut report)?;
        id_by_path.insert(rel.clone(), node_id);
    }

    // 2. Archive vault_note nodes that no longer exist on disk and retract their edges.
    let now = ua_core::time::now();
    for node in &existing_nodes {
        let (node_id, ext) = (&node.id, &node.external_id);
        if notes_data.contains_key(ext) {
            continue;
        }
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
        graph_node_update(
            tx,
            UpdateNodeRequest {
                org_id: DEFAULT_ORG.to_string(),
                node_id: node_id.clone(),
                actor: PrincipalId::system(),
                actor_kind: AssertedByKind::System,
                visibility: None,
                team_id: FieldPatch::Unchanged,
                owner_type: FieldPatch::Unchanged,
                owner_id: FieldPatch::Unchanged,
                display_label: FieldPatch::Unchanged,
                meta_json: None,
                archived_at: FieldPatch::Set(now.clone()),
            },
        )?;
        report.nodes_archived += 1;
    }

    // 3. Reconcile outgoing `links_to` edges for every live note.
    for (rel, (_, _, targets)) in &notes_data {
        let Some(src_id) = id_by_path.get(rel) else { continue };
        let dst_ids: BTreeSet<String> = targets.iter().filter_map(|t| id_by_path.get(t).cloned()).collect();
        reconcile_outgoing_links(tx, rel, src_id, &dst_ids, max_edges, max_live_edges, &mut report)?;
    }

    Ok(report)
}

/// Incremental graph sync for one written vault note (`vault_write` /
/// `vault_journal`): ensures the note's `vault_note` node and its resolved
/// outgoing `links_to` targets, reconciles its outgoing `vault:wikilink`
/// edges, and when a brand-new note is created, wires any already-indexed
/// notes on disk that link to it.
pub(crate) fn sync_vault_note(
    tx: &mut WriteTx<'_>,
    v: &Vault,
    rel_path: &str,
    max_nodes: u64,
    max_edges: u64,
    max_live_edges: u64,
) -> UaResult<VaultSyncReport> {
    let mut report = VaultSyncReport::default();
    let Ok(full) = v.resolve(rel_path) else { return Ok(report) };
    let Some(content) = read_text_lossy(&v.root, &full, SEARCH_FILE_MAX_BYTES) else {
        return Ok(report);
    };
    let catalog = VaultCatalog::scan(v);
    let title = note_title(&content, &stem(&full));
    let digest = content_sha256(&content);
    report.notes_seen = 1;

    let (src_id, created) =
        ensure_vault_node(tx, rel_path, &title, Some(digest.as_str()), max_nodes, &mut report)?;
    let targets = catalog.resolved_links(rel_path, &content);
    let mut dst_ids = BTreeSet::new();
    for dst_rel in &targets {
        let dst_title = v
            .resolve(dst_rel)
            .ok()
            .and_then(|p| {
                read_text_lossy(&v.root, &p, SEARCH_FILE_MAX_BYTES).map(|c| note_title(&c, &stem(&p)))
            })
            .unwrap_or_else(|| dst_rel.clone());
        // Pass `None` for `content_hash`: only stamp a target's digest when its
        // own outgoing links have been reconciled, so an externally created
        // target stub never tricks `vault_query` into trusting an incomplete index.
        let (dst_id, _) = ensure_vault_node(tx, dst_rel, &dst_title, None, max_nodes, &mut report)?;
        dst_ids.insert(dst_id);
    }
    reconcile_outgoing_links(tx, rel_path, &src_id, &dst_ids, max_edges, max_live_edges, &mut report)?;

    // When a brand-new vault note appears, wire any already-indexed vault notes
    // on disk that already carried a `[[wikilink]]` pointing to it.
    if created {
        let existing_nodes = kg::live_vault_note_nodes(tx, DEFAULT_ORG)?;
        for other in existing_nodes {
            let (other_id, other_rel) = (other.id, other.external_id);
            if other_rel == rel_path {
                continue;
            }
            let Ok(other_path) = v.resolve(&other_rel) else { continue };
            let Some(other_content) = read_text_lossy(&v.root, &other_path, SEARCH_FILE_MAX_BYTES) else {
                continue;
            };
            let other_targets = catalog.resolved_links(&other_rel, &other_content);
            if other_targets.contains(rel_path) {
                let existing_out = kg::live_vault_links_from(tx, DEFAULT_ORG, &other_id, VAULT_LINK_SCOPE)?;
                if !existing_out.iter().any(|(_, dst)| dst == &src_id) {
                    assert_edge(
                        tx,
                        AssertEdgeRequest {
                            org_id: DEFAULT_ORG.to_string(),
                            src_id: other_id,
                            dst_id: src_id.clone(),
                            kind: EdgeKind::LinksTo,
                            assertion_scope: VAULT_LINK_SCOPE.to_string(),
                            state: EdgeState::Active,
                            weight: 1.0,
                            provenance: mirror_provenance(&other_rel),
                            valid_from: None,
                            valid_to: None,
                            meta_json: None,
                            scope: VisibilityScope::org_only(),
                            generic: false,
                            max_edges_per_org: max_edges,
                            max_live_edges_per_node: max_live_edges,
                            cycle_bounds: CycleCheckPolicy::default(),
                        },
                    )?;
                    report.edges_created += 1;
                }
            }
        }
    }

    Ok(report)
}

/// Incremental graph sync after `vault_move(source -> destination)`: archives
/// the old `vault_note` node, retracts its `vault:wikilink` edges, and syncs
/// `destination`.
pub(crate) fn sync_vault_move(
    tx: &mut WriteTx<'_>,
    v: &Vault,
    source_rel: &str,
    dest_rel: &str,
    max_nodes: u64,
    max_edges: u64,
    max_live_edges: u64,
) -> UaResult<VaultSyncReport> {
    let mut report = VaultSyncReport::default();
    if let Some(old) =
        kg::live_vault_note_nodes(tx, DEFAULT_ORG)?.into_iter().find(|n| n.external_id == source_rel)
    {
        let old_id = old.id;
        for edge_id in kg::live_vault_links_touching(tx, DEFAULT_ORG, &old_id, VAULT_LINK_SCOPE)? {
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
        graph_node_update(
            tx,
            UpdateNodeRequest {
                org_id: DEFAULT_ORG.to_string(),
                node_id: old_id,
                actor: PrincipalId::system(),
                actor_kind: AssertedByKind::System,
                visibility: None,
                team_id: FieldPatch::Unchanged,
                owner_type: FieldPatch::Unchanged,
                owner_id: FieldPatch::Unchanged,
                display_label: FieldPatch::Unchanged,
                meta_json: None,
                archived_at: FieldPatch::Set(ua_core::time::now()),
            },
        )?;
        report.nodes_archived += 1;
    }
    let sub = sync_vault_note(tx, v, dest_rel, max_nodes, max_edges, max_live_edges)?;
    report.notes_seen += sub.notes_seen;
    report.nodes_created += sub.nodes_created;
    report.nodes_updated += sub.nodes_updated;
    report.edges_created += sub.edges_created;
    report.edges_retracted += sub.edges_retracted;
    Ok(report)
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
    };
    let max_nodes = cfg.graph_max_nodes_per_org;
    let max_edges = cfg.graph_max_edges_per_org;
    let max_live = cfg.graph_max_live_edges_per_node;
    hub.db().write(|tx| sync_vault_graph(tx, &v, force, max_nodes, max_edges, max_live))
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

#[cfg(test)]
mod tests {
    use super::note_title;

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
