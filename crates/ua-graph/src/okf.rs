//! Open Knowledge Format (OKF) v0.3 bundle export and import adapter
//! (`docs/knowledge-graph.md`, "Interchange" item 4; task #3157).
//!
//! Shares K9's [`super::interchange`] snapshot, dry-run savepoint, resolution,
//! visibility fence, and [`super::interchange::ImportReport`] machinery rather
//! than building a second interchange pipeline.
//!
//! # OKF v0.3 conventions
//!
//! - Bundle root `index.md` declares `okf_version: "0.3"`, `type: "index"`,
//!   `title`, `description`, `license`, and `x-ua-ontology` for lossless
//!   round-trip of custom published ontology definitions.
//! - Every directory containing concept files carries an `index.md` linking to
//!   its members via bundle-relative Markdown paths (`/...`).
//! - Each published entity, canonical visible memory note, and visible Wiki
//!   page exports as one Markdown file with YAML frontmatter whose only
//!   required key is `type`, plus `resource`, `status`, `generated`,
//!   `verified`, `stale_after`, `superseded_by`, `sources[]` (with matching
//!   `[^src-N]` footnotes in the body), `x-ua-edges`, and `x-ua-facts`.
//! - `log.md` records visible organization ledger events newest-first.
//! - Wikilinks (`[[Target]]` / `[[Target|Alias]]`) are converted to
//!   bundle-relative Markdown links (`[Alias](/wiki/...)`) **on export only**;
//!   vault files on disk are never mutated.
//! - On import (`kg_import format=okf`), reserved files (`index.md`, `log.md`)
//!   and Markdown files lacking a YAML `type` are skipped; unknown types,
//!   unknown keys, and broken links are tolerated per OKF §11 (reported in
//!   `dropped` with machine-readable reasons rather than aborting the bundle).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

use serde::Serialize;
use serde_json::{Map, Value, json};
use ua_core::{UaError, UaResult};

use super::interchange::{
    DroppedRecord, ExportSnapshot, ExportedEntity, ExportedFact, ImportPayload, MAX_IMPORT_RECORDS,
    ParsedBatch, ParsedClass, ParsedEntity, ParsedEvidence, ParsedFact, ParsedPredicate,
    has_non_null_valid_to, render_yaml,
};

/// Versioned OKF adapter identifier.
pub const OKF_ADAPTER_VERSION: &str = "okf/0.3";

/// Target Open Knowledge Format specification version.
pub const OKF_SPEC_VERSION: &str = "0.3";

/// Default maximum visible memory notes exported into `notes/` (199 so a
/// `limit + 1 = 200` probe fits inside `ua_memory::search::list`'s 200 cap
/// and detects overflow accurately).
pub const DEFAULT_OKF_MAX_NOTES: usize = 199;
/// Default maximum visible indexed vault Wiki pages exported into `wiki/`.
pub const DEFAULT_OKF_MAX_WIKI_PAGES: usize = 200;
/// Default maximum visible organization KG ledger entries exported into `log.md`.
pub const DEFAULT_OKF_MAX_LOG_ENTRIES: usize = 200;
/// Maximum outgoing typed edges exported per node into `x-ua-edges`.
pub const DEFAULT_OKF_MAX_EDGES_PER_NODE: usize = 100;
/// Default maximum entities scanned for non-fact outgoing typed edges.
pub const DEFAULT_OKF_MAX_ENTITY_EDGES_SCAN: usize = 5_000;

/// Explicit per-section truncation indicators surfaced in `ExportResult.truncated`,
/// the OKF bundle JSON document (`truncated` / `truncation`), and root
/// `index.md` (`x-ua-truncated`) whenever any bounded export cap is reached.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OkfTruncation {
    /// Entity or fact count hit `max_entities` / `max_facts`.
    pub graph: bool,
    /// Visible memory notes exceeded the note export cap.
    pub notes: bool,
    /// Visible indexed vault Wiki pages exceeded the Wiki export cap.
    pub wiki_pages: bool,
    /// Entity scan or per-entity outgoing typed edges exceeded cap.
    pub entity_edges: bool,
    /// Per-note outgoing typed edges exceeded cap.
    pub note_edges: bool,
    /// Per-Wiki-page outgoing typed edges exceeded cap.
    pub wiki_edges: bool,
    /// Visible `agent.kg.*` ledger entries exceeded the `log.md` cap.
    pub log_entries: bool,
    /// Historical `as_of` export hit the live note listing cap before `as_of`
    /// filtering, so newer notes may have crowded older historical ones out.
    pub as_of_note_window: bool,
    /// The caller's profile is not allowed `vault_read`, so the `wiki/` section
    /// was omitted (vault bodies are never read without that tool grant).
    pub wiki_vault_read_denied: bool,
}

impl OkfTruncation {
    pub fn any(&self) -> bool {
        self.graph
            || self.notes
            || self.wiki_pages
            || self.entity_edges
            || self.note_edges
            || self.wiki_edges
            || self.log_entries
            || self.as_of_note_window
            || self.wiki_vault_read_denied
    }
}

/// A typed edge exported alongside plain Markdown links in `x-ua-edges`
/// (strictly per-link visibility filtered before reaching this adapter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OkfTypedEdgeInput {
    pub kind: String,
    /// Target node kind: `"entity"`, `"memory_note"`, or `"vault_note"`.
    pub target_kind: String,
    pub target_external_id: String,
    pub target_label: String,
}

/// Visible canonical/org memory note supplied by the caller (`ua-tools`) for
/// inclusion under `notes/` in an OKF bundle export.
#[derive(Debug, Clone)]
pub struct OkfNoteInput {
    pub id: String,
    pub title: String,
    pub content: String,
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
    pub valid_to: Option<String>,
    pub author: Option<String>,
    pub author_kind: String,
    /// Verified human/machine confirmations `(okf_actor, rfc3339_at)`.
    pub verifications: Vec<(String, String)>,
    /// Evidence ref strings (URLs, commit SHAs, ledger/task refs).
    pub evidence_refs: Vec<String>,
    /// Visible superseding note id, if any.
    pub superseded_by_id: Option<String>,
    /// Visible outgoing typed edges from this note (`#3120` filtered).
    pub edges: Vec<OkfTypedEdgeInput>,
}

/// Visible indexed vault Wiki page supplied read-only by `ua-tools` for
/// inclusion under `wiki/` in an OKF bundle export.
#[derive(Debug, Clone)]
pub struct OkfWikiInput {
    /// Vault-relative path (e.g. `Wiki/Architecture.md`).
    pub path: String,
    pub title: String,
    pub body: String,
    pub updated_at: Option<String>,
    pub tags: Vec<String>,
    /// Visible outgoing `links_to` / typed edges (`#3120` filtered).
    pub edges: Vec<OkfTypedEdgeInput>,
}

/// Visible org-scoped ledger log entry for `log.md`.
#[derive(Debug, Clone)]
pub struct OkfLogEntry {
    pub at: String,
    pub channel: String,
    pub summary: String,
    pub actor: Option<String>,
}

/// Optional domain supplement assembled in `ua-tools` (keeping `ua-graph`
/// decoupled from `ua-memory` and vault filesystem access).
#[derive(Debug, Clone, Default)]
pub struct OkfBundleSupplement {
    pub notes: Vec<OkfNoteInput>,
    pub wiki_pages: Vec<OkfWikiInput>,
    pub log_entries: Vec<OkfLogEntry>,
    /// Non-fact visible typed edges keyed by entity `external_id`.
    pub entity_edges: BTreeMap<String, Vec<OkfTypedEdgeInput>>,
    /// Explicit truncation flags detected while collecting supplement data.
    pub truncation: OkfTruncation,
}

/// Versioned OKF v0.3 adapter.
pub struct OkfAdapterV03;

impl OkfAdapterV03 {
    /// Render an [`ExportSnapshot`] plus optional [`OkfBundleSupplement`] into
    /// a deterministic OKF v0.3 bundle document (`{okf_version, adapter, files}`).
    pub(crate) fn render(snap: &ExportSnapshot, supplement: Option<&OkfBundleSupplement>) -> Value {
        let empty = OkfBundleSupplement::default();
        let sup = supplement.unwrap_or(&empty);

        let mut files: BTreeMap<String, String> = BTreeMap::new();

        // 1. Assign deterministic, collision-free bundle paths for entities,
        //    memory notes, and Wiki pages. Entity slugs derive from
        //    (class, label) — never random ULIDs — so Org A -> Org B round-trip
        //    produces identical concept paths.
        let entity_paths = assign_entity_paths(&snap.entities);
        let note_paths = assign_note_paths(&sup.notes);
        let wiki_paths = assign_wiki_paths(&sup.wiki_pages);

        // Lookup for resolving target edges to bundle-relative `/...` paths.
        let resolve_target_path = |kind: &str, ext_id: &str| -> Option<String> {
            match kind {
                "entity" => entity_paths.get(ext_id).map(|p| format!("/{p}")),
                "memory_note" => note_paths.get(ext_id).map(|p| format!("/{p}")),
                "vault_note" => wiki_paths.get(ext_id).map(|p| format!("/{p}")),
                _ => None,
            }
        };

        // Lookup for export-only `[[wikilink]]` conversion (visible Wiki pages only).
        let wiki_lookup = build_wiki_lookup(&sup.wiki_pages, &wiki_paths);

        // Group exported facts by subject external_id.
        let mut facts_by_subject: BTreeMap<&str, Vec<&ExportedFact>> = BTreeMap::new();
        for f in &snap.facts {
            facts_by_subject.entry(f.subject_external_id.as_str()).or_default().push(f);
        }

        // 2. Render entity concept files under `entities/`.
        let mut dir_entries: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for ent in &snap.entities {
            let rel_path = &entity_paths[&ent.external_id];
            let ent_facts = facts_by_subject.get(ent.external_id.as_str()).map(Vec::as_slice).unwrap_or(&[]);
            let extra_edges = sup.entity_edges.get(&ent.external_id).map(Vec::as_slice).unwrap_or(&[]);
            let md = render_entity_concept(ent, ent_facts, extra_edges, &entity_paths, &resolve_target_path);
            files.insert(rel_path.clone(), md);
            record_dir_entry(&mut dir_entries, rel_path, &ent.label);
        }

        // 3. Render canonical/visible memory note files under `notes/`.
        for note in &sup.notes {
            let rel_path = &note_paths[&note.id];
            let md = render_note_concept(note, &note_paths, &wiki_lookup, &resolve_target_path);
            files.insert(rel_path.clone(), md);
            record_dir_entry(&mut dir_entries, rel_path, &note.title);
        }

        // 4. Render visible vault Wiki pages under `wiki/` (export-only wikilink conversion).
        for page in &sup.wiki_pages {
            let rel_path = &wiki_paths[&page.path];
            let md = render_wiki_concept(page, &wiki_lookup, &resolve_target_path);
            files.insert(rel_path.clone(), md);
            record_dir_entry(&mut dir_entries, rel_path, &page.title);
        }

        // 5. Render per-directory `index.md` for every subdirectory holding concepts.
        let mut top_sections: Vec<(String, String)> = Vec::new();
        for (dir, mut entries) in dir_entries {
            if dir.is_empty() {
                continue;
            }
            entries.sort();
            entries.dedup();
            let index_path = format!("{dir}/index.md");
            let dir_title = capitalize_dir(&dir);
            let mut fm = Map::new();
            fm.insert("type".into(), json!("index"));
            fm.insert("title".into(), json!(dir_title));
            let mut md = format!("---\n{}---\n\n# {dir_title}\n\n", render_yaml(&Value::Object(fm)));
            for (label, path) in &entries {
                let _ = writeln!(md, "- [{}](/{path})", escape_md_label(label));
            }
            files.insert(index_path.clone(), md);
            if !dir.contains('/') {
                top_sections.push((dir_title, index_path));
            }
        }
        // Always emit `entities/index.md` when no entities exist so the directory layout is stable.
        if !files.contains_key("entities/index.md") {
            let mut fm = Map::new();
            fm.insert("type".into(), json!("index"));
            fm.insert("title".into(), json!("Entities"));
            let md = format!(
                "---\n{}---\n\n# Entities\n\n_No entities exported._\n",
                render_yaml(&Value::Object(fm))
            );
            files.insert("entities/index.md".into(), md);
            top_sections.push(("Entities".into(), "entities/index.md".into()));
        }
        top_sections.sort();
        top_sections.dedup();

        // 6. Render `log.md` newest-first from visible org ledger entries.
        files.insert("log.md".into(), render_log_md(&sup.log_entries));

        // 7. Combine graph + supplement truncation flags and render root
        //    `index.md` (`okf_version: "0.3"`, `x-ua-ontology`, and optional
        //    `x-ua-truncated` when any export bound was reached).
        let mut truncation = sup.truncation.clone();
        truncation.graph = snap.truncated;
        let truncated = truncation.any();
        files.insert("index.md".into(), render_root_index(snap, &top_sections, &truncation));

        let files_obj: Map<String, Value> = files.into_iter().map(|(k, v)| (k, Value::String(v))).collect();

        json!({
            "okf_version": OKF_SPEC_VERSION,
            "adapter": OKF_ADAPTER_VERSION,
            "truncated": truncated,
            "truncation": truncation,
            "files": Value::Object(files_obj),
        })
    }
}

fn assign_entity_paths(entities: &[ExportedEntity]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut used: HashSet<String> = HashSet::new();
    for ent in entities {
        let base = format!("entities/{}-{}", slugify(&ent.class), slugify(&ent.label));
        let path = unique_md_path(&base, &mut used);
        out.insert(ent.external_id.clone(), path);
    }
    out
}

fn assign_note_paths(notes: &[OkfNoteInput]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut used: HashSet<String> = HashSet::new();
    for note in notes {
        let label = if note.title.trim().is_empty() { note.id.as_str() } else { note.title.as_str() };
        let base = format!("notes/{}", slugify(label));
        let path = unique_md_path(&base, &mut used);
        out.insert(note.id.clone(), path);
    }
    out
}

fn assign_wiki_paths(pages: &[OkfWikiInput]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut used: HashSet<String> = HashSet::new();
    for page in pages {
        let trimmed = page.path.trim().trim_start_matches('/');
        let without_ext = trimmed.strip_suffix(".md").unwrap_or(trimmed);
        let mut segs: Vec<String> = without_ext
            .split('/')
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .map(slugify)
            .collect();
        if segs.first().is_some_and(|s| s == "wiki") && segs.len() > 1 {
            segs.remove(0);
        }
        let base = if segs.is_empty() {
            format!("wiki/{}", slugify(&page.title))
        } else {
            format!("wiki/{}", segs.join("/"))
        };
        let path = unique_md_path(&base, &mut used);
        out.insert(page.path.clone(), path);
    }
    out
}

fn unique_md_path(base: &str, used: &mut HashSet<String>) -> String {
    // Reserve `<dir>/index.md` (and root `log.md`) for generated navigation/log
    // files so a concept titled "Index" or a vault page `Wiki/Index.md` is
    // never overwritten by Step 5 or skipped as reserved on import.
    let leaf = base.rsplit('/').next().unwrap_or(base);
    let reserved =
        leaf.eq_ignore_ascii_case("index") || (!base.contains('/') && leaf.eq_ignore_ascii_case("log"));
    if !reserved {
        let candidate = format!("{base}.md");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    for n in 2usize.. {
        let next = format!("{base}-{n}.md");
        if used.insert(next.clone()) {
            return next;
        }
    }
    unreachable!()
}

fn slugify(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 64 {
            break;
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() { "item".to_string() } else { trimmed.to_string() }
}

fn record_dir_entry(dir_entries: &mut BTreeMap<String, Vec<(String, String)>>, rel_path: &str, label: &str) {
    let Some((dir, _)) = rel_path.rsplit_once('/') else {
        return;
    };
    dir_entries.entry(dir.to_string()).or_default().push((label.to_string(), rel_path.to_string()));
    let mut child_dir = dir;
    while let Some((parent_dir, child_name)) = child_dir.rsplit_once('/') {
        dir_entries
            .entry(parent_dir.to_string())
            .or_default()
            .push((capitalize_dir(child_name), format!("{child_dir}/index.md")));
        child_dir = parent_dir;
    }
}

fn capitalize_dir(dir: &str) -> String {
    let leaf = dir.rsplit('/').next().unwrap_or(dir);
    let mut chars = leaf.chars();
    match chars.next() {
        None => "Index".to_string(),
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
    }
}

fn escape_md_label(s: &str) -> String {
    s.replace('\\', "\\\\").replace('[', "\\[").replace(']', "\\]").replace('\n', " ")
}

/// Format a UA actor into OKF v0.3 actor syntax:
/// `human:<id>`, `process:<id>`, or `<agent>/<model>`.
pub fn format_okf_actor(kind: &str, label: &str) -> String {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return "process:ua".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("human:") || lower.starts_with("process:") || trimmed.contains('/') {
        return trimmed.to_string();
    }
    match kind.trim().to_ascii_lowercase().as_str() {
        "human" => format!("human:{trimmed}"),
        "agent" => format!("{trimmed}/ua"),
        _ => format!("process:{trimmed}"),
    }
}

fn render_root_index(
    snap: &ExportSnapshot,
    sections: &[(String, String)],
    truncation: &OkfTruncation,
) -> String {
    let mut fm = Map::new();
    fm.insert("okf_version".into(), json!(OKF_SPEC_VERSION));
    fm.insert("type".into(), json!("index"));
    fm.insert("title".into(), json!("Knowledge Graph Export"));
    fm.insert(
        "description".into(),
        json!("Published ontology, visible entities, canonical notes, and Wiki pages in OKF v0.3."),
    );
    fm.insert("license".into(), json!("Apache-2.0"));
    fm.insert("x-ua-adapter".into(), json!(OKF_ADAPTER_VERSION));
    if truncation.any() {
        fm.insert("x-ua-truncated".into(), json!(truncation));
    }

    let classes: Vec<Value> = snap
        .classes
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "parent": c.parent,
                "description": c.description,
                "core": c.source == "core",
            })
        })
        .collect();
    let predicates: Vec<Value> = snap
        .predicates
        .iter()
        .map(|p| {
            let mut obj = Map::new();
            obj.insert("name".into(), json!(p.name));
            if let Some(inv) = &p.inverse_name {
                obj.insert("inverse_name".into(), json!(inv));
            }
            obj.insert("domain".into(), json!(p.domain));
            if let Some(rc) = &p.range_class {
                obj.insert("range_class".into(), json!(rc));
            }
            if let Some(rd) = &p.range_datatype {
                obj.insert("range_datatype".into(), json!(rd));
            }
            obj.insert("cardinality".into(), json!(p.cardinality));
            obj.insert("temporal".into(), json!(p.temporal));
            obj.insert("symmetric".into(), json!(p.symmetric));
            obj.insert("lifecycle".into(), json!(p.lifecycle));
            obj.insert("description".into(), json!(p.description));
            obj.insert("core".into(), json!(p.source == "core"));
            Value::Object(obj)
        })
        .collect();
    fm.insert("x-ua-ontology".into(), json!({ "classes": classes, "predicates": predicates }));

    let mut md =
        format!("---\n{}---\n\n# Knowledge Graph Export\n\n## Sections\n\n", render_yaml(&Value::Object(fm)));
    for (title, path) in sections {
        let _ = writeln!(md, "- [{}](/{path})", escape_md_label(title));
    }
    let _ = writeln!(md, "- [Change Log](/log.md)");
    md
}

fn render_entity_concept(
    ent: &ExportedEntity,
    facts: &[&ExportedFact],
    extra_edges: &[OkfTypedEdgeInput],
    entity_paths: &BTreeMap<String, String>,
    resolve_target_path: &dyn Fn(&str, &str) -> Option<String>,
) -> String {
    let mut fm = Map::new();
    fm.insert("type".into(), json!(ent.class));
    fm.insert("title".into(), json!(ent.label));
    fm.insert("resource".into(), json!(format!("ua://kg/entity/{}", ent.external_id)));
    if !ent.aliases.is_empty() {
        fm.insert("aliases".into(), json!(ent.aliases));
    }

    // Lifecycle & trust derived from facts and visible supersedes edges.
    let mut superseded_by: Option<String> = None;
    let mut x_edges: Vec<Value> = Vec::new();
    let mut rel_links: Vec<(String, String, String)> = Vec::new();
    let mut seen_edges: BTreeSet<(String, String)> = BTreeSet::new();

    for edge in extra_edges {
        if let Some(target_path) = resolve_target_path(&edge.target_kind, &edge.target_external_id) {
            if edge.kind.eq_ignore_ascii_case("supersedes") && superseded_by.is_none() {
                superseded_by = Some(target_path.clone());
            }
            if seen_edges.insert((edge.kind.clone(), target_path.clone())) {
                x_edges.push(json!({ "kind": edge.kind, "target": target_path }));
                rel_links.push((edge.kind.clone(), edge.target_label.clone(), target_path));
            }
        }
    }

    // Collect sources (deduplicated per concept) and structured x-ua-facts.
    let mut source_ids: HashMap<String, String> = HashMap::new();
    let mut sources_list: Vec<Value> = Vec::new();
    let mut footnotes: Vec<(String, String)> = Vec::new();
    let mut x_facts: Vec<Value> = Vec::new();
    let mut earliest_gen: Option<(&str, &str, &str)> = None;
    let mut verifications: Vec<Value> = Vec::new();
    let mut seen_verifications: BTreeSet<(String, String)> = BTreeSet::new();
    let mut earliest_stale: Option<&str> = None;

    for f in facts {
        if earliest_gen.is_none_or(|(_, _, ts)| f.valid_from.as_str() < ts) {
            earliest_gen = Some((f.asserted_by_kind.as_str(), f.asserted_by.as_str(), f.valid_from.as_str()));
        }
        if f.state == "active" && f.asserted_by_kind == "human" {
            let actor = format_okf_actor("human", &f.asserted_by);
            if seen_verifications.insert((actor.clone(), f.valid_from.clone())) {
                verifications.push(json!({ "by": actor, "at": f.valid_from }));
            }
        }
        for cand in [f.valid_to.as_deref(), f.world_to.as_deref()].into_iter().flatten() {
            if earliest_stale.is_none_or(|cur| cand < cur) {
                earliest_stale = Some(cand);
            }
        }

        let mut ev_list: Vec<Value> = Vec::new();
        for ev in &f.evidence {
            let resource = if ev.episode.contains("://") {
                ev.episode.clone()
            } else {
                format!("ua://kg/episode/{}", ev.episode)
            };
            if !source_ids.contains_key(&resource) {
                let id = format!("src-{}", sources_list.len() + 1);
                source_ids.insert(resource.clone(), id.clone());
                sources_list.push(json!({
                    "id": id,
                    "resource": resource,
                    "author": format_okf_actor("process", &ev.extractor),
                }));
                footnotes.push((id, format!("{resource} ({}/{})", ev.extractor, ev.extractor_version)));
            }
            let mut ev_obj = Map::new();
            ev_obj.insert("episode".into(), json!(ev.episode));
            ev_obj.insert("extractor".into(), json!(ev.extractor));
            ev_obj.insert("extractor_version".into(), json!(ev.extractor_version));
            ev_obj.insert("confidence".into(), json!(ev.confidence));
            if !ev.span.is_null() {
                ev_obj.insert("span".into(), ev.span.clone());
            }
            ev_list.push(Value::Object(ev_obj));
        }

        let mut f_obj = Map::new();
        f_obj.insert("predicate".into(), json!(f.predicate));
        if let Some(obj_ext) = &f.object_external_id {
            if let Some(target_rel) = entity_paths.get(obj_ext) {
                let target_path = format!("/{target_rel}");
                f_obj.insert("object_path".into(), json!(target_path));
                if seen_edges.insert((f.predicate.clone(), target_path.clone())) {
                    x_edges.push(json!({ "kind": f.predicate, "target": target_path }));
                    rel_links.push((
                        f.predicate.clone(),
                        f.object_label.clone().unwrap_or_else(|| obj_ext.clone()),
                        target_path,
                    ));
                }
            }
            f_obj.insert("object_external_id".into(), json!(obj_ext));
        }
        if let Some(val) = &f.value {
            f_obj.insert("value".into(), val.clone());
        }
        f_obj.insert("state".into(), json!(f.state));
        if let Some(wf) = &f.world_from {
            f_obj.insert("world_from".into(), json!(wf));
        }
        if let Some(wt) = &f.world_to {
            f_obj.insert("world_to".into(), json!(wt));
        }
        f_obj.insert("valid_from".into(), json!(f.valid_from));
        if let Some(vt) = &f.valid_to {
            f_obj.insert("valid_to".into(), json!(vt));
        }
        f_obj.insert("confidence".into(), json!(f.confidence));
        if !ev_list.is_empty() {
            f_obj.insert("evidence".into(), Value::Array(ev_list));
        }
        x_facts.push(Value::Object(f_obj));
    }

    let status = if superseded_by.is_some() { "deprecated" } else { "stable" };
    fm.insert("status".into(), json!(status));
    if let Some((kind, by, at)) = earliest_gen {
        fm.insert("generated".into(), json!({ "by": format_okf_actor(kind, by), "at": at }));
    }
    if !verifications.is_empty() {
        fm.insert("verified".into(), Value::Array(verifications));
    }
    if let Some(stale) = earliest_stale {
        fm.insert("stale_after".into(), json!(stale));
    }
    if let Some(sup_path) = &superseded_by {
        fm.insert("superseded_by".into(), json!(sup_path));
    }
    if !sources_list.is_empty() {
        fm.insert("sources".into(), Value::Array(sources_list));
    }

    fm.insert("x-ua-external-id".into(), json!(ent.external_id));
    fm.insert("x-ua-visibility".into(), json!(ent.visibility));
    if !ent.keys.is_empty() {
        fm.insert("x-ua-keys".into(), json!(ent.keys));
    }
    if !x_facts.is_empty() {
        fm.insert("x-ua-facts".into(), Value::Array(x_facts));
    }
    if !x_edges.is_empty() {
        fm.insert("x-ua-edges".into(), Value::Array(x_edges));
    }

    let mut md = format!("---\n{}---\n\n# {}\n", render_yaml(&Value::Object(fm)), ent.label);
    if !facts.is_empty() {
        md.push_str("\n## Facts\n\n");
        for f in facts {
            let mut cites = String::new();
            let mut seen_cites: BTreeSet<&str> = BTreeSet::new();
            for ev in &f.evidence {
                let resource = if ev.episode.contains("://") {
                    ev.episode.clone()
                } else {
                    format!("ua://kg/episode/{}", ev.episode)
                };
                if let Some(sid) = source_ids.get(&resource)
                    && seen_cites.insert(sid.as_str())
                {
                    let _ = write!(cites, "[^{sid}]");
                }
            }
            if let Some(obj_ext) = &f.object_external_id {
                let label = f.object_label.as_deref().unwrap_or(obj_ext.as_str());
                if let Some(rel) = entity_paths.get(obj_ext) {
                    let _ =
                        writeln!(md, "- **{}**: [{}](/{rel}){cites}", f.predicate, escape_md_label(label));
                } else {
                    let _ = writeln!(md, "- **{}**: {label}{cites}", f.predicate);
                }
            } else if let Some(val) = &f.value {
                let rendered = match val {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                let _ = writeln!(md, "- **{}**: {rendered}{cites}", f.predicate);
            }
        }
    }

    if !rel_links.is_empty() {
        md.push_str("\n## Relationships\n\n");
        for (kind, label, path) in &rel_links {
            let _ = writeln!(md, "- **{kind}**: [{}]({path})", escape_md_label(label));
        }
    }

    if !footnotes.is_empty() {
        md.push('\n');
        for (id, desc) in &footnotes {
            let _ = writeln!(md, "[^{id}]: {desc}");
        }
    }
    md
}

fn render_note_concept(
    note: &OkfNoteInput,
    note_paths: &BTreeMap<String, String>,
    wiki_lookup: &HashMap<String, String>,
    resolve_target_path: &dyn Fn(&str, &str) -> Option<String>,
) -> String {
    let mut fm = Map::new();
    fm.insert("type".into(), json!("memory_note"));
    fm.insert("title".into(), json!(note.title));
    fm.insert("resource".into(), json!(format!("ua://memory/note/{}", note.id)));
    let public_tags: Vec<String> = note.tags.iter().filter(|t| !t.starts_with("meta:")).cloned().collect();
    if !public_tags.is_empty() {
        fm.insert("tags".into(), json!(public_tags));
    }

    let superseded_by =
        note.superseded_by_id.as_deref().and_then(|sid| note_paths.get(sid)).map(|p| format!("/{p}"));
    let status = if superseded_by.is_some() { "deprecated" } else { "stable" };
    fm.insert("status".into(), json!(status));
    if let Some(author) = &note.author {
        fm.insert(
            "generated".into(),
            json!({ "by": format_okf_actor(&note.author_kind, author), "at": note.created_at }),
        );
    }
    if !note.verifications.is_empty() {
        let ver: Vec<Value> =
            note.verifications.iter().map(|(by, at)| json!({ "by": by, "at": at })).collect();
        fm.insert("verified".into(), Value::Array(ver));
    }
    if let Some(vt) = &note.valid_to {
        fm.insert("stale_after".into(), json!(vt));
    }
    if let Some(sup_path) = &superseded_by {
        fm.insert("superseded_by".into(), json!(sup_path));
    }

    let mut sources_list = Vec::new();
    let mut footnotes = Vec::new();
    for (idx, r) in note.evidence_refs.iter().enumerate() {
        let id = format!("src-{}", idx + 1);
        let res = if r.contains("://") { r.clone() } else { format!("ua://ref/{r}") };
        sources_list.push(json!({ "id": id, "resource": res }));
        footnotes.push((id, res));
    }
    if !sources_list.is_empty() {
        fm.insert("sources".into(), Value::Array(sources_list));
    }
    fm.insert("x-ua-note-id".into(), json!(note.id));

    let mut x_edges = Vec::new();
    let mut rel_links = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for edge in &note.edges {
        if let Some(target_path) = resolve_target_path(&edge.target_kind, &edge.target_external_id)
            && seen.insert((edge.kind.clone(), target_path.clone()))
        {
            x_edges.push(json!({ "kind": edge.kind, "target": target_path }));
            rel_links.push((edge.kind.clone(), edge.target_label.clone(), target_path));
        }
    }
    if !x_edges.is_empty() {
        fm.insert("x-ua-edges".into(), Value::Array(x_edges));
    }

    let body_text = strip_frontmatter_body(&note.content);
    let converted = convert_wikilinks_for_export(body_text, wiki_lookup);
    let mut md =
        format!("---\n{}---\n\n# {}\n\n{}\n", render_yaml(&Value::Object(fm)), note.title, converted.trim());
    if !rel_links.is_empty() {
        md.push_str("\n## Relationships\n\n");
        for (kind, label, path) in &rel_links {
            let _ = writeln!(md, "- **{kind}**: [{}]({path})", escape_md_label(label));
        }
    }
    if !footnotes.is_empty() {
        md.push('\n');
        for (id, desc) in &footnotes {
            let _ = writeln!(md, "[^{id}]: {desc}");
        }
    }
    md
}

fn render_wiki_concept(
    page: &OkfWikiInput,
    wiki_lookup: &HashMap<String, String>,
    resolve_target_path: &dyn Fn(&str, &str) -> Option<String>,
) -> String {
    let mut fm = Map::new();
    fm.insert("type".into(), json!("wiki_page"));
    fm.insert("title".into(), json!(page.title));
    fm.insert("resource".into(), json!(format!("ua://vault/{}", page.path.trim_start_matches('/'))));
    if !page.tags.is_empty() {
        fm.insert("tags".into(), json!(page.tags));
    }
    fm.insert("status".into(), json!("stable"));
    if let Some(ts) = &page.updated_at {
        fm.insert("generated".into(), json!({ "by": "process:vault", "at": ts }));
    }
    fm.insert("x-ua-vault-path".into(), json!(page.path));

    let mut x_edges = Vec::new();
    let mut rel_links = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for edge in &page.edges {
        if let Some(target_path) = resolve_target_path(&edge.target_kind, &edge.target_external_id)
            && seen.insert((edge.kind.clone(), target_path.clone()))
        {
            x_edges.push(json!({ "kind": edge.kind, "target": target_path }));
            rel_links.push((edge.kind.clone(), edge.target_label.clone(), target_path));
        }
    }
    if !x_edges.is_empty() {
        fm.insert("x-ua-edges".into(), Value::Array(x_edges));
    }

    let body_text = strip_frontmatter_body(&page.body);
    let converted = convert_wikilinks_for_export(body_text, wiki_lookup);
    let mut md = format!("---\n{}---\n\n{}\n", render_yaml(&Value::Object(fm)), converted.trim());
    if !rel_links.is_empty() {
        md.push_str("\n## Relationships\n\n");
        for (kind, label, path) in &rel_links {
            let _ = writeln!(md, "- **{kind}**: [{}]({path})", escape_md_label(label));
        }
    }
    md
}

fn render_log_md(entries: &[OkfLogEntry]) -> String {
    let mut sorted: Vec<&OkfLogEntry> = entries.iter().collect();
    // Newest first per OKF v0.3 log.md convention.
    sorted.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| a.channel.cmp(&b.channel)));

    let mut md = String::from("# Change Log\n");
    if sorted.is_empty() {
        md.push_str("\n_No recorded events._\n");
        return md;
    }
    let mut current_day: Option<&str> = None;
    for entry in sorted {
        let day = entry.at.get(..10).unwrap_or(entry.at.as_str());
        if current_day != Some(day) {
            let _ = writeln!(md, "\n## {day}\n");
            current_day = Some(day);
        }
        match entry.actor.as_deref() {
            Some(actor) if !actor.is_empty() => {
                let _ = writeln!(md, "- `{}` **{}** ({actor}): {}", entry.at, entry.channel, entry.summary);
            }
            _ => {
                let _ = writeln!(md, "- `{}` **{}**: {}", entry.at, entry.channel, entry.summary);
            }
        }
    }
    md
}

fn build_wiki_lookup(
    pages: &[OkfWikiInput],
    wiki_paths: &BTreeMap<String, String>,
) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for page in pages {
        let Some(bundle_rel) = wiki_paths.get(&page.path) else { continue };
        let bundle_abs = format!("/{bundle_rel}");
        let raw = page.path.trim().trim_start_matches('/');
        let no_ext = raw.strip_suffix(".md").unwrap_or(raw);
        let stem = no_ext.rsplit('/').next().unwrap_or(no_ext);
        for key in [raw, no_ext, stem, page.title.as_str()] {
            let k = key.trim().to_ascii_lowercase();
            if !k.is_empty() {
                map.entry(k).or_insert_with(|| bundle_abs.clone());
            }
        }
    }
    map
}

/// Export-only conversion of Obsidian `[[Target]]` and `[[Target|Alias]]`
/// wikilinks into bundle-relative Markdown links (`[Alias](/wiki/...)`).
/// Skips fenced code blocks and inline code spans, and never mutates source
/// files on disk.
pub fn convert_wikilinks_for_export(markdown: &str, wiki_lookup: &HashMap<String, String>) -> String {
    let mut out = String::with_capacity(markdown.len());
    let mut in_fence = false;
    for line in markdown.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            out.push_str(line);
            continue;
        }
        if in_fence {
            out.push_str(line);
            continue;
        }
        out.push_str(&convert_wikilinks_in_line(line, wiki_lookup));
    }
    out
}

fn convert_wikilinks_in_line(line: &str, wiki_lookup: &HashMap<String, String>) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut code_ticks = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let run = i - start;
            if code_ticks == 0 {
                code_ticks = run;
            } else if run == code_ticks {
                code_ticks = 0;
            }
            out.push_str(&line[start..i]);
            continue;
        }
        // Handle Obsidian embeds `![[...]]`: convert visible Wiki-page embeds
        // to plain Markdown links (never an image tag targeting `.md`), and
        // leave non-wiki asset embeds (e.g. `![[diagram.png]]`) intact.
        if code_ticks == 0
            && i + 2 < bytes.len()
            && bytes[i] == b'!'
            && bytes[i + 1] == b'['
            && bytes[i + 2] == b'['
            && let Some(rel_end) = line[i + 3..].find("]]")
        {
            let inner = &line[i + 3..i + 3 + rel_end];
            if !inner.contains('\n') && !inner.is_empty() {
                let (target_part, alias_part) = match inner.split_once('|') {
                    Some((t, a)) => (t.trim(), a.trim()),
                    None => (inner.trim(), ""),
                };
                let (page_key, heading) = match target_part.split_once('#') {
                    Some((p, h)) => (p.trim(), Some(h.trim())),
                    None => (target_part, None),
                };
                let lookup_key = page_key.trim_end_matches(".md").to_ascii_lowercase();
                if let Some(dest) = wiki_lookup.get(&lookup_key) {
                    let display = if !alias_part.is_empty() {
                        alias_part
                    } else if !page_key.is_empty() {
                        page_key.rsplit('/').next().unwrap_or(page_key)
                    } else {
                        target_part
                    };
                    let frag = heading.map(|h| format!("#{}", slugify(h))).unwrap_or_default();
                    let _ = write!(out, "[{}]({dest}{frag})", escape_md_label(display));
                } else {
                    out.push_str(&line[i..i + 3 + rel_end + 2]);
                }
                i = i + 3 + rel_end + 2;
                continue;
            }
        }
        if code_ticks == 0
            && i + 1 < bytes.len()
            && bytes[i] == b'['
            && bytes[i + 1] == b'['
            && let Some(rel_end) = line[i + 2..].find("]]")
        {
            let inner = &line[i + 2..i + 2 + rel_end];
            if !inner.contains('\n') && !inner.is_empty() {
                let (target_part, alias_part) = match inner.split_once('|') {
                    Some((t, a)) => (t.trim(), a.trim()),
                    None => (inner.trim(), ""),
                };
                let (page_key, heading) = match target_part.split_once('#') {
                    Some((p, h)) => (p.trim(), Some(h.trim())),
                    None => (target_part, None),
                };
                let display = if !alias_part.is_empty() {
                    alias_part
                } else if !page_key.is_empty() {
                    page_key.rsplit('/').next().unwrap_or(page_key)
                } else {
                    target_part
                };
                let lookup_key = page_key.trim_end_matches(".md").to_ascii_lowercase();
                if let Some(dest) = wiki_lookup.get(&lookup_key) {
                    let frag = heading.map(|h| format!("#{}", slugify(h))).unwrap_or_default();
                    let _ = write!(out, "[{}]({dest}{frag})", escape_md_label(display));
                } else {
                    out.push_str(display);
                }
                i = i + 2 + rel_end + 2;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_frontmatter_body(text: &str) -> &str {
    let t = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Some(rest) = t.strip_prefix("---\n").or_else(|| t.strip_prefix("---\r\n")) else {
        return text;
    };
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        let l = line.trim_end();
        offset += line.len();
        if l == "---" || l == "..." {
            return &rest[offset..];
        }
    }
    text
}

fn extract_frontmatter(text: &str) -> Option<(&str, &str)> {
    let t = text.strip_prefix('\u{feff}').unwrap_or(text);
    let rest = t.strip_prefix("---\n").or_else(|| t.strip_prefix("---\r\n"))?;
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        let l = line.trim_end();
        if l == "---" || l == "..." {
            let fm = &rest[..offset];
            let body = &rest[offset + line.len()..];
            return Some((fm, body));
        }
        offset += line.len();
    }
    None
}

// ---------------------------------------------------------------------------
// OKF v0.3 Import parser (OKF §11 tolerance + x-ua-* typed edge restoration)
// ---------------------------------------------------------------------------

fn validate_bundle_rel_path(raw: &str) -> UaResult<String> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.split('/').any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(UaError::invalid_code("invalid_bundle_path", format!("unsafe OKF bundle path {raw:?}")));
    }
    Ok(trimmed.to_string())
}

fn is_reserved_file(path: &str) -> bool {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    leaf.eq_ignore_ascii_case("index.md") || path.eq_ignore_ascii_case("log.md")
}

/// Parse an OKF v0.3 bundle (`{ "files": { "<path>": "<markdown>" } }`) into
/// [`ParsedBatch`] so it runs through K9's shared savepoint dry-run,
/// resolution, provenance, and ledger executor.
pub(crate) fn parse_okf_batch(payload: &ImportPayload) -> UaResult<ParsedBatch> {
    let root: Value = match payload {
        ImportPayload::Json(v) => v.clone(),
        ImportPayload::Text(s) => serde_json::from_str(s).map_err(|e| {
            UaError::invalid_code("invalid_json", format!("OKF bundle JSON parse failed: {e}"))
        })?,
    };
    let files_map = root
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| UaError::invalid("OKF import payload must be an object with a \"files\" map"))?;

    let mut files: BTreeMap<String, String> = BTreeMap::new();
    for (raw_path, val) in files_map {
        let rel = validate_bundle_rel_path(raw_path)?;
        let Some(text) = val.as_str() else {
            return Err(UaError::invalid(format!("OKF file {rel:?} must be a UTF-8 string")));
        };
        files.insert(rel, text.to_string());
    }

    let mut batch = ParsedBatch::default();
    let mut rec_index = 0usize;

    // 1. Parse optional ontology definitions from root `index.md` (`x-ua-ontology`).
    if let Some(root_index) = files.get("index.md")
        && let Some((fm, _)) = extract_frontmatter(root_index)
        && let Ok(Value::Object(meta)) = serde_saphyr::from_str::<Value>(fm)
        && let Some(ont) = meta.get("x-ua-ontology").and_then(Value::as_object)
    {
        if let Some(classes) = ont.get("classes").and_then(Value::as_array) {
            for c in classes {
                if batch.total_records >= MAX_IMPORT_RECORDS {
                    return Err(UaError::invalid_code(
                        "import_too_large",
                        format!("OKF import exceeds the {MAX_IMPORT_RECORDS}-record limit"),
                    ));
                }
                batch.total_records += 1;
                let idx = rec_index;
                rec_index += 1;
                let Some(obj) = c.as_object() else { continue };
                let Some(name) = obj.get("name").and_then(Value::as_str) else { continue };
                let Some(parent) = obj.get("parent").and_then(Value::as_str) else { continue };
                let description = obj.get("description").and_then(Value::as_str).unwrap_or("").to_string();
                let core = obj.get("core").and_then(Value::as_bool).unwrap_or(false);
                batch.classes.push(ParsedClass {
                    index: idx,
                    name: name.to_string(),
                    parent: parent.to_string(),
                    description,
                    core,
                });
            }
        }
        if let Some(preds) = ont.get("predicates").and_then(Value::as_array) {
            for p in preds {
                if batch.total_records >= MAX_IMPORT_RECORDS {
                    return Err(UaError::invalid_code(
                        "import_too_large",
                        format!("OKF import exceeds the {MAX_IMPORT_RECORDS}-record limit"),
                    ));
                }
                batch.total_records += 1;
                let idx = rec_index;
                rec_index += 1;
                let Some(obj) = p.as_object() else { continue };
                let Some(name) = obj.get("name").and_then(Value::as_str) else { continue };
                let Some(domain) = obj.get("domain").and_then(Value::as_str) else { continue };
                batch.predicates.push(ParsedPredicate {
                    index: idx,
                    name: name.to_string(),
                    inverse_name: obj.get("inverse_name").and_then(Value::as_str).map(str::to_string),
                    domain: domain.to_string(),
                    range_class: obj.get("range_class").and_then(Value::as_str).map(str::to_string),
                    range_datatype: obj.get("range_datatype").and_then(Value::as_str).map(str::to_string),
                    cardinality: obj.get("cardinality").and_then(Value::as_str).unwrap_or("many").to_string(),
                    temporal: obj.get("temporal").and_then(Value::as_bool).unwrap_or(true),
                    symmetric: obj.get("symmetric").and_then(Value::as_bool).unwrap_or(false),
                    lifecycle: obj
                        .get("lifecycle")
                        .and_then(Value::as_str)
                        .unwrap_or("published")
                        .to_string(),
                    description: obj.get("description").and_then(Value::as_str).unwrap_or("").to_string(),
                    core: obj.get("core").and_then(Value::as_bool).unwrap_or(false),
                });
            }
        }
    }

    // Track all existing file paths for OKF §11 broken-link checks on `x-ua-edges`.
    let existing_paths: HashSet<String> = files.keys().map(|p| format!("/{p}")).collect();

    // 2. Parse concept Markdown files (skipping reserved files and files lacking `type`).
    for (rel_path, text) in &files {
        if is_reserved_file(rel_path) || !rel_path.ends_with(".md") {
            continue;
        }
        let Some((fm, _body)) = extract_frontmatter(text) else {
            // Non-OKF markdown file (e.g. README.md): skip silently per OKF spec.
            continue;
        };
        let meta = match serde_saphyr::from_str::<Value>(fm) {
            Ok(Value::Object(m)) => m,
            Ok(_) => continue,
            Err(e) => {
                let idx = rec_index;
                rec_index += 1;
                batch.dropped.push(DroppedRecord {
                    index: idx,
                    record_type: "okf_concept".into(),
                    reason: "invalid_frontmatter".into(),
                    detail: format!("{rel_path}: {e}"),
                });
                continue;
            }
        };
        let Some(concept_type) =
            meta.get("type").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
        else {
            // OKF spec: markdown files without `type` are skipped.
            continue;
        };

        // Non-KG document concepts (`memory_note`, `wiki_page`, `index`) are
        // tolerated cleanly without failing entity import.
        if matches!(concept_type, "index" | "memory_note" | "wiki_page") {
            continue;
        }

        if batch.total_records >= MAX_IMPORT_RECORDS {
            return Err(UaError::invalid_code(
                "import_too_large",
                format!("OKF import exceeds the {MAX_IMPORT_RECORDS}-record limit"),
            ));
        }
        batch.total_records += 1;
        let ent_idx = rec_index;
        rec_index += 1;

        let canonical_path = format!("/{rel_path}");
        let label = meta
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                rel_path.rsplit('/').next().unwrap_or(rel_path).trim_end_matches(".md").to_string()
            });

        let mut refs = vec![canonical_path.clone(), rel_path.clone()];
        if let Some(ext) = meta.get("x-ua-external-id").and_then(Value::as_str) {
            refs.push(ext.to_string());
        }
        if let Some(res) = meta.get("resource").and_then(Value::as_str) {
            refs.push(res.to_string());
        }

        let aliases = string_array(&meta, "aliases");
        let keys = string_array(&meta, "x-ua-keys");
        let visibility = meta.get("x-ua-visibility").and_then(Value::as_str).map(str::to_string);

        batch.entities.push(ParsedEntity {
            index: ent_idx,
            refs,
            class: concept_type.to_string(),
            label,
            aliases,
            keys,
            visibility,
        });

        let mut fact_pairs_seen: HashSet<(String, String)> = HashSet::new();

        // 2a. Restore structured facts from `x-ua-facts`.
        if let Some(facts) = meta.get("x-ua-facts").and_then(Value::as_array) {
            for f in facts {
                if batch.total_records >= MAX_IMPORT_RECORDS {
                    return Err(UaError::invalid_code(
                        "import_too_large",
                        format!("OKF import exceeds the {MAX_IMPORT_RECORDS}-record limit"),
                    ));
                }
                batch.total_records += 1;
                let f_idx = rec_index;
                rec_index += 1;
                let Some(f_obj) = f.as_object() else { continue };
                if has_non_null_valid_to(f_obj) {
                    batch.dropped.push(DroppedRecord {
                        index: f_idx,
                        record_type: "fact".into(),
                        reason: "closed_fact_not_importable".into(),
                        detail: format!(
                            "{rel_path}: x-ua-facts entry carries a non-null validTo (closed facts cannot be imported as live)"
                        ),
                    });
                    continue;
                }
                let Some(predicate) = f_obj.get("predicate").and_then(Value::as_str) else {
                    batch.dropped.push(DroppedRecord {
                        index: f_idx,
                        record_type: "fact".into(),
                        reason: "missing_predicate".into(),
                        detail: format!("{rel_path}: x-ua-facts entry missing predicate"),
                    });
                    continue;
                };
                let object = f_obj
                    .get("object_path")
                    .and_then(Value::as_str)
                    .or_else(|| f_obj.get("object_external_id").and_then(Value::as_str))
                    .map(str::to_string);
                let value = f_obj.get("value").cloned().filter(|v| !v.is_null());
                if let Some(obj_ref) = &object {
                    fact_pairs_seen.insert((predicate.to_string(), obj_ref.clone()));
                }
                let evidence = parse_okf_evidence(f_obj.get("evidence"));
                batch.facts.push(ParsedFact {
                    index: f_idx,
                    subject: canonical_path.clone(),
                    predicate: predicate.to_string(),
                    object,
                    value,
                    world_from: f_obj.get("world_from").and_then(Value::as_str).map(str::to_string),
                    world_to: f_obj.get("world_to").and_then(Value::as_str).map(str::to_string),
                    valid_from: f_obj.get("valid_from").and_then(Value::as_str).map(str::to_string),
                    confidence: f_obj.get("confidence").and_then(Value::as_f64),
                    evidence,
                });
            }
        }

        // 2b. Restore typed edges from `x-ua-edges` that were not already carried
        //     in `x-ua-facts` (tolerating broken links per OKF §11).
        if let Some(edges) = meta.get("x-ua-edges").and_then(Value::as_array) {
            for e in edges {
                let Some(e_obj) = e.as_object() else { continue };
                let Some(kind) = e_obj.get("kind").and_then(Value::as_str) else { continue };
                let Some(target) = e_obj.get("target").and_then(Value::as_str) else { continue };
                let norm_target =
                    if target.starts_with('/') { target.to_string() } else { format!("/{target}") };
                if fact_pairs_seen.contains(&(kind.to_string(), norm_target.clone())) {
                    continue;
                }
                if batch.total_records >= MAX_IMPORT_RECORDS {
                    return Err(UaError::invalid_code(
                        "import_too_large",
                        format!("OKF import exceeds the {MAX_IMPORT_RECORDS}-record limit"),
                    ));
                }
                batch.total_records += 1;
                let e_idx = rec_index;
                rec_index += 1;
                if !existing_paths.contains(&norm_target) {
                    batch.dropped.push(DroppedRecord {
                        index: e_idx,
                        record_type: "edge".into(),
                        reason: "broken_link".into(),
                        detail: format!("{rel_path}: target {norm_target:?} not found in OKF bundle"),
                    });
                    continue;
                }
                batch.facts.push(ParsedFact {
                    index: e_idx,
                    subject: canonical_path.clone(),
                    predicate: kind.to_string(),
                    object: Some(norm_target),
                    value: None,
                    world_from: None,
                    world_to: None,
                    valid_from: None,
                    confidence: None,
                    evidence: Vec::new(),
                });
            }
        }
    }

    Ok(batch)
}

fn string_array(meta: &Map<String, Value>, key: &str) -> Vec<String> {
    meta.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_okf_evidence(val: Option<&Value>) -> Vec<ParsedEvidence> {
    let Some(arr) = val.and_then(Value::as_array) else { return Vec::new() };
    let mut out = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else { continue };
        let Some(episode) = obj.get("episode").and_then(Value::as_str) else { continue };
        out.push(ParsedEvidence {
            episode: episode.to_string(),
            extractor: obj.get("extractor").and_then(Value::as_str).unwrap_or("okf_import").to_string(),
            extractor_version: obj
                .get("extractor_version")
                .and_then(Value::as_str)
                .unwrap_or(OKF_SPEC_VERSION)
                .to_string(),
            confidence: obj.get("confidence").and_then(Value::as_f64).unwrap_or(1.0),
            span: obj.get("span").cloned().filter(|v| !v.is_null()),
        });
    }
    out
}

// ---------------------------------------------------------------------------
// OKF v0.3 structural validator (mirrors upstream open-knowledge-format rules)
// ---------------------------------------------------------------------------

/// Validate an OKF v0.3 file map against the OKF v0.3 structural rules.
/// Returns a list of violations (empty when fully conformant).
pub fn validate_okf_bundle(files: &BTreeMap<String, String>) -> Vec<String> {
    let mut errors = Vec::new();

    // 1. Root index.md with okf_version "0.3" and type.
    match files.get("index.md") {
        None => errors.push("missing root index.md".into()),
        Some(text) => match extract_frontmatter(text) {
            None => errors.push("index.md missing YAML frontmatter".into()),
            Some((fm, _)) => match serde_saphyr::from_str::<Value>(fm) {
                Ok(Value::Object(map)) => {
                    if map.get("okf_version").and_then(Value::as_str) != Some(OKF_SPEC_VERSION) {
                        errors.push("index.md must declare okf_version: \"0.3\"".into());
                    }
                    if map.get("type").and_then(Value::as_str).is_none_or(|s| s.trim().is_empty()) {
                        errors.push("index.md missing required type".into());
                    }
                }
                Ok(_) => errors.push("index.md frontmatter must be a YAML mapping".into()),
                Err(e) => errors.push(format!("index.md invalid YAML: {e}")),
            },
        },
    }

    // 2. Every concept directory must contain an index.md.
    let mut dirs_with_concepts: BTreeSet<String> = BTreeSet::new();
    for path in files.keys() {
        if !is_reserved_file(path)
            && path.ends_with(".md")
            && let Some((dir, _)) = path.rsplit_once('/')
        {
            dirs_with_concepts.insert(dir.to_string());
        }
    }
    for dir in &dirs_with_concepts {
        let idx = format!("{dir}/index.md");
        if !files.contains_key(&idx) {
            errors.push(format!("missing directory index {idx}"));
        }
    }

    // 3. Validate log.md newest-first ordering when present.
    if let Some(log_md) = files.get("log.md") {
        let mut prev_day: Option<&str> = None;
        for line in log_md.lines() {
            if let Some(day) = line.strip_prefix("## ") {
                let d = day.trim();
                if let Some(prev) = prev_day
                    && d > prev
                {
                    errors.push(format!("log.md heading {d} is newer than preceding {prev}"));
                }
                prev_day = Some(d);
            }
        }
    }

    // 4. Validate every concept Markdown file's frontmatter, timestamps, actors, and footnotes.
    for (path, text) in files {
        if !path.ends_with(".md") || path == "log.md" {
            continue;
        }
        let Some((fm, body)) = extract_frontmatter(text) else {
            if is_reserved_file(path) {
                errors.push(format!("{path}: missing YAML frontmatter"));
            }
            continue;
        };
        let meta = match serde_saphyr::from_str::<Value>(fm) {
            Ok(Value::Object(m)) => m,
            Ok(_) => {
                errors.push(format!("{path}: frontmatter must be a mapping"));
                continue;
            }
            Err(e) => {
                errors.push(format!("{path}: invalid YAML frontmatter: {e}"));
                continue;
            }
        };
        if meta.get("type").and_then(Value::as_str).is_none_or(|s| s.trim().is_empty()) {
            errors.push(format!("{path}: frontmatter missing required non-empty type"));
        }
        if let Some(status) = meta.get("status").and_then(Value::as_str)
            && !matches!(status, "draft" | "stable" | "deprecated")
        {
            errors.push(format!("{path}: invalid status {status:?}"));
        }
        if let Some(g) = meta.get("generated") {
            validate_okf_event(path, "generated", g, &mut errors);
        }
        if let Some(ver) = meta.get("verified").and_then(Value::as_array) {
            for item in ver {
                validate_okf_event(path, "verified", item, &mut errors);
            }
        }
        if let Some(stale) = meta.get("stale_after").and_then(Value::as_str)
            && stale.parse::<jiff::Timestamp>().is_err()
        {
            errors.push(format!("{path}: invalid RFC 3339 stale_after {stale:?}"));
        }
        // Check footnote ids in body match sources[].id.
        let source_ids: HashSet<&str> = meta
            .get("sources")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|v| v.get("id").and_then(Value::as_str)).collect())
            .unwrap_or_default();
        for line in body.lines() {
            if let Some(rest) = line.strip_prefix("[^")
                && let Some((id, _)) = rest.split_once("]:")
                && !source_ids.contains(id)
            {
                errors.push(format!("{path}: footnote [^{id}] has no matching sources[].id"));
            }
        }
    }

    errors
}

fn validate_okf_event(path: &str, field: &str, val: &Value, errors: &mut Vec<String>) {
    let Some(obj) = val.as_object() else {
        errors.push(format!("{path}: {field} must be an object"));
        return;
    };
    let by = obj.get("by").and_then(Value::as_str).unwrap_or("");
    if !(by.starts_with("human:") || by.starts_with("process:") || by.contains('/')) {
        errors.push(format!("{path}: {field}.by {by:?} is not a valid OKF actor"));
    }
    let at = obj.get("at").and_then(Value::as_str).unwrap_or("");
    if at.parse::<jiff::Timestamp>().is_err() {
        errors.push(format!("{path}: {field}.at {at:?} is not a valid RFC 3339 timestamp"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn convert_wikilinks_preserves_code_and_converts_visible_only() {
        let mut lookup = HashMap::new();
        lookup.insert("architecture".into(), "/wiki/architecture.md".into());
        lookup.insert("wiki/architecture".into(), "/wiki/architecture.md".into());

        let md = "See [[Architecture]] and [[Wiki/Architecture|the arch doc]] and [[SecretNote]].\n\
                  Embed ![[Architecture]] and asset ![[diagram.png]].\n\
                  Inline `[[Architecture]]` and ``[[Architecture]]`` stay raw.\n\
                  ```\n[[Architecture]]\n```\n";
        let out = convert_wikilinks_for_export(md, &lookup);
        assert!(out.contains("[Architecture](/wiki/architecture.md)"), "{out}");
        assert!(out.contains("[the arch doc](/wiki/architecture.md)"), "{out}");
        assert!(!out.contains("[[SecretNote]]"), "{out}");
        assert!(out.contains("and SecretNote."), "{out}");
        assert!(
            out.contains("Embed [Architecture](/wiki/architecture.md) and asset ![[diagram.png]]."),
            "{out}"
        );
        assert!(out.contains("Inline `[[Architecture]]` and ``[[Architecture]]`` stay raw."), "{out}");
        assert!(out.contains("```\n[[Architecture]]\n```"), "{out}");
    }

    #[test]
    fn unique_md_path_reserves_index_and_record_dir_entry_walks_nested_ancestors() {
        let mut used = HashSet::new();
        assert_eq!(unique_md_path("notes/index", &mut used), "notes/index-2.md");
        assert_eq!(unique_md_path("notes/index", &mut used), "notes/index-3.md");
        assert_eq!(unique_md_path("wiki/a/b/index", &mut used), "wiki/a/b/index-2.md");

        let mut dirs: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        record_dir_entry(&mut dirs, "wiki/a/b/c.md", "Leaf C");
        assert_eq!(dirs["wiki/a/b"], vec![("Leaf C".to_string(), "wiki/a/b/c.md".to_string())]);
        assert_eq!(dirs["wiki/a"], vec![("B".to_string(), "wiki/a/b/index.md".to_string())]);
        assert_eq!(dirs["wiki"], vec![("A".to_string(), "wiki/a/index.md".to_string())]);
    }
}
