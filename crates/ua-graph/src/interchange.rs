//! Knowledge-graph interchange: export and import (`docs/knowledge-graph.md`,
//! "Interchange", slice K9, task #3151).
//!
//! # Formats
//!
//! - **JSON-LD (`jsonld`)**: exports an organization's (or a single class
//!   subtree's) published ontology, visible entities, live aliases/keys,
//!   visible bitemporal facts (both world time and record time), and visible
//!   evidence references using W3C PROV-O terms. Importable into an empty or
//!   existing organization with zero duplicates.
//! - **Apache Ossie `0.1.1` (`ossie_json`, `ossie_yaml`)**: exports the
//!   published ontology behind a versioned adapter (`ossie/0.1.1`) mapping
//!   classes to datasets (`EntityType`), literal predicates to fields with
//!   Ossie datatypes, and entity predicates to relationships, carrying
//!   UA-specific metadata in `custom_extensions`.
//! - **Turtle (`turtle`)**: specialist export-only RDF Turtle serialization.
//! - **JSONL (`jsonl`, import-only)**: newline-delimited JSON objects with
//!   `"type": "class" | "predicate" | "entity" | "alias" | "fact"` for
//!   migrating from external knowledge bases.
//!
//! # Governance and safety
//!
//! - Every export runs through the caller's [`VisibilityScope`]: private
//!   entities/episodes of other owners and facts whose endpoints or live
//!   sources are hidden never appear in exported output.
//! - Every import is bounded by [`MAX_IMPORT_BYTES`] and [`MAX_IMPORT_RECORDS`],
//!   stamps `source_kind = 'import'`, accepts historical `valid_from <= now`,
//!   and supports dry-run execution (the tool default) via [`WriteTx::savepoint`]
//!   rollback so dry-run reports match live execution with zero committed
//!   writes or ledger events.
//! - Custom ontology definitions in an import are proposed as drafts unless the
//!   caller both requests `publish_ontology = true` and holds operator
//!   authority (`can_publish_ontology = true`).
//! - Live imports append one [`EVENT_KG_IMPORTED`] event on the organization's
//!   ledger partition following `ORG-EVENT-DEFAULT`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Map, Value, json};
use ua_core::{DEFAULT_ORG, UaError, UaResult};
use ua_store::WriteTx;
use ua_store::graph::{GraphRead, GraphRepo, NewGraphNode, VisibilityScope};
use ua_store::kg;
use ulid::Ulid;

use crate::entity::{self, EntityInput, EntityView, EntityWriter, ResolveRequest};
use crate::facts::{self, AssertFactRequest, FactView, FactWriter, SourceInput};
use crate::okf::{self, OKF_ADAPTER_VERSION, OkfAdapterV03, OkfBundleSupplement};
use crate::ontology::{
    self, Cardinality, ClassDraft, ClassView, DefinitionKind, Lifecycle, ListFilter, PredicateDraft,
    PredicateView, Writer as OntologyWriter,
};
use crate::types::{AssertedByKind, OwnerType, PrincipalId, SourceKind, Visibility, normalize_timestamp};

/// Ledger channel for a committed knowledge-graph import.
pub const EVENT_KG_IMPORTED: &str = "agent.kg.imported";

/// Format tag stamped on exported JSON-LD documents.
pub const JSONLD_FORMAT_VERSION: &str = "ua.kg.jsonld.v1";

/// Versioned Apache Ossie adapter identifier.
pub const OSSIE_ADAPTER_VERSION: &str = "ossie/0.1.1";

/// Target Apache Ossie core specification version.
pub const OSSIE_SPEC_VERSION: &str = "0.1.1";

/// Default maximum entities included in a single export.
pub const DEFAULT_EXPORT_ENTITIES: usize = 1_000;
/// Hard ceiling on entities included in a single export.
pub const MAX_EXPORT_ENTITIES: usize = 5_000;
/// Default maximum facts (edges + literals) included in a single export.
pub const DEFAULT_EXPORT_FACTS: usize = 2_000;
/// Hard ceiling on facts (edges + literals) included in a single export.
pub const MAX_EXPORT_FACTS: usize = 10_000;

/// Maximum UTF-8 payload size accepted by [`import_graph`] (2 MiB).
pub const MAX_IMPORT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of records accepted in one [`import_graph`] call.
pub const MAX_IMPORT_RECORDS: usize = 2_000;
/// Maximum new episode nodes inserted across one [`import_graph`] call so a
/// single batch cannot hold the write lock for tens of thousands of episode
/// writes (worst-case `MAX_IMPORT_RECORDS * MAX_SOURCES`).
pub const MAX_IMPORT_EPISODE_INSERTS: usize = 2_000;

/// Supported export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    JsonLd,
    OssieJson,
    OssieYaml,
    Turtle,
    Okf,
}

impl ExportFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JsonLd => "jsonld",
            Self::OssieJson => "ossie_json",
            Self::OssieYaml => "ossie_yaml",
            Self::Turtle => "turtle",
            Self::Okf => "okf",
        }
    }

    pub const fn content_type(self) -> &'static str {
        match self {
            Self::JsonLd => "application/ld+json",
            Self::OssieJson => "application/json",
            Self::OssieYaml => "application/yaml",
            Self::Turtle => "text/turtle",
            Self::Okf => "application/json",
        }
    }

    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "jsonld" | "json-ld" => Ok(Self::JsonLd),
            "ossie_json" | "ossie-json" => Ok(Self::OssieJson),
            "ossie_yaml" | "ossie-yaml" | "ossie" => Ok(Self::OssieYaml),
            "turtle" | "ttl" => Ok(Self::Turtle),
            "okf" | "okf-0.3" | "okf_0_3" => Ok(Self::Okf),
            other => Err(UaError::invalid(format!(
                "format must be one of jsonld, ossie_json, ossie_yaml, turtle, okf; got {other:?}"
            ))),
        }
    }
}

/// Supported import formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFormat {
    JsonLd,
    Jsonl,
    Okf,
}

impl ImportFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JsonLd => "jsonld",
            Self::Jsonl => "jsonl",
            Self::Okf => "okf",
        }
    }

    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "jsonld" | "json-ld" => Ok(Self::JsonLd),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            "okf" | "okf-0.3" | "okf_0_3" => Ok(Self::Okf),
            other => Err(UaError::invalid(format!(
                "import format must be one of jsonld, jsonl, okf; got {other:?}"
            ))),
        }
    }
}

/// Request for [`export_graph`].
#[derive(Debug, Clone)]
pub struct ExportRequest {
    pub org_id: String,
    pub format: ExportFormat,
    /// Optional published class name; scopes export to this class and its
    /// subclasses (and facts whose endpoints lie in that set).
    pub class: Option<String>,
    /// Include proposed facts in addition to active ones (default `false`).
    pub include_proposed: bool,
    /// Optional record-time view (RFC 3339).
    pub as_of: Option<String>,
    /// Optional world-time view (RFC 3339).
    pub world_at: Option<String>,
    pub scope: VisibilityScope,
    pub max_entities: Option<usize>,
    pub max_facts: Option<usize>,
    /// Optional OKF v0.3 supplement (canonical visible memory notes, Wiki
    /// pages, typed edges, and ledger change log entries) assembled by
    /// `ua-tools` when `format == ExportFormat::Okf`.
    pub okf_supplement: Option<OkfBundleSupplement>,
}

/// Counts of exported items.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ExportCounts {
    pub classes: usize,
    pub predicates: usize,
    pub entities: usize,
    pub facts: usize,
}

/// Result returned by [`export_graph`].
#[derive(Debug, Clone, Serialize)]
pub struct ExportResult {
    pub format: String,
    pub content_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub counts: ExportCounts,
    pub truncated: bool,
}

/// Raw import payload supplied to [`import_graph`].
#[derive(Debug, Clone)]
pub enum ImportPayload {
    Json(Value),
    Text(String),
}

/// Request for [`import_graph`].
#[derive(Debug, Clone)]
pub struct ImportRequest {
    pub org_id: String,
    pub format: ImportFormat,
    pub payload: ImportPayload,
    /// When `true`, validate and simulate everything inside a rolled-back
    /// savepoint without committing any writes or ledger events.
    pub dry_run: bool,
    /// When `true` (and `can_publish_ontology` is `true`), publish custom
    /// ontology definitions included in the import before importing entities
    /// and facts.
    pub publish_ontology: bool,
    /// Optional human-readable batch reference recorded on `source_ref`
    /// (defaults to `"kg_import"`).
    pub source_ref: Option<String>,
    /// Default visibility for imported entities when a record omits it.
    pub default_visibility: Visibility,
    pub owner_type: Option<OwnerType>,
    pub owner_id: Option<String>,
    pub writer_principal: PrincipalId,
    pub writer_kind: AssertedByKind,
    pub scope: VisibilityScope,
    /// Caller holds fact-review authority (operator or org owner/admin).
    pub curator: bool,
    /// Caller holds ontology-publish authority (operator or org owner).
    pub can_publish_ontology: bool,
    /// Per-organization graph node quota (`0` disables it).
    pub max_nodes_per_org: u64,
}

/// Structured counts for created or merged items during an import (reusable by
/// sibling interchange slices such as K10 OKF bundles).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ImportCounts {
    pub classes: usize,
    pub predicates: usize,
    pub entities: usize,
    pub aliases: usize,
    pub facts: usize,
    pub total: usize,
}

impl ImportCounts {
    fn bump_total(&mut self) {
        self.total = self.classes + self.predicates + self.entities + self.aliases + self.facts;
    }
}

/// One record dropped during [`import_graph`], with its 0-based position and
/// machine-readable reason code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DroppedRecord {
    pub index: usize,
    pub record_type: String,
    pub reason: String,
    pub detail: String,
}

/// Structured dry-run or live report returned by [`import_graph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportReport {
    pub dry_run: bool,
    pub format: String,
    pub created: ImportCounts,
    pub merged: ImportCounts,
    pub dropped: Vec<DroppedRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Export snapshot (shared across JSON-LD, Ossie, Turtle)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct ExportedEvidence {
    pub(crate) episode: String,
    pub(crate) extractor: String,
    pub(crate) extractor_version: String,
    pub(crate) confidence: f64,
    pub(crate) span: Value,
}

#[derive(Debug, Clone)]
pub(crate) struct ExportedEntity {
    pub(crate) id: String,
    pub(crate) external_id: String,
    pub(crate) class: String,
    pub(crate) label: String,
    pub(crate) aliases: Vec<String>,
    pub(crate) keys: Vec<String>,
    pub(crate) visibility: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ExportedFact {
    pub(crate) id: String,
    pub(crate) kind: String,
    pub(crate) subject_external_id: String,
    pub(crate) subject_label: String,
    pub(crate) predicate: String,
    pub(crate) object_external_id: Option<String>,
    pub(crate) object_label: Option<String>,
    pub(crate) value: Option<Value>,
    pub(crate) state: String,
    pub(crate) world_from: Option<String>,
    pub(crate) world_to: Option<String>,
    pub(crate) valid_from: String,
    pub(crate) valid_to: Option<String>,
    pub(crate) confidence: f64,
    pub(crate) asserted_by: String,
    pub(crate) asserted_by_kind: String,
    pub(crate) evidence: Vec<ExportedEvidence>,
}

pub(crate) struct ExportSnapshot {
    pub(crate) classes: Vec<ClassView>,
    pub(crate) predicates: Vec<PredicateView>,
    pub(crate) entities: Vec<ExportedEntity>,
    pub(crate) facts: Vec<ExportedFact>,
    pub(crate) truncated: bool,
}

fn parse_opt_ts(raw: Option<&str>, field: &str) -> UaResult<Option<String>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => Ok(Some(normalize_timestamp(s, field)?)),
    }
}

fn collect_snapshot(conn: &Connection, req: &ExportRequest, ontology_only: bool) -> UaResult<ExportSnapshot> {
    let org_id = req.org_id.as_str();
    let as_of = parse_opt_ts(req.as_of.as_deref(), "as_of")?;
    let world_at = parse_opt_ts(req.world_at.as_deref(), "world_at")?;

    let listing = ontology::list(
        conn,
        org_id,
        &ListFilter {
            name: None,
            include_classes: true,
            include_predicates: true,
            include_drafts: false,
            include_retired: false,
        },
    )?;

    let class_filter: Option<HashSet<String>> = match req.class.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(root) => {
            let published = ontology::published_class(conn, org_id, root)?;
            let mut matching = HashSet::new();
            for c in &listing.classes {
                if ontology::is_subclass_of(conn, org_id, &c.name, &published.name)? {
                    matching.insert(c.name.clone());
                }
            }
            Some(matching)
        }
    };

    // For a class-filtered export, keep the filtered subtree plus its ancestor
    // chain so exported ontology definitions remain self-contained on import.
    let mut classes: Vec<ClassView> = match &class_filter {
        None => listing.classes.clone(),
        Some(matching) => {
            let mut needed: HashSet<String> = matching.clone();
            for name in matching {
                for anc in ontology::ancestry(conn, org_id, name)? {
                    needed.insert(anc);
                }
            }
            listing.classes.iter().filter(|c| needed.contains(&c.name)).cloned().collect()
        }
    };
    classes.sort_by(|a, b| (b.source == "core").cmp(&(a.source == "core")).then_with(|| a.name.cmp(&b.name)));

    let mut predicates: Vec<PredicateView> = match &class_filter {
        None => listing.predicates.clone(),
        Some(matching) => {
            let mut kept = Vec::new();
            for p in &listing.predicates {
                let domain_hit = matching.contains(&p.domain)
                    || matching
                        .iter()
                        .any(|c| ontology::is_subclass_of(conn, org_id, c, &p.domain).unwrap_or(false));
                let range_hit = p.range_class.as_deref().is_some_and(|rc| {
                    matching.contains(rc)
                        || matching
                            .iter()
                            .any(|c| ontology::is_subclass_of(conn, org_id, c, rc).unwrap_or(false))
                });
                if domain_hit || range_hit {
                    kept.push(p.clone());
                }
            }
            kept
        }
    };
    predicates
        .sort_by(|a, b| (b.source == "core").cmp(&(a.source == "core")).then_with(|| a.name.cmp(&b.name)));

    if ontology_only {
        return Ok(ExportSnapshot {
            classes,
            predicates,
            entities: Vec::new(),
            facts: Vec::new(),
            truncated: false,
        });
    }

    let max_entities = req.max_entities.unwrap_or(DEFAULT_EXPORT_ENTITIES).clamp(1, MAX_EXPORT_ENTITIES);
    let max_facts = req.max_facts.unwrap_or(DEFAULT_EXPORT_FACTS).clamp(1, MAX_EXPORT_FACTS);

    let mut truncated = false;
    let raw_entities = kg::list_visible_entities(conn, org_id, &req.scope, MAX_EXPORT_ENTITIES + 1)?;
    if raw_entities.len() > MAX_EXPORT_ENTITIES {
        truncated = true;
    }

    let mut entities = Vec::new();
    for row in raw_entities {
        if let Some(allowed) = &class_filter
            && !allowed.contains(&row.class_id)
        {
            continue;
        }
        if entities.len() >= max_entities {
            truncated = true;
            break;
        }
        let view: EntityView = entity::view_row(conn, &row)?;
        let label = view.label.unwrap_or_else(|| view.external_id.clone());
        let mut aliases: Vec<String> = view.aliases.into_iter().map(|a| a.name).collect();
        aliases.sort();
        let mut keys: Vec<String> = view.keys.into_iter().map(|k| k.name).collect();
        keys.sort();
        entities.push(ExportedEntity {
            id: view.id,
            external_id: view.external_id,
            class: view.class,
            label,
            aliases,
            keys,
            visibility: view.visibility,
        });
    }
    entities.sort_by(|a, b| {
        a.class
            .cmp(&b.class)
            .then_with(|| a.label.cmp(&b.label))
            .then_with(|| a.external_id.cmp(&b.external_id))
    });

    let entity_index: HashMap<String, (&str, &str)> =
        entities.iter().map(|e| (e.id.clone(), (e.external_id.as_str(), e.label.as_str()))).collect();

    let mut facts_out = Vec::new();
    let scoped_entities = class_filter.is_some() || truncated;
    let entity_ids: Vec<&str> = entities.iter().map(|e| e.id.as_str()).collect();
    let edge_fetch_cap = max_facts.saturating_add(1).min(MAX_EXPORT_FACTS + 1);

    let edge_rows = if entities.is_empty() {
        Vec::new()
    } else if scoped_entities {
        kg::list_fact_edges_for_entities(
            conn,
            org_id,
            &entity_ids,
            as_of.as_deref(),
            world_at.as_deref(),
            req.include_proposed,
            &req.scope,
            edge_fetch_cap,
        )?
    } else {
        kg::list_fact_edges(
            conn,
            org_id,
            None,
            None,
            None,
            as_of.as_deref(),
            world_at.as_deref(),
            req.include_proposed,
            &req.scope,
            edge_fetch_cap,
        )?
    };
    let mut facts_truncated = false;
    for row in edge_rows {
        let Some(&(sub_ext, sub_label)) = entity_index.get(&row.src_id) else { continue };
        let Some(&(obj_ext, obj_label)) = entity_index.get(&row.dst_id) else { continue };
        let Some(view) = facts::visible_edge_fact(conn, org_id, &row, as_of.as_deref(), &req.scope)? else {
            continue;
        };
        if facts_out.len() >= max_facts {
            facts_truncated = true;
            truncated = true;
            break;
        }
        let evidence = export_evidence(conn, org_id, &view, &req.scope)?;
        facts_out.push(ExportedFact {
            id: view.id,
            kind: view.kind,
            subject_external_id: sub_ext.to_string(),
            subject_label: sub_label.to_string(),
            predicate: view.predicate,
            object_external_id: Some(obj_ext.to_string()),
            object_label: Some(obj_label.to_string()),
            value: None,
            state: view.state,
            world_from: view.world_from,
            world_to: view.world_to,
            valid_from: view.valid_from,
            valid_to: view.valid_to,
            confidence: view.confidence,
            asserted_by: view.asserted_by,
            asserted_by_kind: view.asserted_by_kind,
            evidence,
        });
    }

    let lit_fetch_cap = if facts_truncated || entities.is_empty() {
        0
    } else {
        max_facts.saturating_sub(facts_out.len()).saturating_add(1).min(MAX_EXPORT_FACTS + 1)
    };
    let literal_rows = if lit_fetch_cap == 0 {
        Vec::new()
    } else if scoped_entities {
        kg::list_literals_for_entities(
            conn,
            org_id,
            &entity_ids,
            as_of.as_deref(),
            world_at.as_deref(),
            req.include_proposed,
            &req.scope,
            lit_fetch_cap,
        )?
    } else {
        kg::list_literals(
            conn,
            org_id,
            None,
            None,
            None,
            as_of.as_deref(),
            world_at.as_deref(),
            req.include_proposed,
            &req.scope,
            lit_fetch_cap,
        )?
    };
    for row in literal_rows {
        let Some(&(sub_ext, sub_label)) = entity_index.get(&row.node_id) else { continue };
        let Some(view) = facts::visible_literal_fact(conn, org_id, &row, as_of.as_deref(), &req.scope)?
        else {
            continue;
        };
        if facts_out.len() >= max_facts {
            truncated = true;
            break;
        }
        let evidence = export_evidence(conn, org_id, &view, &req.scope)?;
        facts_out.push(ExportedFact {
            id: view.id,
            kind: view.kind,
            subject_external_id: sub_ext.to_string(),
            subject_label: sub_label.to_string(),
            predicate: view.predicate,
            object_external_id: None,
            object_label: None,
            value: view.value,
            state: view.state,
            world_from: view.world_from,
            world_to: view.world_to,
            valid_from: view.valid_from,
            valid_to: view.valid_to,
            confidence: view.confidence,
            asserted_by: view.asserted_by,
            asserted_by_kind: view.asserted_by_kind,
            evidence,
        });
    }

    facts_out.sort_by(|a, b| {
        a.predicate
            .cmp(&b.predicate)
            .then_with(|| a.subject_label.cmp(&b.subject_label))
            .then_with(|| a.object_label.cmp(&b.object_label))
            .then_with(|| {
                let va = a.value.as_ref().map(Value::to_string).unwrap_or_default();
                let vb = b.value.as_ref().map(Value::to_string).unwrap_or_default();
                va.cmp(&vb)
            })
            .then_with(|| a.world_from.cmp(&b.world_from))
            .then_with(|| a.valid_from.cmp(&b.valid_from))
    });

    Ok(ExportSnapshot { classes, predicates, entities, facts: facts_out, truncated })
}

fn export_evidence(
    conn: &Connection,
    org_id: &str,
    view: &FactView,
    scope: &VisibilityScope,
) -> UaResult<Vec<ExportedEvidence>> {
    let mut out = Vec::new();
    for s in &view.sources {
        if s.closed_at.is_some() {
            continue;
        }
        let Some(ep_ext) = kg::episode_external_id(conn, org_id, &s.episode_id, scope)? else {
            continue;
        };
        out.push(ExportedEvidence {
            episode: ep_ext,
            extractor: s.extractor.clone(),
            extractor_version: s.extractor_version.clone(),
            confidence: s.confidence,
            span: s.span.clone(),
        });
    }
    out.sort_by(|a, b| {
        a.episode
            .cmp(&b.episode)
            .then_with(|| a.extractor.cmp(&b.extractor))
            .then_with(|| a.extractor_version.cmp(&b.extractor_version))
    });
    Ok(out)
}

/// Export the caller's visible knowledge graph (or published vocabulary) in the
/// requested interchange format.
pub fn export_graph(conn: &Connection, req: ExportRequest) -> UaResult<ExportResult> {
    let ontology_only = matches!(req.format, ExportFormat::OssieJson | ExportFormat::OssieYaml);
    let snap = collect_snapshot(conn, &req, ontology_only)?;
    let counts = ExportCounts {
        classes: snap.classes.len(),
        predicates: snap.predicates.len(),
        entities: snap.entities.len(),
        facts: snap.facts.len(),
    };
    match req.format {
        ExportFormat::JsonLd => Ok(ExportResult {
            format: req.format.as_str().to_string(),
            content_type: req.format.content_type().to_string(),
            adapter_version: None,
            document: Some(render_jsonld(&snap)),
            text: None,
            counts,
            truncated: snap.truncated,
        }),
        ExportFormat::OssieJson => Ok(ExportResult {
            format: req.format.as_str().to_string(),
            content_type: req.format.content_type().to_string(),
            adapter_version: Some(OSSIE_ADAPTER_VERSION.to_string()),
            document: Some(OssieAdapterV011::render(&snap)),
            text: None,
            counts,
            truncated: snap.truncated,
        }),
        ExportFormat::OssieYaml => {
            let doc = OssieAdapterV011::render(&snap);
            let yaml = render_yaml(&doc);
            Ok(ExportResult {
                format: req.format.as_str().to_string(),
                content_type: req.format.content_type().to_string(),
                adapter_version: Some(OSSIE_ADAPTER_VERSION.to_string()),
                document: None,
                text: Some(yaml),
                counts,
                truncated: snap.truncated,
            })
        }
        ExportFormat::Turtle => Ok(ExportResult {
            format: req.format.as_str().to_string(),
            content_type: req.format.content_type().to_string(),
            adapter_version: None,
            document: None,
            text: Some(render_turtle(&snap)),
            counts,
            truncated: snap.truncated,
        }),
        ExportFormat::Okf => {
            let sup_truncated = req.okf_supplement.as_ref().is_some_and(|s| s.truncation.any());
            Ok(ExportResult {
                format: req.format.as_str().to_string(),
                content_type: req.format.content_type().to_string(),
                adapter_version: Some(OKF_ADAPTER_VERSION.to_string()),
                document: Some(OkfAdapterV03::render(&snap, req.okf_supplement.as_ref())),
                text: None,
                counts,
                truncated: snap.truncated || sup_truncated,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// JSON-LD renderer (PROV-O + bitemporal)
// ---------------------------------------------------------------------------

fn jsonld_context() -> Value {
    json!({
        "ua": "https://unified-agent.dev/ns/kg#",
        "prov": "http://www.w3.org/ns/prov#",
        "rdfs": "http://www.w3.org/2000/01/rdf-schema#",
        "xsd": "http://www.w3.org/2001/XMLSchema#",
        "Class": "ua:Class",
        "Predicate": "ua:Predicate",
        "Entity": "ua:Entity",
        "Fact": "ua:Fact",
        "name": "ua:name",
        "label": "rdfs:label",
        "description": "rdfs:comment",
        "parent": "rdfs:subClassOf",
        "class": "ua:class",
        "aliases": "ua:aliases",
        "keys": "ua:keys",
        "visibility": "ua:visibility",
        "externalId": "ua:externalId",
        "domain": "ua:domain",
        "rangeClass": "ua:rangeClass",
        "rangeDatatype": "ua:rangeDatatype",
        "inverseName": "ua:inverseName",
        "cardinality": "ua:cardinality",
        "temporal": "ua:temporal",
        "symmetric": "ua:symmetric",
        "lifecycle": "ua:lifecycle",
        "core": "ua:core",
        "subject": "ua:subject",
        "predicate": "ua:predicate",
        "object": "ua:object",
        "value": "ua:value",
        "factKind": "ua:factKind",
        "state": "ua:state",
        "confidence": "ua:confidence",
        "worldFrom": { "@id": "ua:worldFrom", "@type": "xsd:dateTime" },
        "worldTo": { "@id": "ua:worldTo", "@type": "xsd:dateTime" },
        "validFrom": { "@id": "prov:generatedAtTime", "@type": "xsd:dateTime" },
        "validTo": { "@id": "prov:invalidatedAtTime", "@type": "xsd:dateTime" },
        "assertedBy": "prov:wasAttributedTo",
        "evidence": "prov:hadPrimarySource"
    })
}

fn render_jsonld(snap: &ExportSnapshot) -> Value {
    let mut graph = Vec::with_capacity(
        snap.classes.len() + snap.predicates.len() + snap.entities.len() + snap.facts.len(),
    );

    for c in &snap.classes {
        graph.push(json!({
            "@id": format!("urn:ua:class:{}", c.name),
            "@type": "Class",
            "name": c.name,
            "parent": c.parent,
            "description": c.description,
            "core": c.source == "core",
        }));
    }

    for p in &snap.predicates {
        let mut obj = Map::new();
        obj.insert("@id".into(), json!(format!("urn:ua:predicate:{}", p.name)));
        obj.insert("@type".into(), json!("Predicate"));
        obj.insert("name".into(), json!(p.name));
        if let Some(inv) = &p.inverse_name {
            obj.insert("inverseName".into(), json!(inv));
        }
        obj.insert("domain".into(), json!(p.domain));
        if let Some(rc) = &p.range_class {
            obj.insert("rangeClass".into(), json!(rc));
        }
        if let Some(rd) = &p.range_datatype {
            obj.insert("rangeDatatype".into(), json!(rd));
        }
        obj.insert("cardinality".into(), json!(p.cardinality));
        obj.insert("temporal".into(), json!(p.temporal));
        obj.insert("symmetric".into(), json!(p.symmetric));
        obj.insert("lifecycle".into(), json!(p.lifecycle));
        obj.insert("description".into(), json!(p.description));
        obj.insert("core".into(), json!(p.source == "core"));
        graph.push(Value::Object(obj));
    }

    for e in &snap.entities {
        graph.push(json!({
            "@id": format!("urn:ua:entity:{}", e.external_id),
            "@type": ["Entity", format!("ua:class/{}", e.class)],
            "externalId": e.external_id,
            "class": e.class,
            "label": e.label,
            "aliases": e.aliases,
            "keys": e.keys,
            "visibility": e.visibility,
        }));
    }

    for f in &snap.facts {
        let mut obj = Map::new();
        obj.insert("@id".into(), json!(format!("urn:ua:fact:{}", f.id)));
        obj.insert("@type".into(), json!("Fact"));
        obj.insert("factKind".into(), json!(f.kind));
        obj.insert("subject".into(), json!(format!("urn:ua:entity:{}", f.subject_external_id)));
        obj.insert("predicate".into(), json!(f.predicate));
        if let Some(o) = &f.object_external_id {
            obj.insert("object".into(), json!(format!("urn:ua:entity:{o}")));
        }
        if let Some(v) = &f.value {
            obj.insert("value".into(), v.clone());
        }
        obj.insert("state".into(), json!(f.state));
        obj.insert("confidence".into(), json!(f.confidence));
        if let Some(wf) = &f.world_from {
            obj.insert("worldFrom".into(), json!(wf));
        }
        if let Some(wt) = &f.world_to {
            obj.insert("worldTo".into(), json!(wt));
        }
        obj.insert("validFrom".into(), json!(f.valid_from));
        if let Some(vt) = &f.valid_to {
            obj.insert("validTo".into(), json!(vt));
        }
        obj.insert("assertedBy".into(), json!({ "kind": f.asserted_by_kind, "id": f.asserted_by }));
        if !f.evidence.is_empty() {
            let ev: Vec<Value> = f
                .evidence
                .iter()
                .map(|s| {
                    json!({
                        "episode": s.episode,
                        "extractor": s.extractor,
                        "extractorVersion": s.extractor_version,
                        "confidence": s.confidence,
                        "span": s.span,
                    })
                })
                .collect();
            obj.insert("evidence".into(), Value::Array(ev));
        }
        graph.push(Value::Object(obj));
    }

    json!({
        "@context": jsonld_context(),
        "format": JSONLD_FORMAT_VERSION,
        "@graph": graph,
    })
}

// ---------------------------------------------------------------------------
// Versioned Apache Ossie 0.1.1 vocabulary adapter
// ---------------------------------------------------------------------------

/// Versioned vocabulary adapter targeting Apache Ossie core release `0.1.1`
/// (with ontology concept/multiplicity metadata in `custom_extensions` so
/// upgrades to newer Ossie lines stay isolated behind one adapter).
struct OssieAdapterV011;

impl OssieAdapterV011 {
    fn map_datatype(ua_dt: &str) -> &'static str {
        match ua_dt {
            "string" | "url" => "String",
            "integer" => "Integer",
            "decimal" => "Decimal",
            "boolean" => "Boolean",
            "date" => "Date",
            "json" => "Any",
            _ => "String",
        }
    }

    fn map_multiplicity(cardinality: &str, symmetric: bool) -> &'static str {
        match (cardinality, symmetric) {
            ("one", true) => "OneToOne",
            ("one", false) => "ManyToOne",
            _ => "ManyToMany",
        }
    }

    fn render(snap: &ExportSnapshot) -> Value {
        let mut literals_by_domain: BTreeMap<&str, Vec<&PredicateView>> = BTreeMap::new();
        let mut rel_predicates: Vec<&PredicateView> = Vec::new();
        for p in &snap.predicates {
            if p.range_class.is_some() {
                rel_predicates.push(p);
            } else {
                literals_by_domain.entry(p.domain.as_str()).or_default().push(p);
            }
        }

        let mut datasets = Vec::with_capacity(snap.classes.len());
        for c in &snap.classes {
            let mut fields = vec![json!({
                "name": "id",
                "description": format!("Stable entity identifier for {}.", c.name),
                "expression": {
                    "dialects": [{ "dialect": "ANSI_SQL", "expression": "id" }]
                },
                "dimension": { "is_time": false },
                "custom_extensions": [{
                    "vendor_name": "UA_KG",
                    "data": json!({
                        "concept_type": "ValueType",
                        "datatype": "String",
                        "primary_key": true
                    }).to_string()
                }]
            })];

            if let Some(lits) = literals_by_domain.get(c.name.as_str()) {
                for p in lits {
                    let ua_dt = p.range_datatype.as_deref().unwrap_or("string");
                    let ossie_dt = Self::map_datatype(ua_dt);
                    fields.push(json!({
                        "name": p.name,
                        "description": p.description,
                        "expression": {
                            "dialects": [{ "dialect": "ANSI_SQL", "expression": p.name }]
                        },
                        "dimension": { "is_time": ua_dt == "date" },
                        "custom_extensions": [{
                            "vendor_name": "UA_KG",
                            "data": json!({
                                "concept_type": "ValueType",
                                "datatype": ossie_dt,
                                "ua_datatype": ua_dt,
                                "cardinality": p.cardinality,
                                "temporal": p.temporal,
                                "lifecycle": p.lifecycle,
                                "core": p.source == "core"
                            }).to_string()
                        }]
                    }));
                }
            }

            datasets.push(json!({
                "name": c.name,
                "source": format!("ua_kg.entities.{}", c.name),
                "primary_key": ["id"],
                "description": c.description,
                "fields": fields,
                "custom_extensions": [{
                    "vendor_name": "UA_KG",
                    "data": json!({
                        "concept_type": "EntityType",
                        "parent": c.parent,
                        "core": c.source == "core"
                    }).to_string()
                }]
            }));
        }

        let mut relationships = Vec::with_capacity(rel_predicates.len());
        for p in rel_predicates {
            let to_class = p.range_class.as_deref().unwrap_or(ontology::ROOT_CLASS);
            let mut ext = json!({
                "multiplicity": Self::map_multiplicity(&p.cardinality, p.symmetric),
                "cardinality": p.cardinality,
                "temporal": p.temporal,
                "symmetric": p.symmetric,
                "lifecycle": p.lifecycle,
                "description": p.description,
                "core": p.source == "core"
            });
            if let Some(inv) = &p.inverse_name {
                ext["inverse_name"] = json!(inv);
            }
            relationships.push(json!({
                "name": p.name,
                "from": p.domain,
                "to": to_class,
                "from_columns": ["id"],
                "to_columns": ["id"],
                "custom_extensions": [{
                    "vendor_name": "UA_KG",
                    "data": ext.to_string()
                }]
            }));
        }

        json!({
            "version": OSSIE_SPEC_VERSION,
            "adapter": OSSIE_ADAPTER_VERSION,
            "semantic_model": [{
                "name": "ua_kg_ontology",
                "description": "Published knowledge-graph vocabulary exported from unified-agent.",
                "datasets": datasets,
                "relationships": relationships
            }]
        })
    }
}

/// Deterministic, zero-dependency YAML 1.2 block renderer for `serde_json::Value`.
/// All strings are double-quoted with JSON-compatible escapes so the output is
/// guaranteed to round-trip losslessly through any YAML 1.2 parser.
pub(crate) fn render_yaml(v: &Value) -> String {
    let mut out = String::new();
    write_yaml_value(&mut out, v, 0);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn write_yaml_value(out: &mut String, v: &Value, indent: usize) {
    match v {
        Value::Null => out.push_str("null\n"),
        Value::Bool(b) => {
            let _ = writeln!(out, "{b}");
        }
        Value::Number(n) => {
            let _ = writeln!(out, "{n}");
        }
        Value::String(s) => {
            let _ = writeln!(out, "{}", serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into()));
        }
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]\n");
                return;
            }
            for item in items {
                write_indent(out, indent);
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        out.push_str("- ");
                        let mut iter = map.iter();
                        if let Some((k, val)) = iter.next() {
                            write_yaml_kv(out, k, val, indent + 2, false);
                        }
                        for (k, val) in iter {
                            write_yaml_kv(out, k, val, indent + 2, true);
                        }
                    }
                    Value::Array(sub) if !sub.is_empty() => {
                        out.push_str("-\n");
                        write_yaml_value(out, item, indent + 2);
                    }
                    _ => {
                        out.push_str("- ");
                        write_yaml_value(out, item, indent + 2);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}\n");
                return;
            }
            for (k, val) in map {
                write_yaml_kv(out, k, val, indent, true);
            }
        }
    }
}

fn write_yaml_kv(out: &mut String, key: &str, val: &Value, indent: usize, lead_indent: bool) {
    if lead_indent {
        write_indent(out, indent);
    }
    if is_plain_yaml_key(key) {
        out.push_str(key);
    } else {
        out.push_str(&serde_json::to_string(key).unwrap_or_else(|_| "\"\"".into()));
    }
    match val {
        Value::Object(m) if !m.is_empty() => {
            out.push_str(":\n");
            write_yaml_value(out, val, indent + 2);
        }
        Value::Array(a) if !a.is_empty() => {
            out.push_str(":\n");
            write_yaml_value(out, val, indent + 2);
        }
        _ => {
            out.push_str(": ");
            write_yaml_value(out, val, indent + 2);
        }
    }
}

fn is_plain_yaml_key(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !matches!(s, "true" | "false" | "null" | "yes" | "no" | "on" | "off")
}

fn write_indent(out: &mut String, n: usize) {
    for _ in 0..n {
        out.push(' ');
    }
}

// ---------------------------------------------------------------------------
// Turtle renderer (specialist export-only)
// ---------------------------------------------------------------------------

fn render_turtle(snap: &ExportSnapshot) -> String {
    let mut out = String::new();
    out.push_str("@prefix ua: <https://unified-agent.dev/ns/kg#> .\n");
    out.push_str("@prefix prov: <http://www.w3.org/ns/prov#> .\n");
    out.push_str("@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n");
    out.push_str("@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\n");

    for c in &snap.classes {
        let iri = turtle_urn("class", &c.name);
        let parent_iri = turtle_urn("class", &c.parent);
        let _ = writeln!(out, "{iri} a ua:Class, rdfs:Class ;");
        let _ = writeln!(out, "    rdfs:label {} ;", turtle_str(&c.name));
        let _ = writeln!(out, "    rdfs:subClassOf {parent_iri} ;");
        if !c.description.is_empty() {
            let _ = writeln!(out, "    rdfs:comment {} ;", turtle_str(&c.description));
        }
        let _ = writeln!(out, "    ua:core {} .\n", c.source == "core");
    }

    for p in &snap.predicates {
        let iri = turtle_urn("predicate", &p.name);
        let _ = writeln!(out, "{iri} a ua:Predicate ;");
        let _ = writeln!(out, "    rdfs:label {} ;", turtle_str(&p.name));
        let _ = writeln!(out, "    ua:domain {} ;", turtle_urn("class", &p.domain));
        if let Some(rc) = &p.range_class {
            let _ = writeln!(out, "    ua:rangeClass {} ;", turtle_urn("class", rc));
        }
        if let Some(rd) = &p.range_datatype {
            let _ = writeln!(out, "    ua:rangeDatatype {} ;", turtle_str(rd));
        }
        if let Some(inv) = &p.inverse_name {
            let _ = writeln!(out, "    ua:inverseName {} ;", turtle_str(inv));
        }
        let _ = writeln!(out, "    ua:cardinality {} ;", turtle_str(&p.cardinality));
        let _ = writeln!(out, "    ua:temporal {} ;", p.temporal);
        let _ = writeln!(out, "    ua:symmetric {} ;", p.symmetric);
        let _ = writeln!(out, "    ua:lifecycle {} ;", turtle_str(&p.lifecycle));
        if !p.description.is_empty() {
            let _ = writeln!(out, "    rdfs:comment {} ;", turtle_str(&p.description));
        }
        let _ = writeln!(out, "    ua:core {} .\n", p.source == "core");
    }

    for e in &snap.entities {
        let iri = turtle_urn("entity", &e.external_id);
        let _ = writeln!(out, "{iri} a ua:Entity, {} ;", turtle_urn("class", &e.class));
        let _ = writeln!(out, "    ua:externalId {} ;", turtle_str(&e.external_id));
        let _ = writeln!(out, "    rdfs:label {} ;", turtle_str(&e.label));
        for a in &e.aliases {
            let _ = writeln!(out, "    ua:alias {} ;", turtle_str(a));
        }
        for k in &e.keys {
            let _ = writeln!(out, "    ua:key {} ;", turtle_str(k));
        }
        let _ = writeln!(out, "    ua:visibility {} .\n", turtle_str(&e.visibility));
    }

    for f in &snap.facts {
        let iri = turtle_urn("fact", &f.id);
        let _ = writeln!(out, "{iri} a ua:Fact ;");
        let _ = writeln!(out, "    ua:factKind {} ;", turtle_str(&f.kind));
        let _ = writeln!(out, "    ua:subject {} ;", turtle_urn("entity", &f.subject_external_id));
        let _ = writeln!(out, "    ua:predicate {} ;", turtle_urn("predicate", &f.predicate));
        if let Some(o) = &f.object_external_id {
            let _ = writeln!(out, "    ua:object {} ;", turtle_urn("entity", o));
        }
        if let Some(v) = &f.value {
            let _ = writeln!(out, "    ua:value {} ;", turtle_literal_value(v));
        }
        if let Some(wf) = &f.world_from {
            let _ = writeln!(out, "    ua:worldFrom {}^^xsd:dateTime ;", turtle_str(wf));
        }
        if let Some(wt) = &f.world_to {
            let _ = writeln!(out, "    ua:worldTo {}^^xsd:dateTime ;", turtle_str(wt));
        }
        let _ = writeln!(out, "    prov:generatedAtTime {}^^xsd:dateTime ;", turtle_str(&f.valid_from));
        if let Some(vt) = &f.valid_to {
            let _ = writeln!(out, "    prov:invalidatedAtTime {}^^xsd:dateTime ;", turtle_str(vt));
        }
        let _ = writeln!(out, "    ua:confidence {}^^xsd:decimal ;", turtle_str(&f.confidence.to_string()));
        for ev in &f.evidence {
            let _ = writeln!(out, "    prov:hadPrimarySource {} ;", turtle_str(&ev.episode));
        }
        let _ = writeln!(out, "    ua:state {} .\n", turtle_str(&f.state));
    }

    out
}

fn turtle_urn(kind: &str, raw: &str) -> String {
    let mut encoded = String::with_capacity(raw.len() + 16);
    encoded.push_str("<urn:ua:");
    encoded.push_str(kind);
    encoded.push(':');
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':') {
            encoded.push(b as char);
        } else {
            let _ = write!(encoded, "%{b:02X}");
        }
    }
    encoded.push('>');
    encoded
}

fn turtle_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn turtle_literal_value(v: &Value) -> String {
    match v {
        Value::String(s) => turtle_str(s),
        Value::Bool(b) => format!("\"{b}\"^^xsd:boolean"),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                format!("\"{n}\"^^xsd:integer")
            } else {
                format!("\"{n}\"^^xsd:decimal")
            }
        }
        other => format!("{}^^ua:json", turtle_str(&other.to_string())),
    }
}

// ---------------------------------------------------------------------------
// Import parser + executor
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct ParsedClass {
    pub(crate) index: usize,
    pub(crate) name: String,
    pub(crate) parent: String,
    pub(crate) description: String,
    pub(crate) core: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedPredicate {
    pub(crate) index: usize,
    pub(crate) name: String,
    pub(crate) inverse_name: Option<String>,
    pub(crate) domain: String,
    pub(crate) range_class: Option<String>,
    pub(crate) range_datatype: Option<String>,
    pub(crate) cardinality: String,
    pub(crate) temporal: bool,
    pub(crate) symmetric: bool,
    pub(crate) lifecycle: String,
    pub(crate) description: String,
    pub(crate) core: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedEntity {
    pub(crate) index: usize,
    pub(crate) refs: Vec<String>,
    pub(crate) class: String,
    pub(crate) label: String,
    pub(crate) aliases: Vec<String>,
    pub(crate) keys: Vec<String>,
    pub(crate) visibility: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedAlias {
    pub(crate) index: usize,
    pub(crate) entity_ref: String,
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) lang: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedEvidence {
    pub(crate) episode: String,
    pub(crate) extractor: String,
    pub(crate) extractor_version: String,
    pub(crate) confidence: f64,
    pub(crate) span: Option<Value>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedFact {
    pub(crate) index: usize,
    pub(crate) subject: String,
    pub(crate) predicate: String,
    pub(crate) object: Option<String>,
    pub(crate) value: Option<Value>,
    pub(crate) world_from: Option<String>,
    pub(crate) world_to: Option<String>,
    pub(crate) valid_from: Option<String>,
    pub(crate) confidence: Option<f64>,
    pub(crate) evidence: Vec<ParsedEvidence>,
}

#[derive(Default)]
pub(crate) struct ParsedBatch {
    pub(crate) classes: Vec<ParsedClass>,
    pub(crate) predicates: Vec<ParsedPredicate>,
    pub(crate) entities: Vec<ParsedEntity>,
    pub(crate) aliases: Vec<ParsedAlias>,
    pub(crate) facts: Vec<ParsedFact>,
    pub(crate) dropped: Vec<DroppedRecord>,
    pub(crate) total_records: usize,
}

fn check_payload_size(payload: &ImportPayload) -> UaResult<usize> {
    let bytes = match payload {
        ImportPayload::Text(s) => s.len(),
        ImportPayload::Json(v) => v.to_string().len(),
    };
    if bytes > MAX_IMPORT_BYTES {
        return Err(UaError::invalid_code(
            "import_too_large",
            format!("import payload is {bytes} bytes, exceeding the {MAX_IMPORT_BYTES}-byte limit"),
        ));
    }
    Ok(bytes)
}

fn parse_batch(format: ImportFormat, payload: &ImportPayload) -> UaResult<ParsedBatch> {
    check_payload_size(payload)?;
    match format {
        ImportFormat::JsonLd => parse_jsonld_batch(payload),
        ImportFormat::Jsonl => parse_jsonl_batch(payload),
        ImportFormat::Okf => okf::parse_okf_batch(payload),
    }
}

fn parse_jsonld_batch(payload: &ImportPayload) -> UaResult<ParsedBatch> {
    let root: Value = match payload {
        ImportPayload::Json(v) => v.clone(),
        ImportPayload::Text(s) => serde_json::from_str(s)
            .map_err(|e| UaError::invalid_code("invalid_json", format!("JSON-LD parse failed: {e}")))?,
    };
    let graph = root
        .get("@graph")
        .and_then(Value::as_array)
        .ok_or_else(|| UaError::invalid("JSON-LD document must contain a `@graph` array"))?;
    if graph.len() > MAX_IMPORT_RECORDS {
        return Err(UaError::invalid_code(
            "import_too_many_records",
            format!(
                "import contains {} records, exceeding the {MAX_IMPORT_RECORDS}-record limit",
                graph.len()
            ),
        ));
    }
    let mut batch = ParsedBatch { total_records: graph.len(), ..Default::default() };
    for (idx, item) in graph.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            batch.dropped.push(DroppedRecord {
                index: idx,
                record_type: "unknown".into(),
                reason: "invalid_record".into(),
                detail: "@graph entry must be a JSON object".into(),
            });
            continue;
        };
        let kind = jsonld_record_kind(obj);
        parse_record_object(&mut batch, idx, kind.as_deref(), obj);
    }
    Ok(batch)
}

fn jsonld_record_kind(obj: &Map<String, Value>) -> Option<String> {
    if let Some(t) = obj.get("@type") {
        let types: Vec<&str> = match t {
            Value::String(s) => vec![s.as_str()],
            Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        for ty in types {
            match ty {
                "Class" | "ua:Class" => return Some("class".into()),
                "Predicate" | "ua:Predicate" => return Some("predicate".into()),
                "Entity" | "ua:Entity" => return Some("entity".into()),
                "Alias" | "ua:Alias" => return Some("alias".into()),
                "Fact" | "ua:Fact" => return Some("fact".into()),
                _ => {}
            }
        }
    }
    obj.get("type").and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase())
}

fn parse_jsonl_batch(payload: &ImportPayload) -> UaResult<ParsedBatch> {
    let text = match payload {
        ImportPayload::Text(s) => s.as_str(),
        ImportPayload::Json(Value::String(s)) => s.as_str(),
        ImportPayload::Json(_) => {
            return Err(UaError::invalid("jsonl import expects a newline-delimited string payload"));
        }
    };
    let mut batch = ParsedBatch::default();
    let mut idx = 0usize;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if idx >= MAX_IMPORT_RECORDS {
            return Err(UaError::invalid_code(
                "import_too_many_records",
                format!("import exceeds the {MAX_IMPORT_RECORDS}-record limit"),
            ));
        }
        match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(obj)) => {
                let kind = obj.get("type").and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase());
                parse_record_object(&mut batch, idx, kind.as_deref(), &obj);
            }
            Ok(_) => batch.dropped.push(DroppedRecord {
                index: idx,
                record_type: "unknown".into(),
                reason: "invalid_record".into(),
                detail: "JSONL line must be a JSON object".into(),
            }),
            Err(e) => batch.dropped.push(DroppedRecord {
                index: idx,
                record_type: "unknown".into(),
                reason: "invalid_json".into(),
                detail: e.to_string(),
            }),
        }
        idx += 1;
    }
    batch.total_records = idx;
    Ok(batch)
}

fn str_field<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| obj.get(*k).and_then(Value::as_str)).map(str::trim).filter(|s| !s.is_empty())
}

fn str_vec_field(obj: &Map<String, Value>, key: &str) -> Result<Vec<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(format!("{key} entries must be strings"));
                };
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(format!("{key} must be an array of strings")),
    }
}

fn parse_record_object(batch: &mut ParsedBatch, index: usize, kind: Option<&str>, obj: &Map<String, Value>) {
    match kind {
        Some("class") => {
            let Some(name) = str_field(obj, &["name"]) else {
                batch.dropped.push(DroppedRecord {
                    index,
                    record_type: "class".into(),
                    reason: "missing_field".into(),
                    detail: "class record requires `name`".into(),
                });
                return;
            };
            let parent =
                str_field(obj, &["parent", "subClassOf"]).unwrap_or(ontology::ROOT_CLASS).to_string();
            let description = str_field(obj, &["description", "comment"]).unwrap_or("").to_string();
            let core = obj.get("core").and_then(Value::as_bool).unwrap_or(false);
            batch.classes.push(ParsedClass { index, name: name.to_string(), parent, description, core });
        }
        Some("predicate") => {
            let Some(name) = str_field(obj, &["name"]) else {
                batch.dropped.push(DroppedRecord {
                    index,
                    record_type: "predicate".into(),
                    reason: "missing_field".into(),
                    detail: "predicate record requires `name`".into(),
                });
                return;
            };
            let Some(domain) = str_field(obj, &["domain"]) else {
                batch.dropped.push(DroppedRecord {
                    index,
                    record_type: "predicate".into(),
                    reason: "missing_field".into(),
                    detail: "predicate record requires `domain`".into(),
                });
                return;
            };
            let cardinality = str_field(obj, &["cardinality"]).unwrap_or("many").to_string();
            batch.predicates.push(ParsedPredicate {
                index,
                name: name.to_string(),
                inverse_name: str_field(obj, &["inverse_name", "inverseName"]).map(str::to_string),
                domain: domain.to_string(),
                range_class: str_field(obj, &["range_class", "rangeClass"]).map(str::to_string),
                range_datatype: str_field(obj, &["range_datatype", "rangeDatatype"]).map(str::to_string),
                cardinality,
                temporal: obj.get("temporal").and_then(Value::as_bool).unwrap_or(true),
                symmetric: obj.get("symmetric").and_then(Value::as_bool).unwrap_or(false),
                lifecycle: str_field(obj, &["lifecycle"]).unwrap_or("topical").to_string(),
                description: str_field(obj, &["description", "comment"]).unwrap_or("").to_string(),
                core: obj.get("core").and_then(Value::as_bool).unwrap_or(false),
            });
        }
        Some("entity") => {
            let Some(class) = str_field(obj, &["class"]) else {
                batch.dropped.push(DroppedRecord {
                    index,
                    record_type: "entity".into(),
                    reason: "missing_field".into(),
                    detail: "entity record requires `class`".into(),
                });
                return;
            };
            let Some(label) = str_field(obj, &["label", "name"]) else {
                batch.dropped.push(DroppedRecord {
                    index,
                    record_type: "entity".into(),
                    reason: "missing_field".into(),
                    detail: "entity record requires `label`".into(),
                });
                return;
            };
            let aliases = match str_vec_field(obj, "aliases") {
                Ok(v) => v,
                Err(detail) => {
                    batch.dropped.push(DroppedRecord {
                        index,
                        record_type: "entity".into(),
                        reason: "invalid_field".into(),
                        detail,
                    });
                    return;
                }
            };
            let keys = match str_vec_field(obj, "keys") {
                Ok(v) => v,
                Err(detail) => {
                    batch.dropped.push(DroppedRecord {
                        index,
                        record_type: "entity".into(),
                        reason: "invalid_field".into(),
                        detail,
                    });
                    return;
                }
            };
            let mut refs = Vec::new();
            for k in ["@id", "externalId", "external_id", "id", "ref"] {
                if let Some(r) = str_field(obj, &[k]) {
                    refs.push(r.to_string());
                    if let Some(stripped) = r.strip_prefix("urn:ua:entity:") {
                        refs.push(stripped.to_string());
                    }
                }
            }
            batch.entities.push(ParsedEntity {
                index,
                refs,
                class: class.to_string(),
                label: label.to_string(),
                aliases,
                keys,
                visibility: str_field(obj, &["visibility"]).map(str::to_string),
            });
        }
        Some("alias") => {
            let Some(entity_ref) = str_field(obj, &["entity", "entity_id", "subject", "ref"]) else {
                batch.dropped.push(DroppedRecord {
                    index,
                    record_type: "alias".into(),
                    reason: "missing_field".into(),
                    detail: "alias record requires `entity`".into(),
                });
                return;
            };
            let Some(name) = str_field(obj, &["name", "alias", "value"]) else {
                batch.dropped.push(DroppedRecord {
                    index,
                    record_type: "alias".into(),
                    reason: "missing_field".into(),
                    detail: "alias record requires `name` or `alias`".into(),
                });
                return;
            };
            let kind = str_field(obj, &["kind"]).unwrap_or("alias").to_string();
            let lang = str_field(obj, &["lang"]).map(str::to_string);
            batch.aliases.push(ParsedAlias {
                index,
                entity_ref: entity_ref.to_string(),
                name: name.to_string(),
                kind,
                lang,
            });
        }
        Some("fact") => {
            if has_non_null_valid_to(obj) {
                batch.dropped.push(DroppedRecord {
                    index,
                    record_type: "fact".into(),
                    reason: "closed_fact_not_importable".into(),
                    detail: "fact carries a non-null validTo (closed/invalidated record-time facts cannot be imported as live)".into(),
                });
                return;
            }
            let Some(subject) = str_field(obj, &["subject", "subject_id"]) else {
                batch.dropped.push(DroppedRecord {
                    index,
                    record_type: "fact".into(),
                    reason: "missing_field".into(),
                    detail: "fact record requires `subject`".into(),
                });
                return;
            };
            let Some(predicate) = str_field(obj, &["predicate"]) else {
                batch.dropped.push(DroppedRecord {
                    index,
                    record_type: "fact".into(),
                    reason: "missing_field".into(),
                    detail: "fact record requires `predicate`".into(),
                });
                return;
            };
            let object = str_field(obj, &["object", "object_id"]).map(str::to_string);
            let value = obj.get("value").or_else(|| obj.get("literal")).cloned().filter(|v| !v.is_null());
            let confidence = match obj.get("confidence") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => match n.as_f64() {
                    Some(f) => Some(f),
                    None => {
                        batch.dropped.push(DroppedRecord {
                            index,
                            record_type: "fact".into(),
                            reason: "invalid_field".into(),
                            detail: "confidence must be a finite number".into(),
                        });
                        return;
                    }
                },
                Some(_) => {
                    batch.dropped.push(DroppedRecord {
                        index,
                        record_type: "fact".into(),
                        reason: "invalid_field".into(),
                        detail: "confidence must be a number".into(),
                    });
                    return;
                }
            };
            let evidence = match parse_evidence_array(obj) {
                Ok(ev) => ev,
                Err(detail) => {
                    batch.dropped.push(DroppedRecord {
                        index,
                        record_type: "fact".into(),
                        reason: "invalid_evidence".into(),
                        detail,
                    });
                    return;
                }
            };
            batch.facts.push(ParsedFact {
                index,
                subject: subject.to_string(),
                predicate: predicate.to_string(),
                object,
                value,
                world_from: str_field(obj, &["worldFrom", "world_from"]).map(str::to_string),
                world_to: str_field(obj, &["worldTo", "world_to"]).map(str::to_string),
                valid_from: str_field(obj, &["validFrom", "valid_from"]).map(str::to_string),
                confidence,
                evidence,
            });
        }
        other => {
            batch.dropped.push(DroppedRecord {
                index,
                record_type: other.unwrap_or("unknown").to_string(),
                reason: "unknown_record_type".into(),
                detail: format!(
                    "unsupported record type {other:?}; expected class, predicate, entity, alias, or fact"
                ),
            });
        }
    }
}

fn parse_evidence_array(obj: &Map<String, Value>) -> Result<Vec<ParsedEvidence>, String> {
    let Some(raw) = obj.get("evidence").or_else(|| obj.get("sources")) else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = raw.as_array() else {
        return Err("evidence must be an array".into());
    };
    if arr.len() > facts::MAX_SOURCES {
        return Err(format!("at most {} evidence entries per fact", facts::MAX_SOURCES));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(m) = item.as_object() else {
            return Err("each evidence entry must be a JSON object".into());
        };
        let Some(episode) = str_field(m, &["episode", "episode_id"]) else {
            return Err("evidence entry requires `episode` or `episode_id`".into());
        };
        let extractor = str_field(m, &["extractor"]).unwrap_or("import").to_string();
        let extractor_version =
            str_field(m, &["extractorVersion", "extractor_version"]).unwrap_or("1.0").to_string();
        let confidence = match m.get("confidence") {
            None | Some(Value::Null) => 1.0,
            Some(v) => v.as_f64().ok_or_else(|| "evidence confidence must be a number".to_string())?,
        };
        let span = m.get("span").cloned();
        out.push(ParsedEvidence {
            episode: episode.to_string(),
            extractor,
            extractor_version,
            confidence,
            span,
        });
    }
    Ok(out)
}

/// Topologically order classes so parents are proposed/published before their
/// subclasses. Cycles or unknown parents stay in original order and let
/// `ontology::propose_class` emit the exact validation error.
fn order_classes(classes: Vec<ParsedClass>) -> Vec<ParsedClass> {
    let mut remaining = classes;
    let mut placed_names: HashSet<String> =
        ontology::CORE_CLASSES.iter().map(|(n, _, _)| (*n).to_string()).collect();
    let mut ordered = Vec::with_capacity(remaining.len());
    loop {
        let mut progressed = false;
        let mut next = Vec::new();
        for c in remaining {
            if placed_names.contains(&c.parent) {
                placed_names.insert(c.name.clone());
                ordered.push(c);
                progressed = true;
            } else {
                next.push(c);
            }
        }
        if !progressed {
            ordered.extend(next);
            break;
        }
        remaining = next;
    }
    ordered
}

fn error_reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

fn import_originator<'a>(org_id: &str, principal: &'a PrincipalId) -> &'a str {
    if org_id == DEFAULT_ORG { principal.as_str() } else { "system" }
}

/// Import a JSON-LD or JSONL payload into the caller's organization.
///
/// When `req.dry_run` is `true`, the entire batch executes inside a rolled-back
/// [`WriteTx::savepoint`] so the returned [`ImportReport`] reflects exact
/// ontology, entity resolution, quota, and duplicate checks without writing any
/// rows or emitting any ledger events.
pub fn import_graph(tx: &mut WriteTx<'_>, req: ImportRequest) -> UaResult<ImportReport> {
    let org_id = req.org_id.as_str();
    tx.require_active_org(org_id)?;
    if req.publish_ontology && !req.can_publish_ontology {
        return Err(UaError::denied(
            "operator_required",
            "publish_ontology=true requires operator authority in this organization",
        ));
    }
    let source_ref = match req.source_ref.as_deref().map(str::trim) {
        None | Some("") => "kg_import".to_string(),
        Some(s) => {
            if s.len() > 256 || s.chars().any(char::is_control) {
                return Err(UaError::invalid("source_ref must be 1-256 bytes without control characters"));
            }
            s.to_string()
        }
    };
    let batch = parse_batch(req.format, &req.payload)?;

    if req.dry_run {
        let mut simulated: Option<ImportReport> = None;
        let sp_res = tx.savepoint(|sp| {
            let report = execute_import(sp, &req, &source_ref, batch)?;
            simulated = Some(report);
            // Roll back all simulated writes and buffered ledger events.
            Err::<(), UaError>(UaError::internal("kg_import_dry_run_rollback"))
        });
        return unwrap_dry_run_savepoint(simulated, sp_res);
    }

    let report = execute_import(tx, &req, &source_ref, batch)?;

    let payload = if org_id == DEFAULT_ORG {
        json!({
            "org_id": org_id,
            "format": report.format,
            "source_ref": source_ref,
            "created": report.created,
            "merged": report.merged,
            "dropped_count": report.dropped.len(),
            "asserted_by": req.writer_principal.as_str(),
            "asserted_by_kind": req.writer_kind.as_str(),
        })
    } else {
        // ORG-EVENT-DEFAULT: counts and ids only outside default org.
        json!({
            "org_id": org_id,
            "created_total": report.created.total,
            "merged_total": report.merged.total,
            "dropped_count": report.dropped.len(),
        })
    };
    kg::record_kg_event(
        tx,
        org_id,
        EVENT_KG_IMPORTED,
        payload,
        import_originator(org_id, &req.writer_principal),
    )?;
    Ok(report)
}

fn execute_import(
    tx: &mut WriteTx<'_>,
    req: &ImportRequest,
    source_ref: &str,
    batch: ParsedBatch,
) -> UaResult<ImportReport> {
    let org_id = req.org_id.as_str();
    let mut created = ImportCounts::default();
    let mut merged = ImportCounts::default();
    let mut dropped = batch.dropped;
    let mut warnings: BTreeSet<String> = BTreeSet::new();
    let mut ref_map: HashMap<String, String> = HashMap::new();

    let ont_writer = OntologyWriter { principal: req.writer_principal.clone(), kind: req.writer_kind };
    let entity_writer = EntityWriter {
        principal: req.writer_principal.clone(),
        kind: req.writer_kind,
        source_kind: SourceKind::Import,
        source_ref: source_ref.to_string(),
    };
    let fact_writer = FactWriter {
        principal: req.writer_principal.clone(),
        kind: req.writer_kind,
        source_kind: SourceKind::Import,
        source_ref: source_ref.to_string(),
    };

    // 1. Classes (topologically ordered so parents land before subclasses).
    for c in order_classes(batch.classes) {
        if c.core && ontology::CORE_CLASSES.iter().any(|(n, _, _)| *n == c.name) {
            merged.classes += 1;
            continue;
        }
        if ontology::published_class(tx, org_id, &c.name).is_ok() {
            merged.classes += 1;
            continue;
        }
        let res = tx.savepoint(|sp| {
            ontology::propose_class(
                sp,
                org_id,
                &ont_writer,
                ClassDraft {
                    name: c.name.clone(),
                    parent: c.parent.clone(),
                    description: c.description.clone(),
                },
            )?;
            if req.publish_ontology {
                ontology::publish(sp, org_id, &ont_writer, DefinitionKind::Class, &c.name)?;
            }
            Ok(())
        });
        match res {
            Ok(()) => {
                created.classes += 1;
                if !req.publish_ontology {
                    warnings.insert(
                        "custom ontology classes were proposed as drafts; pass publish_ontology=true with operator authority to publish them".into(),
                    );
                }
            }
            Err(e) => dropped.push(DroppedRecord {
                index: c.index,
                record_type: "class".into(),
                reason: error_reason(&e),
                detail: e.to_string(),
            }),
        }
    }

    // 2. Predicates.
    for p in batch.predicates {
        if p.core && ontology::CORE_PREDICATES.iter().any(|cp| cp.name == p.name) {
            merged.predicates += 1;
            continue;
        }
        if ontology::published_predicate(tx, org_id, &p.name).is_ok() {
            merged.predicates += 1;
            continue;
        }
        let res = tx.savepoint(|sp| {
            let cardinality = Cardinality::parse(&p.cardinality)?;
            let lifecycle = Lifecycle::parse(&p.lifecycle)?;
            ontology::propose_predicate(
                sp,
                org_id,
                &ont_writer,
                PredicateDraft {
                    name: p.name.clone(),
                    inverse_name: p.inverse_name.clone(),
                    domain: p.domain.clone(),
                    range_class: p.range_class.clone(),
                    range_datatype: p.range_datatype.clone(),
                    cardinality,
                    temporal: p.temporal,
                    symmetric: p.symmetric,
                    lifecycle,
                    description: p.description.clone(),
                },
            )?;
            if req.publish_ontology {
                ontology::publish(sp, org_id, &ont_writer, DefinitionKind::Predicate, &p.name)?;
            }
            Ok(())
        });
        match res {
            Ok(()) => {
                created.predicates += 1;
                if !req.publish_ontology {
                    warnings.insert(
                        "custom ontology predicates were proposed as drafts; pass publish_ontology=true with operator authority to publish them".into(),
                    );
                }
            }
            Err(e) => dropped.push(DroppedRecord {
                index: p.index,
                record_type: "predicate".into(),
                reason: error_reason(&e),
                detail: e.to_string(),
            }),
        }
    }

    // 3. Entities (resolved via K2a tiers 1-2).
    for e in batch.entities {
        let vis_res = resolve_import_visibility(e.visibility.as_deref(), req);
        let (visibility, owner_type, owner_id) = match vis_res {
            Ok(v) => v,
            Err(err) => {
                dropped.push(DroppedRecord {
                    index: e.index,
                    record_type: "entity".into(),
                    reason: error_reason(&err),
                    detail: err.to_string(),
                });
                continue;
            }
        };
        let res = tx.savepoint(|sp| {
            entity::resolve_or_create(
                sp,
                ResolveRequest {
                    org_id: org_id.to_string(),
                    input: EntityInput {
                        class: e.class.clone(),
                        label: e.label.clone(),
                        aliases: e.aliases.clone(),
                        keys: e.keys.clone(),
                        visibility,
                        team_id: None,
                        owner_type,
                        owner_id: owner_id.clone(),
                    },
                    writer: entity_writer.clone(),
                    scope: req.scope.clone(),
                    max_nodes_per_org: req.max_nodes_per_org,
                },
            )
        });
        match res {
            Ok(resolution) => {
                let node_id = resolution.entity.id.clone();
                for r in &e.refs {
                    ref_map.insert(r.clone(), node_id.clone());
                }
                ref_map.insert(resolution.entity.external_id.clone(), node_id.clone());
                ref_map.insert(format!("urn:ua:entity:{}", resolution.entity.external_id), node_id.clone());
                if resolution.created {
                    created.entities += 1;
                } else {
                    merged.entities += 1;
                    created.aliases += resolution.names_added;
                }
            }
            Err(err) => dropped.push(DroppedRecord {
                index: e.index,
                record_type: "entity".into(),
                reason: error_reason(&err),
                detail: err.to_string(),
            }),
        }
    }

    // 4. Standalone alias/key records (JSONL).
    for a in batch.aliases {
        let target_ref = resolve_entity_ref(tx, org_id, &a.entity_ref, &ref_map);
        let res = tx.savepoint(|sp| {
            entity::add_name_to_entity(
                sp,
                org_id,
                &target_ref,
                &a.kind,
                &a.name,
                a.lang.clone(),
                &entity_writer,
                &req.scope,
            )
        });
        match res {
            Ok(true) => created.aliases += 1,
            Ok(false) => merged.aliases += 1,
            Err(err) => dropped.push(DroppedRecord {
                index: a.index,
                record_type: "alias".into(),
                reason: error_reason(&err),
                detail: err.to_string(),
            }),
        }
    }

    // 5. Facts (entity edges + literals, with historical valid_from and evidence).
    let mut episodes_attempted: usize = 0;
    for f in batch.facts {
        let sub_ref = resolve_entity_ref(tx, org_id, &f.subject, &ref_map);
        let obj_ref = f.object.as_deref().map(|o| resolve_entity_ref(tx, org_id, o, &ref_map));
        let mut inserted_in_fact: usize = 0;
        let res = tx.savepoint(|sp| {
            let sources = if f.evidence.is_empty() {
                Vec::new()
            } else {
                let ep_private =
                    !endpoints_are_org_visible(sp, org_id, &sub_ref, obj_ref.as_deref(), &req.scope)?;
                build_import_sources(
                    sp,
                    org_id,
                    &f.evidence,
                    ep_private,
                    req,
                    source_ref,
                    episodes_attempted,
                    &mut inserted_in_fact,
                )?
            };
            let confidence = if sources.is_empty() { f.confidence } else { None };
            facts::assert_fact(
                sp,
                AssertFactRequest {
                    org_id: org_id.to_string(),
                    subject: sub_ref.clone(),
                    predicate: f.predicate.clone(),
                    object: obj_ref.clone(),
                    value: f.value.clone(),
                    world_from: f.world_from.clone(),
                    world_to: f.world_to.clone(),
                    valid_from: f.valid_from.clone(),
                    confidence,
                    sources,
                    writer: fact_writer.clone(),
                    scope: req.scope.clone(),
                    curator: req.curator,
                },
            )
        });
        // Charge every attempted episode insert whether or not the fact's
        // savepoint commits, so duplicate facts or repeated rollbacks near the
        // cap cannot perform unbounded insert-and-rollback work under one write
        // lock.
        episodes_attempted = episodes_attempted.saturating_add(inserted_in_fact);
        match res {
            Ok(_) => {
                created.facts += 1;
            }
            Err(err) if err.reason_code() == Some("duplicate_fact") => {
                merged.facts += 1;
            }
            Err(err) => dropped.push(DroppedRecord {
                index: f.index,
                record_type: "fact".into(),
                reason: error_reason(&err),
                detail: err.to_string(),
            }),
        }
    }

    created.bump_total();
    merged.bump_total();
    dropped.sort_by_key(|d| d.index);

    Ok(ImportReport {
        dry_run: req.dry_run,
        format: req.format.as_str().to_string(),
        created,
        merged,
        dropped,
        warnings: warnings.into_iter().collect(),
    })
}

fn resolve_import_visibility(
    raw: Option<&str>,
    req: &ImportRequest,
) -> UaResult<(Visibility, Option<OwnerType>, Option<String>)> {
    let vis = match raw.map(str::trim) {
        None | Some("") => req.default_visibility,
        Some("org") => Visibility::Org,
        Some("private") => Visibility::Private,
        Some(other) => {
            return Err(UaError::invalid(format!(
                "import entity visibility must be \"org\" or \"private\", not {other:?}"
            )));
        }
    };
    match vis {
        Visibility::Org => Ok((Visibility::Org, None, None)),
        Visibility::Private => {
            if req.owner_type.is_none() || req.owner_id.as_deref().map(str::trim).is_none_or(str::is_empty) {
                return Err(UaError::denied(
                    "unverified_identity",
                    "private imported entities require a verified caller",
                ));
            }
            Ok((Visibility::Private, req.owner_type, req.owner_id.clone()))
        }
        Visibility::Team => Err(UaError::invalid("team visibility is not supported for kg_import")),
    }
}

fn resolve_entity_ref(
    conn: &Connection,
    org_id: &str,
    raw: &str,
    ref_map: &HashMap<String, String>,
) -> String {
    let trimmed = raw.trim();
    if let Some(mapped) = ref_map.get(trimmed) {
        return mapped.clone();
    }
    if let Some(stripped) = trimmed.strip_prefix("urn:ua:entity:")
        && let Some(mapped) = ref_map.get(stripped)
    {
        return mapped.clone();
    }
    // Also allow JSONL alias/fact records to reference an org-visible entity by its live key.
    let norm = entity::normalize(trimmed);
    if !norm.is_empty()
        && let Ok(Some(holder)) = kg::find_key_holder(conn, org_id, &norm)
    {
        return holder;
    }
    trimmed.strip_prefix("urn:ua:entity:").unwrap_or(trimmed).to_string()
}

fn endpoints_are_org_visible(
    conn: &Connection,
    org_id: &str,
    sub_ref: &str,
    obj_ref: Option<&str>,
    scope: &VisibilityScope,
) -> UaResult<bool> {
    let sub_org = kg::get_entity(conn, org_id, sub_ref, scope)?
        .is_some_and(|e| e.node.visibility == Visibility::Org.as_str());
    let obj_org = match obj_ref {
        None => true,
        Some(o) => kg::get_entity(conn, org_id, o, scope)?
            .is_some_and(|e| e.node.visibility == Visibility::Org.as_str()),
    };
    Ok(sub_org && obj_org)
}

/// True when a fact record carries a non-null, non-empty `validTo` or `valid_to`
/// marker indicating a closed/invalidated record-time fact. Checks both keys so
/// `{"validTo": null, "valid_to": "..."}` cannot bypass the drop.
pub(crate) fn has_non_null_valid_to(obj: &Map<String, Value>) -> bool {
    ["validTo", "valid_to"].into_iter().any(|key| match obj.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(_) => true,
    })
}

fn unwrap_dry_run_savepoint(simulated: Option<ImportReport>, sp_res: UaResult<()>) -> UaResult<ImportReport> {
    match (simulated, sp_res) {
        (Some(report), Err(UaError::Internal(msg))) if msg == "kg_import_dry_run_rollback" => Ok(report),
        (_, Err(err)) => Err(err),
        (Some(report), Ok(())) => Ok(report),
        (None, Ok(())) => Err(UaError::internal("dry-run simulation produced no report")),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_import_sources(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    evidence: &[ParsedEvidence],
    private_episode: bool,
    req: &ImportRequest,
    source_ref: &str,
    episodes_inserted_so_far: usize,
    inserted_in_fact: &mut usize,
) -> UaResult<Vec<SourceInput>> {
    let mut out = Vec::with_capacity(evidence.len());
    for ev in evidence {
        let ep_ref = ev.episode.trim();
        if ep_ref.is_empty() || ep_ref.len() > 256 || ep_ref.chars().any(char::is_control) {
            return Err(UaError::invalid(
                "evidence episode ref must be 1-256 bytes without control characters",
            ));
        }
        let episode_id = if let Some(existing_id) =
            kg::find_visible_episode_by_ref(tx, org_id, ep_ref, &req.scope)?
        {
            existing_id
        } else {
            if episodes_inserted_so_far.saturating_add(*inserted_in_fact) >= MAX_IMPORT_EPISODE_INSERTS {
                return Err(UaError::invalid_code(
                    "import_episode_limit_exceeded",
                    format!(
                        "import exceeded the limit of {MAX_IMPORT_EPISODE_INSERTS} new episode nodes per call"
                    ),
                ));
            }
            if req.max_nodes_per_org > 0 && tx.count_org_nodes(org_id)? >= req.max_nodes_per_org {
                return Err(UaError::denied(
                    "graph_quota_exceeded",
                    format!(
                        "organization {org_id:?} has reached graph_max_nodes_per_org ({})",
                        req.max_nodes_per_org
                    ),
                ));
            }
            let (vis, owner_type, owner_id) = if private_episode {
                if req.owner_type.is_none()
                    || req.owner_id.as_deref().map(str::trim).is_none_or(str::is_empty)
                {
                    return Err(UaError::denied(
                        "unverified_identity",
                        "private fact evidence requires a verified caller",
                    ));
                }
                (
                    Visibility::Private.as_str().to_string(),
                    req.owner_type.map(|o| o.as_str().to_string()),
                    req.owner_id.clone(),
                )
            } else {
                (Visibility::Org.as_str().to_string(), None, None)
            };
            // Always mint an opaque `import:<ULID>` external_id and store
            // the requested ref in `meta_json.import_episode_ref` so new
            // imported episodes never probe or reveal hidden episodes.
            let ep_id = Ulid::generate().to_string();
            let external_id = format!("import:{ep_id}");
            let meta_json = json!({ "import_episode_ref": ep_ref }).to_string();
            let now = ua_core::time::now();
            kg::insert_episode_node(
                tx,
                &NewGraphNode {
                    id: ep_id.clone(),
                    org_id: org_id.to_string(),
                    kind: "episode".to_string(),
                    external_id,
                    display_label: None,
                    visibility: vis,
                    team_id: None,
                    owner_type,
                    owner_id,
                    asserted_by: req.writer_principal.as_str().to_string(),
                    asserted_by_kind: req.writer_kind.as_str().to_string(),
                    source_kind: SourceKind::Import.as_str().to_string(),
                    source_ref: source_ref.to_string(),
                    meta_json,
                    created_at: now.clone(),
                    updated_at: now,
                },
            )?;
            *inserted_in_fact += 1;
            ep_id
        };
        out.push(SourceInput {
            episode_id,
            span: ev.span.clone(),
            extractor: ev.extractor.clone(),
            extractor_version: ev.extractor_version.clone(),
            confidence: ev.confidence,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turtle_escaping_handles_quotes_newlines_and_iris() {
        assert_eq!(turtle_str("a\"b\\c\nd\te"), "\"a\\\"b\\\\c\\nd\\te\"");
        assert_eq!(turtle_urn("entity", "Service:01ABC"), "<urn:ua:entity:Service:01ABC>");
        assert_eq!(turtle_urn("class", "My Class<>"), "<urn:ua:class:My%20Class%3C%3E>");
    }

    #[test]
    fn yaml_renderer_handles_scalars_nested_objects_and_special_strings() {
        let doc = json!({
            "version": "0.1.1",
            "empty_list": [],
            "empty_obj": {},
            "items": [
                { "name": "Service", "is_time": false, "note": "line1\nline2: \"quoted\"" }
            ]
        });
        let yaml = render_yaml(&doc);
        assert!(yaml.contains("version: \"0.1.1\""));
        assert!(yaml.contains("empty_list: []"));
        assert!(yaml.contains("empty_obj: {}"));
        assert!(yaml.contains("is_time: false"));
        assert!(yaml.contains("\\nline2: \\\"quoted\\\""));
    }

    #[test]
    fn order_classes_places_parents_before_children() {
        let input = vec![
            ParsedClass {
                index: 0,
                name: "Leaf".into(),
                parent: "Mid".into(),
                description: "".into(),
                core: false,
            },
            ParsedClass {
                index: 1,
                name: "Mid".into(),
                parent: "Service".into(),
                description: "".into(),
                core: false,
            },
        ];
        let ordered = order_classes(input);
        let names: Vec<&str> = ordered.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["Mid", "Leaf"]);
    }

    #[test]
    fn unwrap_dry_run_savepoint_preserves_inner_error() {
        let err = unwrap_dry_run_savepoint(None, Err(UaError::invalid("inner failure"))).unwrap_err();
        assert_eq!(err.code(), "invalid_argument");
        assert!(err.to_string().contains("inner failure"));

        let report = ImportReport {
            dry_run: true,
            format: "jsonld".into(),
            created: ImportCounts::default(),
            merged: ImportCounts::default(),
            dropped: Vec::new(),
            warnings: Vec::new(),
        };
        let ok = unwrap_dry_run_savepoint(
            Some(report.clone()),
            Err(UaError::internal("kg_import_dry_run_rollback")),
        )
        .unwrap();
        assert_eq!(ok, report);

        let rollback_err =
            unwrap_dry_run_savepoint(Some(report), Err(UaError::internal("disk full"))).unwrap_err();
        assert!(rollback_err.to_string().contains("disk full"));
    }

    #[test]
    fn has_non_null_valid_to_detects_closed_facts() {
        let live: Map<String, Value> = serde_json::from_value(json!({ "validTo": null })).unwrap();
        assert!(!has_non_null_valid_to(&live));
        let blank: Map<String, Value> = serde_json::from_value(json!({ "valid_to": "   " })).unwrap();
        assert!(!has_non_null_valid_to(&blank));
        let closed_camel: Map<String, Value> =
            serde_json::from_value(json!({ "validTo": "2026-01-02T00:00:00Z" })).unwrap();
        assert!(has_non_null_valid_to(&closed_camel));
        let closed_snake: Map<String, Value> =
            serde_json::from_value(json!({ "valid_to": "2026-01-02T00:00:00Z" })).unwrap();
        assert!(has_non_null_valid_to(&closed_snake));
    }
}
