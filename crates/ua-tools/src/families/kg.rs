//! Knowledge-layer tools (`docs/knowledge-graph.md`).
//!
//! Slice K1, the ontology registry:
//! - `kg_ontology_get` (read-only): the caller organization's vocabulary, the
//!   core pack plus its own classes and predicates.
//! - `kg_ontology_propose`: create or revise a draft class or predicate.
//! - `kg_ontology_publish`: publish a draft. Needs operator authority in the
//!   organization (a verified human operator, or the organization's owner).
//!
//! Slice K2a, entities:
//!
//! - `kg_entity_get` (read-only): one entity, its class and live names,
//!   following a merge to the survivor.
//! - `kg_entity_upsert`: resolve a described entity to an existing one (by
//!   key, then by exact name within the class) or create it.
//!
//! Slice K2b, merges (reviewer authority, as for `kg_fact_review`):
//!
//! - `kg_entity_merge`: fold one entity into another (names, facts and a
//!   `same_as` edge; reversible).
//! - `kg_entity_unmerge`: undo a merge.
//!
//! Every call binds `org_id` from `ctx.caller.org_id`; no argument names an
//! organization.

use std::sync::Arc;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_graph::entity::{self, EntityInput, EntityWriter, ResolveRequest};
use ua_graph::facts::{
    self, AssertFactRequest, FactWriter, ReadFactsRequest, ReviewFactRequest, SourceInput,
};
use ua_graph::interchange::{self, ExportFormat, ExportRequest, ImportFormat, ImportPayload, ImportRequest};
use ua_graph::merge::{self, MergeRequest, UnmergeRequest};
use ua_graph::okf::{OkfBundleSupplement, OkfLogEntry, OkfNoteInput, OkfTypedEdgeInput, OkfWikiInput};
use ua_graph::ontology::{
    self, Cardinality, ClassDraft, DefinitionKind, Lifecycle, ListFilter, PredicateDraft, Writer,
};
use ua_graph::retrieval::{self, PathRequest, SearchRequest, SemanticScorer, TimelineRequest};
use ua_graph::{OwnerType, SourceKind, Visibility};
use ua_org::authz::{person, verified_label};
use ua_store::Part;

use super::graph_store::{caller_scope, verified_writer};
use crate::registry::{Registry, ToolCtx, tool};

const FAMILY: &str = "kg";

/// Schema parts of the knowledge layer, registered after every part before
/// them on `main`: the graph rebuild, the ontology registry and its
/// organization triggers (K1), then entity names and their organization
/// triggers (K2a).
pub fn schema_parts() -> Vec<Part> {
    vec![
        ua_store::kg::KNOWLEDGE_COLUMNS.into(),
        ua_store::kg::ONTOLOGY_SCHEMA.into(),
        ua_store::kg::ONTOLOGY_TENANT_PART.into(),
        ua_store::kg::ALIASES_SCHEMA.into(),
        ua_store::kg::ALIASES_TENANT_PART.into(),
        ua_store::kg::FACTS_SCHEMA.into(),
        ua_store::kg::FACTS_TENANT_PART.into(),
        ua_store::kg::MERGES_SCHEMA.into(),
        ua_store::kg::MERGES_TENANT_PART.into(),
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OntologyGetArgs {
    /// Only `class` or `predicate` definitions (default: both).
    pub kind: Option<String>,
    /// Only the definition with this exact name.
    pub name: Option<String>,
    /// Include unpublished drafts (default `true`).
    pub include_drafts: Option<bool>,
    /// Include retired definitions (default `false`).
    #[serde(default)]
    pub include_retired: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClassArg {
    /// UpperCamelCase ASCII name, unique in the organization and not a core class name.
    pub name: String,
    /// Name of a published class (core or the organization's) to inherit from, for example `Thing` or `Service`.
    pub parent: String,
    /// What the class means, up to 2000 bytes.
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PredicateArg {
    /// snake_case ASCII name, unique among predicate names and inverse names, core included.
    pub name: String,
    /// Name of the reverse direction (for example `owned_by` for `owns`). Not allowed on symmetric or literal-valued predicates.
    pub inverse_name: Option<String>,
    /// Published class of the subject.
    pub domain: String,
    /// Published class of the object, for an entity-valued predicate. Give exactly one of `range_class` and `range_datatype`.
    pub range_class: Option<String>,
    /// Datatype of the value, for a literal-valued predicate: string, integer, decimal, boolean, date, url or json.
    pub range_datatype: Option<String>,
    /// `one` (at most one live object per subject at a given world time) or `many`.
    pub cardinality: String,
    /// Whether the fact is true over a period of world time (default `true`).
    pub temporal: Option<bool>,
    /// Whether the predicate is its own inverse; needs `range_class` equal to `domain` (default `false`).
    #[serde(default)]
    pub symmetric: bool,
    /// `topical` (closed by topical retirement) or `lineage` (an audit trail; never closed that way). Default `topical`.
    pub lifecycle: Option<String>,
    /// What the predicate means, up to 2000 bytes.
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OntologyProposeArgs {
    /// A class to propose. Give exactly one of `class` and `predicate`.
    pub class: Option<ClassArg>,
    /// A predicate to propose. Give exactly one of `class` and `predicate`.
    pub predicate: Option<PredicateArg>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OntologyPublishArgs {
    /// `class` or `predicate`.
    pub kind: String,
    /// Name of the draft to publish.
    pub name: String,
}

async fn handle_get(ctx: ToolCtx, a: OntologyGetArgs) -> UaResult<Value> {
    let org_id = ctx.caller.org_id.clone();
    let (include_classes, include_predicates) = match a.kind.as_deref().map(str::trim) {
        None => (true, true),
        Some(k) => match DefinitionKind::parse(k)? {
            DefinitionKind::Class => (true, false),
            DefinitionKind::Predicate => (false, true),
        },
    };
    let filter = ListFilter {
        name: a.name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty()),
        include_classes,
        include_predicates,
        include_drafts: a.include_drafts.unwrap_or(true),
        include_retired: a.include_retired,
    };
    ctx.hub
        .db()
        .read_async(move |conn| {
            let listing = ontology::list(conn, &org_id, &filter)?;
            Ok(json!(listing))
        })
        .await
}

async fn handle_propose(ctx: ToolCtx, a: OntologyProposeArgs) -> UaResult<Value> {
    let (principal, kind) = verified_writer(&ctx)?;
    let writer = Writer { principal, kind };
    let org_id = ctx.caller.org_id.clone();
    match (a.class, a.predicate) {
        (Some(c), None) => {
            let draft = ClassDraft { name: c.name, parent: c.parent, description: c.description };
            ctx.hub
                .db()
                .write_async(move |tx| {
                    let class = ontology::propose_class(tx, &org_id, &writer, draft)?;
                    Ok(json!({ "class": class }))
                })
                .await
        }
        (None, Some(p)) => {
            let draft = PredicateDraft {
                name: p.name,
                inverse_name: p.inverse_name,
                domain: p.domain,
                range_class: p.range_class,
                range_datatype: p.range_datatype,
                cardinality: Cardinality::parse(&p.cardinality)?,
                temporal: p.temporal.unwrap_or(true),
                symmetric: p.symmetric,
                lifecycle: p
                    .lifecycle
                    .as_deref()
                    .map(Lifecycle::parse)
                    .transpose()?
                    .unwrap_or(Lifecycle::Topical),
                description: p.description,
            };
            ctx.hub
                .db()
                .write_async(move |tx| {
                    let predicate = ontology::propose_predicate(tx, &org_id, &writer, draft)?;
                    Ok(json!({ "predicate": predicate }))
                })
                .await
        }
        _ => Err(UaError::invalid("give exactly one of class and predicate")),
    }
}

async fn handle_publish(ctx: ToolCtx, a: OntologyPublishArgs) -> UaResult<Value> {
    let (principal, kind) = verified_writer(&ctx)?;
    let publisher = Writer { principal, kind };
    let def_kind = DefinitionKind::parse(&a.kind)?;
    let org_id = ctx.caller.org_id.clone();
    let ctx2 = ctx.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            // Re-read inside the write transaction, so a membership change
            // cannot slip between the check and the publish.
            ua_org::authz::require_org_operator_authority(tx, ctx2.hub.cfg(), &ctx2.caller, &org_id)?;
            ontology::publish(tx, &org_id, &publisher, def_kind, &a.name)
        })
        .await
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EntityGetArgs {
    /// Entity node id, or its external id `<Class>:<ULID>`.
    pub id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EntityUpsertArgs {
    /// Published class of the entity (core, such as `Person`, `Service`, `Repository`, or the organization's own).
    pub class: String,
    /// Preferred name, 1-256 bytes.
    pub label: String,
    /// Other names (at most 32).
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Exact external identifiers, such as a repository URL or a package name (at most 16). A key names one entity in the organization; keys are only allowed on organization-visible entities.
    #[serde(default)]
    pub keys: Vec<String>,
    /// `org` (default) or `private` (visible only to the caller).
    pub visibility: Option<String>,
}

async fn handle_entity_get(ctx: ToolCtx, a: EntityGetArgs) -> UaResult<Value> {
    let org_id = ctx.caller.org_id.clone();
    let scope = caller_scope(&ctx);
    ctx.hub
        .db()
        .read_async(move |conn| {
            let (entity, resolved_from) = entity::get(conn, &org_id, &a.id, &scope)?;
            let ancestry = ontology::ancestry(conn, &org_id, &entity.class)?;
            let mut out = json!({ "entity": entity, "class_ancestry": ancestry });
            if let Some(from) = resolved_from {
                out["resolved_from"] = json!(from);
            }
            Ok(out)
        })
        .await
}

async fn handle_entity_upsert(ctx: ToolCtx, a: EntityUpsertArgs) -> UaResult<Value> {
    let (principal, kind) = verified_writer(&ctx)?;
    let (visibility, owner_type, owner_id) = match a.visibility.as_deref().map(str::trim) {
        None | Some("org") => (Visibility::Org, None, None),
        Some("private") => {
            // The same owner key `caller_scope` reads with, so the caller
            // sees what it writes.
            let label = verified_label(&ctx.caller).ok_or_else(|| {
                UaError::denied("unverified_identity", "private entities need a verified caller")
            })?;
            let owner = if person(&ctx.caller) { OwnerType::Human } else { OwnerType::Agent };
            (Visibility::Private, Some(owner), Some(label.to_string()))
        }
        Some(other) => {
            return Err(UaError::invalid(format!("visibility must be org or private, not {other:?}")));
        }
    };
    let req = ResolveRequest {
        org_id: ctx.caller.org_id.clone(),
        input: EntityInput {
            class: a.class,
            label: a.label,
            aliases: a.aliases,
            keys: a.keys,
            visibility,
            team_id: None,
            owner_type,
            owner_id,
        },
        writer: EntityWriter {
            principal,
            kind,
            source_kind: SourceKind::Tool,
            source_ref: "kg_entity_upsert".into(),
        },
        scope: caller_scope(&ctx),
        max_nodes_per_org: ctx.hub.cfg().graph_max_nodes_per_org,
    };
    let org_id = ctx.caller.org_id.clone();
    let now = ctx.hub.cfg().clock.now();
    let max_nodes = ctx.hub.cfg().graph_max_nodes_per_org;
    let max_edges = ctx.hub.cfg().graph_max_edges_per_org;
    let max_live = ctx.hub.cfg().graph_max_live_edges_per_node;
    ctx.hub
        .db()
        .write_async(move |tx| {
            let res = entity::resolve_or_create(tx, req)?;
            if res.entity.visibility == Visibility::Org.as_str()
                && let Err(err) = ua_graph::projection::reconcile_mentions_for_entity(
                    tx,
                    &org_id,
                    &res.entity.id,
                    &now,
                    max_nodes,
                    max_edges,
                    max_live,
                )
                && !matches!(err.reason_code(), Some("graph_quota_exceeded" | "node_edge_limit_exceeded"))
            {
                return Err(err);
            }
            Ok(json!(res))
        })
        .await
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EntityMergeArgs {
    /// The entity that stays: node id or external id `<Class>:<ULID>`.
    pub survivor: String,
    /// The entity folded into it: node id or external id. Its id keeps resolving, to the survivor.
    pub merged: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EntityUnmergeArgs {
    /// The merged entity to restore: node id or external id.
    pub entity: String,
}

/// Reviewer authority for a merge or unmerge: operator, or an organization
/// owner/admin person session, re-read inside the transaction (as for
/// `kg_fact_review`).
fn require_curator(tx: &ua_store::WriteTx<'_>, ctx: &ToolCtx, org_id: &str) -> UaResult<()> {
    ua_org::authz::require_org_operator(
        tx,
        ctx.hub.cfg(),
        &ctx.caller,
        ua_org::authz::OrgRole::OrgAdmin,
        org_id,
    )
    .map(|_| ())
}

async fn handle_entity_merge(ctx: ToolCtx, a: EntityMergeArgs) -> UaResult<Value> {
    let (principal, kind) = verified_writer(&ctx)?;
    let req = MergeRequest {
        org_id: ctx.caller.org_id.clone(),
        survivor: a.survivor,
        merged: a.merged,
        writer: EntityWriter {
            principal,
            kind,
            source_kind: SourceKind::Tool,
            source_ref: "kg_entity_merge".into(),
        },
        scope: caller_scope(&ctx),
    };
    let ctx2 = ctx.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_curator(tx, &ctx2, &req.org_id)?;
            Ok(json!(merge::merge(tx, req)?))
        })
        .await
}

async fn handle_entity_unmerge(ctx: ToolCtx, a: EntityUnmergeArgs) -> UaResult<Value> {
    let (principal, kind) = verified_writer(&ctx)?;
    let req = UnmergeRequest {
        org_id: ctx.caller.org_id.clone(),
        entity: a.entity,
        writer: EntityWriter {
            principal,
            kind,
            source_kind: SourceKind::Tool,
            source_ref: "kg_entity_unmerge".into(),
        },
        scope: caller_scope(&ctx),
    };
    let ctx2 = ctx.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_curator(tx, &ctx2, &req.org_id)?;
            Ok(json!(merge::unmerge(tx, req)?))
        })
        .await
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FactSourceArg {
    /// Episode node id supporting the fact, 1-128 bytes.
    pub episode_id: String,
    /// Evidence span as a JSON object (default `{}`).
    pub span: Option<Value>,
    /// Extractor name (`structural`, `model`, or another). `model` caps the aggregated confidence at 0.99 and is never auto-accepted.
    pub extractor: String,
    /// Extractor version, 1-64 bytes.
    pub extractor_version: String,
    /// Source confidence in [0, 1].
    pub confidence: f64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FactAssertArgs {
    /// Subject entity node id or external id (`<Class>:<ULID>`); must be visible to the caller.
    pub subject: String,
    /// Published predicate name.
    pub predicate: String,
    /// Object entity node id or external id, for an entity-valued predicate.
    pub object: Option<String>,
    /// Literal value, for a literal-valued predicate.
    pub literal: Option<Value>,
    /// World-time start (RFC 3339): when the fact became true in the world.
    pub world_from: Option<String>,
    /// World-time end (RFC 3339): when the fact stopped being true in the world.
    pub world_to: Option<String>,
    /// Confidence for a direct assertion without sources, in [0, 1] (default `1.0`).
    pub confidence: Option<f64>,
    /// Evidence sources (at most 64); with sources the confidence is `1 - Π(1 - c_i)` over them, capped at 0.99 for `model` extraction.
    #[serde(default)]
    pub sources: Vec<FactSourceArg>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FactReviewArgs {
    /// Id of a proposed fact (an entity fact edge id or a literal fact id).
    pub fact_id: String,
    /// `accept` or `reject`.
    pub decision: String,
    /// Optional reason recorded with a rejection.
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FactsReadArgs {
    /// Subject entity node id or external id.
    pub subject: Option<String>,
    /// Predicate name or id.
    pub predicate: Option<String>,
    /// Object entity node id or external id, for entity-valued facts.
    pub object: Option<String>,
    /// Literal value filter, for literal-valued facts.
    pub literal: Option<Value>,
    /// Record-time view (RFC 3339): facts ua believed at that instant.
    pub as_of: Option<String>,
    /// World-time view (RFC 3339): facts true at that instant.
    pub world_at: Option<String>,
    /// Include proposed facts in addition to active ones (default `false`).
    #[serde(default)]
    pub include_proposed: bool,
    /// Maximum facts returned, 1-200 (default 100).
    pub limit: Option<usize>,
}

async fn handle_fact_assert(ctx: ToolCtx, a: FactAssertArgs) -> UaResult<Value> {
    let (principal, kind) = verified_writer(&ctx)?;
    let writer =
        FactWriter { principal, kind, source_kind: SourceKind::Tool, source_ref: "kg_fact_assert".into() };
    let org_id = ctx.caller.org_id.clone();
    let scope = caller_scope(&ctx);
    let sources = a
        .sources
        .into_iter()
        .map(|s| SourceInput {
            episode_id: s.episode_id,
            span: s.span,
            extractor: s.extractor,
            extractor_version: s.extractor_version,
            confidence: s.confidence,
        })
        .collect();
    let ctx2 = ctx.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            // Operator authority (or an organization owner/admin person
            // session) writes an active fact; other callers write proposed.
            let curator = ua_org::authz::require_org_operator(
                tx,
                ctx2.hub.cfg(),
                &ctx2.caller,
                ua_org::authz::OrgRole::OrgAdmin,
                &org_id,
            )
            .is_ok();
            let out = facts::assert_fact(
                tx,
                AssertFactRequest {
                    org_id: org_id.clone(),
                    subject: a.subject,
                    predicate: a.predicate,
                    object: a.object,
                    value: a.literal,
                    world_from: a.world_from,
                    world_to: a.world_to,
                    valid_from: None,
                    confidence: a.confidence,
                    sources,
                    writer,
                    scope,
                    curator,
                },
            )?;
            Ok(json!(out))
        })
        .await
}

async fn handle_fact_review(ctx: ToolCtx, a: FactReviewArgs) -> UaResult<Value> {
    let accept = match a.decision.trim() {
        "accept" => true,
        "reject" => false,
        other => {
            return Err(UaError::invalid(format!(
                "decision must be \"accept\" or \"reject\", not {other:?}"
            )));
        }
    };
    let (principal, kind) = verified_writer(&ctx)?;
    let actor =
        FactWriter { principal, kind, source_kind: SourceKind::Tool, source_ref: "kg_fact_review".into() };
    let org_id = ctx.caller.org_id.clone();
    let scope = caller_scope(&ctx);
    let ctx2 = ctx.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            // Reviewer authority: operator, or an organization owner/admin
            // person session, re-read inside the transaction.
            ua_org::authz::require_org_operator(
                tx,
                ctx2.hub.cfg(),
                &ctx2.caller,
                ua_org::authz::OrgRole::OrgAdmin,
                &org_id,
            )?;
            let out = facts::review_fact(
                tx,
                ReviewFactRequest {
                    org_id: org_id.clone(),
                    fact_id: a.fact_id,
                    accept,
                    reason: a.reason,
                    actor,
                    scope,
                },
            )?;
            Ok(json!(out))
        })
        .await
}

async fn handle_facts(ctx: ToolCtx, a: FactsReadArgs) -> UaResult<Value> {
    let org_id = ctx.caller.org_id.clone();
    let scope = caller_scope(&ctx);
    ctx.hub
        .db()
        .read_async(move |conn| {
            let facts = facts::read_facts(
                conn,
                ReadFactsRequest {
                    org_id,
                    subject: a.subject,
                    predicate: a.predicate,
                    object: a.object,
                    value: a.literal,
                    as_of: a.as_of,
                    world_at: a.world_at,
                    include_proposed: a.include_proposed,
                    scope,
                    limit: a.limit,
                },
            )?;
            Ok(json!({ "facts": facts }))
        })
        .await
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KgSearchArgs {
    /// Natural-language or keyword query (1-1000 bytes).
    pub query: String,
    /// Optional published class names to filter results (subclasses included).
    pub classes: Option<Vec<String>>,
    /// Optional published predicate names to filter facts and graph traversal.
    pub predicates: Option<Vec<String>>,
    /// Optional world-time view (RFC 3339): facts true at that instant.
    pub world_at: Option<String>,
    /// Optional record-time view (RFC 3339): facts believed at that instant.
    pub as_of: Option<String>,
    /// `"local"` (default) or `"global"` (adds live community summaries and their member entities).
    pub mode: Option<String>,
    /// Include proposed facts in addition to active ones (default `false`).
    #[serde(default)]
    pub include_proposed: bool,
    /// Maximum results to return, 1-50 (default 10).
    pub max_results: Option<usize>,
    /// Include shortest visible path from a matched seed plus visible evidence per hop inside an untrusted fence (default `false`).
    #[serde(default)]
    pub explain: bool,
    /// Optional per-node fact-degree hub cutoff (default 500, max 100000).
    pub skip_hubs_over: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KgPathArgs {
    /// Start entity node id or external id (`<Class>:<ULID>`).
    pub from: String,
    /// Target entity node id or external id (`<Class>:<ULID>`).
    pub to: String,
    /// Optional published predicate names restricting traversed facts.
    pub predicates: Option<Vec<String>>,
    /// Optional world-time view (RFC 3339).
    pub world_at: Option<String>,
    /// Optional record-time view (RFC 3339).
    pub as_of: Option<String>,
    /// Include proposed facts in addition to active ones (default `false`).
    #[serde(default)]
    pub include_proposed: bool,
    /// Maximum hops to explore, 1-6 (default 4).
    pub max_hops: Option<usize>,
    /// Optional per-node fact-degree hub cutoff (default 500, max 100000).
    pub skip_hubs_over: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KgEntityTimelineArgs {
    /// Entity node id or external id (`<Class>:<ULID>`).
    pub entity: String,
    /// Optional published predicate names to filter facts.
    pub predicates: Option<Vec<String>>,
    /// Optional record-time view (RFC 3339).
    pub as_of: Option<String>,
    /// Include proposed facts in addition to active ones (default `false`).
    #[serde(default)]
    pub include_proposed: bool,
    /// Maximum facts returned, 1-200 (default 100).
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KgExportArgs {
    /// Output format: `jsonld` (default), `ossie_json`, `ossie_yaml` (Apache Ossie 0.1.1 vocabulary), `turtle` (export-only), or `okf` (Open Knowledge Format v0.3 bundle).
    pub format: Option<String>,
    /// Optional published class name; scopes export to that class and its subclasses.
    pub class: Option<String>,
    /// Include proposed facts in addition to active facts (default `false`).
    #[serde(default)]
    pub include_proposed: bool,
    /// Optional record-time view (RFC 3339).
    pub as_of: Option<String>,
    /// Optional world-time view (RFC 3339).
    pub world_at: Option<String>,
    /// Maximum entities to export, 1-5000 (default 1000).
    pub max_entities: Option<usize>,
    /// Maximum facts to export, 1-10000 (default 2000).
    pub max_facts: Option<usize>,
    /// OKF only: maximum visible memory notes to export into `notes/`, 1-199 (default 199).
    pub max_notes: Option<usize>,
    /// OKF only: maximum visible indexed Wiki pages to export into `wiki/`, 1-200 (default 200).
    pub max_wiki_pages: Option<usize>,
    /// OKF only: maximum visible KG ledger entries to export into `log.md`, 1-200 (default 200).
    pub max_log_entries: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KgImportArgs {
    /// Input format: `jsonld` (default), `jsonl` (`class`, `predicate`, `entity`, `alias`, `fact` records), or `okf` (Open Knowledge Format v0.3 bundle `{files: {path: markdown}}`).
    pub format: Option<String>,
    /// Payload to import: a JSON-LD object (or JSON string) for `jsonld`, a newline-delimited JSON string for `jsonl`, or an OKF bundle object/JSON string (`{files: {path: markdown}}`) for `okf`.
    pub data: Value,
    /// Dry-run first (default `true`): validate and report created/merged/dropped counts without writing anything.
    pub dry_run: Option<bool>,
    /// Publish custom ontology definitions carried by the import before importing entities/facts (default `false`; requires operator authority).
    #[serde(default)]
    pub publish_ontology: bool,
    /// Optional batch reference recorded on `source_ref` (default `"kg_import"`).
    pub source_ref: Option<String>,
    /// Default visibility for imported entities without an explicit visibility: `org` (default) or `private`.
    pub visibility: Option<String>,
}

struct MemoryEmbedderScorer {
    embedder: Arc<dyn ua_memory::embed::Embedder>,
}

impl SemanticScorer for MemoryEmbedderScorer {
    fn score(&self, query: &str, items: &[(String, String)]) -> Option<Vec<f64>> {
        if !self.embedder.available() || items.is_empty() {
            return None;
        }
        let mut texts = Vec::with_capacity(items.len() + 1);
        texts.push(query.to_string());
        for (_, text) in items {
            texts.push(text.clone());
        }
        let vecs = self.embedder.embed(&texts).ok()?;
        let qv = vecs.first()?;
        let qnorm = l2_norm(qv);
        if qnorm == 0.0 {
            return None;
        }
        let mut out = Vec::with_capacity(items.len());
        for v in vecs.iter().skip(1) {
            let vnorm = l2_norm(v);
            if vnorm == 0.0 || v.len() != qv.len() {
                out.push(0.0);
            } else {
                let dot: f64 = qv.iter().zip(v.iter()).map(|(&a, &b)| f64::from(a) * f64::from(b)).sum();
                out.push(dot / (qnorm * vnorm));
            }
        }
        Some(out)
    }
}

fn l2_norm(v: &[f32]) -> f64 {
    v.iter().map(|&x| f64::from(x) * f64::from(x)).sum::<f64>().sqrt()
}

async fn handle_search(ctx: ToolCtx, a: KgSearchArgs) -> UaResult<Value> {
    let org_id = ctx.caller.org_id.clone();
    let scope = caller_scope(&ctx);
    let embedder = ua_memory::embed::embedder_for_org(ctx.hub.db(), ctx.hub.cfg(), &org_id).await;
    let scorer = embedder.available().then_some(MemoryEmbedderScorer { embedder });
    let mode = a.mode.unwrap_or_else(|| "local".to_string());
    ctx.hub
        .db()
        .read_async(move |conn| {
            let res = retrieval::kg_search(
                conn,
                SearchRequest {
                    org_id,
                    query: a.query,
                    classes: a.classes,
                    predicates: a.predicates,
                    world_at: a.world_at,
                    as_of: a.as_of,
                    mode,
                    include_proposed: a.include_proposed,
                    max_results: a.max_results,
                    explain: a.explain,
                    skip_hubs_over: a.skip_hubs_over,
                    scope,
                },
                scorer.as_ref().map(|s| s as &dyn SemanticScorer),
            )?;
            Ok(json!(res))
        })
        .await
}

async fn handle_path(ctx: ToolCtx, a: KgPathArgs) -> UaResult<Value> {
    let org_id = ctx.caller.org_id.clone();
    let scope = caller_scope(&ctx);
    ctx.hub
        .db()
        .read_async(move |conn| {
            let res = retrieval::kg_path(
                conn,
                PathRequest {
                    org_id,
                    from: a.from,
                    to: a.to,
                    predicates: a.predicates,
                    world_at: a.world_at,
                    as_of: a.as_of,
                    include_proposed: a.include_proposed,
                    max_hops: a.max_hops,
                    skip_hubs_over: a.skip_hubs_over,
                    scope,
                },
            )?;
            Ok(json!(res))
        })
        .await
}

async fn handle_entity_timeline(ctx: ToolCtx, a: KgEntityTimelineArgs) -> UaResult<Value> {
    let org_id = ctx.caller.org_id.clone();
    let scope = caller_scope(&ctx);
    ctx.hub
        .db()
        .read_async(move |conn| {
            let res = retrieval::kg_entity_timeline(
                conn,
                TimelineRequest {
                    org_id,
                    entity: a.entity,
                    predicates: a.predicates,
                    as_of: a.as_of,
                    include_proposed: a.include_proposed,
                    limit: a.limit,
                    scope,
                },
            )?;
            Ok(json!(res))
        })
        .await
}

async fn handle_export(ctx: ToolCtx, a: KgExportArgs) -> UaResult<Value> {
    let format = match a.format.as_deref() {
        None => ExportFormat::JsonLd,
        Some(f) => ExportFormat::parse(f)?,
    };
    let org_id = ctx.caller.org_id.clone();
    let scope = caller_scope(&ctx);
    let okf_supplement = if format == ExportFormat::Okf {
        Some(
            collect_okf_supplement(
                &ctx,
                &org_id,
                &scope,
                a.class.is_none(),
                a.as_of.as_deref(),
                a.include_proposed,
                a.max_entities,
                a.max_notes,
                a.max_wiki_pages,
                a.max_log_entries,
            )
            .await?,
        )
    } else {
        None
    };
    ctx.hub
        .db()
        .read_async(move |conn| {
            let out = interchange::export_graph(
                conn,
                ExportRequest {
                    org_id,
                    format,
                    class: a.class,
                    include_proposed: a.include_proposed,
                    as_of: a.as_of,
                    world_at: a.world_at,
                    scope,
                    max_entities: a.max_entities,
                    max_facts: a.max_facts,
                    okf_supplement,
                },
            )?;
            Ok(json!(out))
        })
        .await
}

#[allow(clippy::too_many_arguments)]
async fn collect_okf_supplement(
    ctx: &ToolCtx,
    org_id: &str,
    scope: &ua_store::graph::VisibilityScope,
    include_docs: bool,
    as_of: Option<&str>,
    include_proposed: bool,
    max_entities: Option<usize>,
    max_notes: Option<usize>,
    max_wiki_pages: Option<usize>,
    max_log_entries: Option<usize>,
) -> UaResult<OkfBundleSupplement> {
    use ua_graph::okf::{
        DEFAULT_OKF_MAX_EDGES_PER_NODE, DEFAULT_OKF_MAX_ENTITY_EDGES_SCAN, DEFAULT_OKF_MAX_LOG_ENTRIES,
        DEFAULT_OKF_MAX_NOTES, DEFAULT_OKF_MAX_WIKI_PAGES,
    };

    let mut supplement = OkfBundleSupplement::default();
    let note_cap = max_notes.unwrap_or(DEFAULT_OKF_MAX_NOTES).clamp(1, DEFAULT_OKF_MAX_NOTES);
    let wiki_cap = max_wiki_pages.unwrap_or(DEFAULT_OKF_MAX_WIKI_PAGES).clamp(1, DEFAULT_OKF_MAX_WIKI_PAGES);
    let log_cap =
        max_log_entries.unwrap_or(DEFAULT_OKF_MAX_LOG_ENTRIES).clamp(1, DEFAULT_OKF_MAX_LOG_ENTRIES);
    let entity_scan_cap =
        max_entities.unwrap_or(DEFAULT_OKF_MAX_ENTITY_EDGES_SCAN).clamp(1, DEFAULT_OKF_MAX_ENTITY_EDGES_SCAN);
    let has_as_of = as_of.map(str::trim).is_some_and(|s| !s.is_empty());

    // 1. Collect visible memory notes (strictly scoped via ReadScope, count_access = false).
    //    Probe with `note_cap + 1` (at most 200, within `search::list`'s 1..=200 clamp)
    //    so overflow is detected explicitly rather than silently dropped.
    if include_docs {
        let mem_scope = ua_memory::scope::ReadScope::resolve(ctx.hub.db(), &ctx.caller).await?;
        let listed = ua_memory::search::list(
            ctx.hub.db(),
            ctx.hub.cfg(),
            &mem_scope,
            ua_memory::search::ListRequest {
                tag: None,
                limit: Some((note_cap + 1) as i64),
                include_expired: false,
                author: None,
                tags: None,
                knowledge_tier: None,
            },
        )
        .await?;
        if let Some(items) = listed.get("items").and_then(Value::as_array) {
            if items.len() > note_cap {
                supplement.truncation.notes = true;
                if has_as_of {
                    supplement.truncation.as_of_note_window = true;
                }
            }
            for item in items.iter().take(note_cap) {
                let Some(id) = item.get("id").and_then(Value::as_str) else { continue };
                let full = match ua_memory::search::get(
                    ctx.hub.db(),
                    ctx.hub.cfg(),
                    &mem_scope,
                    ua_memory::search::GetRequest {
                        id: id.to_string(),
                        as_of: as_of.map(str::to_string),
                        include_versions: false,
                        count_access: false,
                    },
                )
                .await
                {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let title = full
                    .get("title")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(id)
                    .to_string();
                let content = full.get("content").and_then(Value::as_str).unwrap_or("").to_string();
                let tags = full
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default();
                let created_at = full
                    .get("created_at")
                    .and_then(Value::as_str)
                    .unwrap_or("1970-01-01T00:00:00Z")
                    .to_string();
                let updated_at =
                    full.get("updated_at").and_then(Value::as_str).unwrap_or(&created_at).to_string();
                let valid_to = full.get("valid_to").and_then(Value::as_str).map(str::to_string);
                let author = full
                    .get("author")
                    .and_then(Value::as_str)
                    .or_else(|| full.get("owner_id").and_then(Value::as_str))
                    .map(str::to_string);
                let author_kind =
                    full.get("owner_type").and_then(Value::as_str).unwrap_or("agent").to_string();
                let evidence_refs = full
                    .get("evidence_refs")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default();
                let superseded_by_id = full.get("superseded_by").and_then(Value::as_str).map(str::to_string);
                let mut verifications = Vec::new();
                if full.get("knowledge_tier").and_then(Value::as_str) == Some("canonical")
                    && full.get("owner_verified").and_then(Value::as_bool) == Some(true)
                    && let Some(a) = &author
                {
                    let actor =
                        if author_kind == "human" { format!("human:{a}") } else { format!("process:{a}") };
                    verifications.push((actor, updated_at.clone()));
                }
                supplement.notes.push(OkfNoteInput {
                    id: id.to_string(),
                    title,
                    content,
                    tags,
                    created_at,
                    updated_at,
                    valid_to,
                    author,
                    author_kind,
                    verifications,
                    evidence_refs,
                    superseded_by_id,
                    edges: Vec::new(),
                });
            }
        }
    }

    // 2. Collect visible non-fact typed edges (#3120 per-link filtered),
    //    indexed vault Wiki nodes, and org-scoped KG ledger events.
    let vault_opt = if include_docs { crate::families::vault::vault(ctx).ok() } else { None };
    let org = org_id.to_string();
    let scope_owned = scope.clone();
    let as_of_norm = match as_of.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ts) => ua_graph::normalize_timestamp(ts, "as_of")?,
        None => ua_core::time::now(),
    };
    let note_ids: Vec<String> = supplement.notes.iter().map(|n| n.id.clone()).collect();
    let event_reader = crate::families::events::EventReader::new(ctx.hub.cfg(), &ctx.caller);

    let (entity_edges, note_edges_map, wiki_nodes, log_entries, db_trunc) = ctx
        .hub
        .db()
        .read_mut_async(move |conn| {
            use ua_store::graph::{AdjacencyQuery, EdgeDirection, EdgeFilter, GraphRead, SqliteGraph};

            let mut trunc = ua_graph::okf::OkfTruncation::default();
            let edge_kinds = vec![
                "supersedes".to_string(),
                "contradicts".to_string(),
                "derives".to_string(),
                "refers_to".to_string(),
                "links_to".to_string(),
                "about".to_string(),
                "evidence".to_string(),
            ];

            // Visible entity non-fact edges (strictly per-link filtered by VisibilityScope).
            let mut entity_edges: std::collections::BTreeMap<String, Vec<OkfTypedEdgeInput>> =
                std::collections::BTreeMap::new();
            let mut entities =
                ua_store::kg::list_visible_entities(conn, &org, &scope_owned, entity_scan_cap + 1)?;
            if entities.len() > entity_scan_cap {
                entities.truncate(entity_scan_cap);
                trunc.entity_edges = true;
            }
            let mut visible_node_ids: std::collections::HashSet<String> =
                std::collections::HashSet::with_capacity(entities.len());
            let mut visible_ext_ids: std::collections::HashSet<String> =
                std::collections::HashSet::with_capacity(entities.len());
            {
                let mut repo = SqliteGraph::new(conn);
                for ent in &entities {
                    visible_node_ids.insert(ent.node.id.clone());
                    visible_ext_ids.insert(ent.node.external_id.clone());
                    let mut adj = repo.adjacent_edges(&AdjacencyQuery {
                        org_id: org.clone(),
                        node_id: ent.node.id.clone(),
                        direction: EdgeDirection::Out,
                        filter: EdgeFilter {
                            as_of: as_of_norm.clone(),
                            edge_kinds: edge_kinds.clone(),
                            node_kinds: Vec::new(),
                            include_proposed,
                        },
                        scope: scope_owned.clone(),
                        limit: DEFAULT_OKF_MAX_EDGES_PER_NODE + 1,
                        cursor: None,
                    })?;
                    if adj.len() > DEFAULT_OKF_MAX_EDGES_PER_NODE {
                        adj.truncate(DEFAULT_OKF_MAX_EDGES_PER_NODE);
                        trunc.entity_edges = true;
                    }
                    if !adj.is_empty() {
                        let list = adj
                            .into_iter()
                            .map(|a| OkfTypedEdgeInput {
                                kind: a.edge.kind,
                                target_kind: a.neighbor.kind,
                                target_external_id: a.neighbor.external_id.clone(),
                                target_label: a.neighbor.display_label.unwrap_or(a.neighbor.external_id),
                            })
                            .collect();
                        entity_edges.insert(ent.node.external_id.clone(), list);
                    }
                }
            }

            // Visible outgoing edges on exported memory notes.
            let mut note_edges_map: std::collections::HashMap<String, Vec<OkfTypedEdgeInput>> =
                std::collections::HashMap::new();
            {
                let mut repo = SqliteGraph::new(conn);
                for nid in &note_ids {
                    if let Some(node) = repo.get_node_by_external(&org, "memory_note", nid, &scope_owned)? {
                        let mut adj = repo.adjacent_edges(&AdjacencyQuery {
                            org_id: org.clone(),
                            node_id: node.id,
                            direction: EdgeDirection::Out,
                            filter: EdgeFilter {
                                as_of: as_of_norm.clone(),
                                edge_kinds: edge_kinds.clone(),
                                node_kinds: Vec::new(),
                                include_proposed,
                            },
                            scope: scope_owned.clone(),
                            limit: DEFAULT_OKF_MAX_EDGES_PER_NODE + 1,
                            cursor: None,
                        })?;
                        if adj.len() > DEFAULT_OKF_MAX_EDGES_PER_NODE {
                            adj.truncate(DEFAULT_OKF_MAX_EDGES_PER_NODE);
                            trunc.note_edges = true;
                        }
                        if !adj.is_empty() {
                            let list = adj
                                .into_iter()
                                .map(|a| OkfTypedEdgeInput {
                                    kind: a.edge.kind,
                                    target_kind: a.neighbor.kind,
                                    target_external_id: a.neighbor.external_id.clone(),
                                    target_label: a.neighbor.display_label.unwrap_or(a.neighbor.external_id),
                                })
                                .collect();
                            note_edges_map.insert(nid.clone(), list);
                        }
                    }
                }
            }

            // Indexed vault_note nodes (default org only, when vault is configured).
            let mut wiki_nodes: Vec<(String, String, Option<String>, Vec<OkfTypedEdgeInput>)> = Vec::new();
            if include_docs && org == ua_core::DEFAULT_ORG {
                let raw_vault_nodes = ua_store::kg::live_vault_note_nodes(conn, ua_core::DEFAULT_ORG)?;
                let mut repo = SqliteGraph::new(conn);
                for vn in raw_vault_nodes {
                    let Some(node) = repo.get_node_by_external(
                        ua_core::DEFAULT_ORG,
                        "vault_note",
                        &vn.external_id,
                        &scope_owned,
                    )?
                    else {
                        continue;
                    };
                    if wiki_nodes.len() >= wiki_cap {
                        trunc.wiki_pages = true;
                        break;
                    }
                    let mut adj = repo.adjacent_edges(&AdjacencyQuery {
                        org_id: ua_core::DEFAULT_ORG.to_string(),
                        node_id: node.id.clone(),
                        direction: EdgeDirection::Out,
                        filter: EdgeFilter {
                            as_of: as_of_norm.clone(),
                            edge_kinds: edge_kinds.clone(),
                            node_kinds: Vec::new(),
                            include_proposed,
                        },
                        scope: scope_owned.clone(),
                        limit: DEFAULT_OKF_MAX_EDGES_PER_NODE + 1,
                        cursor: None,
                    })?;
                    if adj.len() > DEFAULT_OKF_MAX_EDGES_PER_NODE {
                        adj.truncate(DEFAULT_OKF_MAX_EDGES_PER_NODE);
                        trunc.wiki_edges = true;
                    }
                    let edges = adj
                        .into_iter()
                        .map(|a| OkfTypedEdgeInput {
                            kind: a.edge.kind,
                            target_kind: a.neighbor.kind,
                            target_external_id: a.neighbor.external_id.clone(),
                            target_label: a.neighbor.display_label.unwrap_or(a.neighbor.external_id),
                        })
                        .collect();
                    let title = node.display_label.unwrap_or_else(|| vn.external_id.clone());
                    wiki_nodes.push((vn.external_id, title, Some(node.updated_at), edges));
                }
            }

            // Org-scoped KG ledger events for `log.md` via EventReader, strictly
            // scoped to `org` and hiding any event touching a node/entity outside
            // the caller's visibility.
            let raw_log_limit = (log_cap + 1).clamp(201, 1000);
            let page = event_reader.query(
                conn,
                &ua_store::ledger::EventQuery {
                    channels: None,
                    channel_prefix: Some("agent.kg.".to_string()),
                    since: None,
                    after_ulid: None,
                    after_seq: None,
                    originator: None,
                    item_id: None,
                    limit: Some(raw_log_limit),
                    with_liveness: false,
                },
            )?;
            let raw_hit_cap = page.events.len() >= raw_log_limit;
            let mut log_entries: Vec<OkfLogEntry> = Vec::new();
            let mut repo = SqliteGraph::new(conn);
            for ev in page.events {
                if ev.org_id != org || ev.created_at.as_str() > as_of_norm.as_str() {
                    continue;
                }
                let is_org_level = matches!(
                    ev.channel.as_str(),
                    "agent.kg.ontology_proposed"
                        | "agent.kg.ontology_published"
                        | "agent.kg.imported"
                        | "agent.kg.communities_rebuilt"
                );
                if !is_org_level {
                    let mut all_visible = true;
                    let mut checked_any = false;
                    for key in ["node_id", "entity_id", "subject_id", "object_id", "survivor_id", "merged_id"]
                    {
                        if let Some(id) = ev.payload.get(key).and_then(Value::as_str) {
                            checked_any = true;
                            if !visible_node_ids.contains(id)
                                && repo.get_node_by_id(&org, id, &scope_owned)?.is_none()
                            {
                                all_visible = false;
                                break;
                            }
                        }
                    }
                    if all_visible && let Some(ext) = ev.payload.get("external_id").and_then(Value::as_str) {
                        checked_any = true;
                        if !visible_ext_ids.contains(ext)
                            && repo.get_node_by_external(&org, "entity", ext, &scope_owned)?.is_none()
                        {
                            all_visible = false;
                        }
                    }
                    if !all_visible
                        || (!checked_any
                            && ev.payload.get("visibility").and_then(Value::as_str) == Some("private"))
                    {
                        continue;
                    }
                }
                if log_entries.len() >= log_cap {
                    trunc.log_entries = true;
                    break;
                }
                let summary = ev
                    .payload
                    .get("predicate")
                    .or_else(|| ev.payload.get("name"))
                    .or_else(|| ev.payload.get("class"))
                    .or_else(|| ev.payload.get("format"))
                    .and_then(Value::as_str)
                    .unwrap_or("recorded")
                    .to_string();
                log_entries.push(OkfLogEntry {
                    at: ev.created_at,
                    channel: ev.channel,
                    summary,
                    actor: ev.originator,
                });
            }
            if raw_hit_cap {
                trunc.log_entries = true;
            }

            Ok((entity_edges, note_edges_map, wiki_nodes, log_entries, trunc))
        })
        .await?;

    supplement.entity_edges = entity_edges;
    supplement.log_entries = log_entries;
    supplement.truncation.entity_edges |= db_trunc.entity_edges;
    supplement.truncation.note_edges |= db_trunc.note_edges;
    supplement.truncation.wiki_pages |= db_trunc.wiki_pages;
    supplement.truncation.wiki_edges |= db_trunc.wiki_edges;
    supplement.truncation.log_entries |= db_trunc.log_entries;
    for note in &mut supplement.notes {
        if let Some(edges) = note_edges_map.get(&note.id) {
            note.edges = edges.clone();
        }
    }

    // 3. Read vault Wiki files read-only (never mutating the vault on disk).
    if let Some(v) = vault_opt {
        for (rel, title, updated_at, edges) in wiki_nodes {
            let Ok(path) = v.resolve(&rel) else { continue };
            let Some(body) = crate::families::vault::read_text_lossy(&v.root, &path, 256 * 1024) else {
                continue;
            };
            supplement.wiki_pages.push(OkfWikiInput {
                path: rel,
                title,
                body,
                updated_at,
                tags: Vec::new(),
                edges,
            });
        }
    }

    Ok(supplement)
}

async fn handle_import(ctx: ToolCtx, a: KgImportArgs) -> UaResult<Value> {
    let format = match a.format.as_deref() {
        None => ImportFormat::JsonLd,
        Some(f) => ImportFormat::parse(f)?,
    };
    let (principal, kind) = verified_writer(&ctx)?;
    let default_visibility = match a.visibility.as_deref().map(str::trim) {
        None | Some("") | Some("org") => Visibility::Org,
        Some("private") => Visibility::Private,
        Some(other) => {
            return Err(UaError::invalid(format!(
                "visibility must be \"org\" or \"private\", not {other:?}"
            )));
        }
    };
    let (owner_type, owner_id) = match verified_label(&ctx.caller) {
        Some(label) => {
            let owner = if person(&ctx.caller) { OwnerType::Human } else { OwnerType::Agent };
            (Some(owner), Some(label.to_string()))
        }
        None => (None, None),
    };
    if default_visibility == Visibility::Private && owner_id.is_none() {
        return Err(UaError::denied(
            "unverified_identity",
            "private imported entities need a verified caller",
        ));
    }
    let payload = match a.data {
        Value::String(s) => ImportPayload::Text(s),
        other => ImportPayload::Json(other),
    };
    let dry_run = a.dry_run.unwrap_or(true);
    let org_id = ctx.caller.org_id.clone();
    let scope = caller_scope(&ctx);
    let max_nodes_per_org = ctx.hub.cfg().graph_max_nodes_per_org;
    let ctx2 = ctx.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            let curator = ua_org::authz::require_org_operator(
                tx,
                ctx2.hub.cfg(),
                &ctx2.caller,
                ua_org::authz::OrgRole::OrgAdmin,
                &org_id,
            )
            .is_ok();
            let can_publish_ontology =
                ua_org::authz::require_org_operator_authority(tx, ctx2.hub.cfg(), &ctx2.caller, &org_id)
                    .is_ok();
            let report = interchange::import_graph(
                tx,
                ImportRequest {
                    org_id: org_id.clone(),
                    format,
                    payload,
                    dry_run,
                    publish_ontology: a.publish_ontology,
                    source_ref: a.source_ref,
                    default_visibility,
                    owner_type,
                    owner_id,
                    writer_principal: principal,
                    writer_kind: kind,
                    scope,
                    curator,
                    can_publish_ontology,
                    max_nodes_per_org,
                },
            )?;
            Ok(json!(report))
        })
        .await
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "kg_ontology_get",
            "List the knowledge-graph vocabulary of the caller's organization: the built-in core classes and predicates plus the organization's own (drafts included by default, retired excluded). Returns {classes, predicates}.",
            handle_get,
        )
        .family(FAMILY)
        .read_only(),
    );
    r.add(
        tool(
            "kg_ontology_propose",
            "Propose a knowledge-graph class or predicate for the caller's organization as a draft, or revise an existing draft of the same name. Drafts are not usable for facts until published. Published and core definitions cannot be changed.",
            handle_propose,
        )
        .family(FAMILY),
    );
    r.add(
        tool(
            "kg_ontology_publish",
            "Publish a draft knowledge-graph class or predicate in the caller's organization, freezing it. Needs operator authority in the organization (a verified human operator or the organization's owner); the classes it names must already be published.",
            handle_publish,
        )
        .family(FAMILY),
    );
    r.add(
        tool(
            "kg_entity_get",
            "Read one knowledge-graph entity of the caller's organization by node id or external id (`<Class>:<ULID>`): its class and class ancestry, label, aliases and keys. A merged entity resolves to its survivor (`resolved_from` names the id asked for).",
            handle_entity_get,
        )
        .family(FAMILY)
        .read_only(),
    );
    r.add(
        tool(
            "kg_entity_upsert",
            "Resolve a described entity in the caller's organization, or create it. A live key names the entity outright; otherwise exactly one visible entity of the same class with the same normalised label or alias is a match. A match gains the names it lacked; otherwise a new entity is created, and same-class entities whose names matched are returned as `candidates` to merge. Returns {entity, tier, created, names_added, candidates}.",
            handle_entity_upsert,
        )
        .family(FAMILY),
    );
    r.add(
        tool(
            "kg_entity_merge",
            "Merge one knowledge-graph entity of the caller's organization into another. Needs reviewer authority (operator, or an organization owner/admin). Both must be visible, of related classes, with the same visibility; every fact moved must be visible to the caller (`merge_scope_denied` otherwise). Writes a `same_as` edge, points the merged entity at the survivor (its ids keep resolving there), moves its names and its facts (closed and re-written with their sources). Reversible with `kg_entity_unmerge`. Returns {merge_id, survivor_id, merged_id, names_moved, facts_moved, literals_moved, facts_closed, collapsed}.",
            handle_entity_merge,
        )
        .family(FAMILY),
    );
    r.add(
        tool(
            "kg_entity_unmerge",
            "Undo the merge of a knowledge-graph entity in the caller's organization. Needs reviewer authority (operator, or an organization owner/admin). Closes the `same_as` edge and writes the entity's names and facts back on it as new rows; facts closed since the merge stay closed, and facts asserted on the survivor since stay there. Returns {merge_id, entity_id, survivor_id, names_restored, facts_restored, literals_restored, facts_kept_closed, redirects_restored}.",
            handle_entity_unmerge,
        )
        .family(FAMILY),
    );
    r.add(
        tool(
            "kg_fact_assert",
            "Assert a knowledge-graph fact about a visible entity: a published predicate, an entity object or a literal value validated against the predicate's domain, range and datatype, optional world time and evidence sources. Operator authority (or an organization owner/admin) and predicates with `auto_accept` write an active fact; other callers write a proposed fact for review. Confidence is given directly or computed as noisy-or over sources (capped at 0.99 for model extraction). A `cardinality = one` conflict invalidates an older-world-time active fact bitemporally or routes a proposed `contradicts` edge / proposed fact. Returns {fact, invalidated, contradiction, contradiction_edge_id}.",
            handle_fact_assert,
        )
        .family(FAMILY),
    );
    r.add(
        tool(
            "kg_fact_review",
            "Accept or reject a proposed knowledge-graph fact in the caller's organization. Needs reviewer authority (operator, or an organization owner/admin); a reviewer cannot review a fact they asserted. Acceptance closes the proposed row and writes an active successor row with its live sources copied; rejection closes the proposed row (`agent.kg.fact_invalidated`). Returns {decision, fact, accepted_from}.",
            handle_fact_review,
        )
        .family(FAMILY),
    );
    r.add(
        tool(
            "kg_facts",
            "Read knowledge-graph facts of the caller's organization, filtered by subject, predicate, object, literal value, record time (`as_of`) and world time (`world_at`). Only facts whose endpoints are visible are returned; source rows are visible only when their episode node is visible, and a fact whose sources are all hidden is hidden. Returns {facts}.",
            handle_facts,
        )
        .family(FAMILY)
        .read_only(),
    );
    r.add(
        tool(
            "kg_search",
            "Search the caller organization's knowledge graph across lexical (alias FTS5 + rendered fact sentences), optional semantic embeddings, and bounded Personalized PageRank over visible facts, fused with Reciprocal Rank Fusion. Caps: 200 candidates per leg, 50 results. With `explain = true`, returns the shortest visible path from a matched seed and visible evidence per hop inside a fresh untrusted fence.",
            handle_search,
        )
        .family(FAMILY)
        .read_only(),
    );
    r.add(
        tool(
            "kg_path",
            "Find an explainable shortest path between two visible knowledge-graph entities over visible facts (bounded bidirectional BFS, up to 6 hops), honoring `predicates`, `world_at`, `as_of`, hub cutoffs, and live-source evidence visibility at every hop. Returns {found, from, to, hops, path, fenced_evidence, fence_marker, truncated}.",
            handle_path,
        )
        .family(FAMILY)
        .read_only(),
    );
    r.add(
        tool(
            "kg_entity_timeline",
            "Return visible knowledge-graph facts touching an entity (outgoing, incoming, and literal), ordered chronologically by world time (`world_from`, `world_to`, `valid_from`). Honors `predicates`, `as_of`, `include_proposed`, and endpoint/evidence visibility.",
            handle_entity_timeline,
        )
        .family(FAMILY)
        .read_only(),
    );
    r.add(
        tool(
            "kg_export",
            "Export the caller organization's (or a single class subtree's) published ontology, visible entities, live aliases/keys, visible bitemporal facts and visible evidence references as JSON-LD (with PROV-O provenance), Apache Ossie 0.1.1 vocabulary YAML/JSON (`ossie_yaml` / `ossie_json`), RDF Turtle (`turtle`, export-only), or Open Knowledge Format v0.3 bundle (`okf`, Markdown+YAML files including visible memory notes, Wiki pages with export-only wikilink conversion, `x-ua-edges`, per-directory `index.md`, and `log.md`). Strictly honors entity, note, source, and per-link visibility.",
            handle_export,
        )
        .family(FAMILY)
        .read_only(),
    );
    r.add(
        tool(
            "kg_import",
            "Import knowledge-graph records from JSON-LD (`jsonld`), newline-delimited JSON (`jsonl` with `class`, `predicate`, `entity`, `alias`, `fact` records), or Open Knowledge Format v0.3 bundle (`okf`, `{files: {path: markdown}}`) into the caller's organization. Defaults to `dry_run = true` and returns `{dry_run, format, created, merged, dropped, warnings}`. Resolves entities via tiers 1-2, stamps `source_kind = 'import'`, accepts historical `valid_from <= now`, tolerates unknown OKF types/keys/broken links per OKF §11, and requires operator authority plus `publish_ontology = true` to publish custom ontology definitions.",
            handle_import,
        )
        .family(FAMILY),
    );
}
