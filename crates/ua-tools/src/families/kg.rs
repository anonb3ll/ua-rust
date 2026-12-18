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
//! Every call binds `org_id` from `ctx.caller.org_id`; no argument names an
//! organization.

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_graph::entity::{self, EntityInput, EntityWriter, ResolveRequest};
use ua_graph::ontology::{
    self, Cardinality, ClassDraft, DefinitionKind, Lifecycle, ListFilter, PredicateDraft, Writer,
};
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
}
