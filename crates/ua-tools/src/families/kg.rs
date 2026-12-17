//! Knowledge-layer tools (`docs/knowledge-graph.md`), slice K1: the ontology
//! registry.
//!
//! - `kg_ontology_get` (read-only): the caller organization's vocabulary, the
//!   core pack plus its own classes and predicates.
//! - `kg_ontology_propose`: create or revise a draft class or predicate.
//! - `kg_ontology_publish`: publish a draft. Needs operator authority in the
//!   organization (a verified human operator, or the organization's owner).
//!
//! Every call binds `org_id` from `ctx.caller.org_id`; no argument names an
//! organization.

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_graph::ontology::{
    self, Cardinality, ClassDraft, DefinitionKind, Lifecycle, ListFilter, PredicateDraft, Writer,
};
use ua_store::Part;

use super::graph_store::verified_writer;
use crate::registry::{Registry, ToolCtx, tool};

const FAMILY: &str = "kg";

/// Schema parts of the knowledge layer, registered after every part before
/// them on `main`: the graph rebuild, then the ontology registry and its
/// organization triggers.
pub fn schema_parts() -> Vec<Part> {
    vec![
        ua_store::kg::KNOWLEDGE_COLUMNS.into(),
        ua_store::kg::ONTOLOGY_SCHEMA.into(),
        ua_store::kg::ONTOLOGY_TENANT_PART.into(),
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
}
