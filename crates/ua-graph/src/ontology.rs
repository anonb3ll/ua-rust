//! The ontology registry of the knowledge layer (`docs/knowledge-graph.md`,
//! "Ontology registry", slice K1).
//!
//! An organization's vocabulary is the built-in **core pack** (served from
//! [`CORE_CLASSES`] and [`CORE_PREDICATES`], identical for every
//! organization and never stored) plus the classes and predicates the
//! organization defines in `kg_classes` / `kg_predicates`. A definition is a
//! `draft` until an operator publishes it; only published definitions are
//! accepted by [`published_class`] and [`published_predicate`], so a typo or
//! an unreviewed draft cannot split traversals.
//!
//! Authority (who may publish) is checked in `ua-tools` before calling here.

use std::collections::{BTreeMap, HashSet};

use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Value, json};
use ua_core::{DEFAULT_ORG, UaError, UaResult};
use ua_store::WriteTx;
use ua_store::graph::GraphRepo;
use ua_store::kg::{self, KgClassRow, KgPredicateRow};
use ulid::Ulid;

use crate::types::{AssertedByKind, PrincipalId};

/// Ledger channel for a proposed (new or revised) draft definition.
pub const EVENT_ONTOLOGY_PROPOSED: &str = "agent.kg.ontology_proposed";
/// Ledger channel for a published definition.
pub const EVENT_ONTOLOGY_PUBLISHED: &str = "agent.kg.ontology_published";

/// Root of the class tree.
pub const ROOT_CLASS: &str = "Thing";
/// Maximum class depth below [`ROOT_CLASS`] (the root is depth 0).
pub const MAX_CLASS_DEPTH: usize = 8;
/// Maximum class rows (any state) one organization may hold.
pub const MAX_ORG_CLASSES: i64 = 500;
/// Maximum predicate rows (any state) one organization may hold.
pub const MAX_ORG_PREDICATES: i64 = 1_000;
/// Maximum UTF-8 byte length of a definition's description.
pub const MAX_DESCRIPTION_BYTES: usize = 2_000;
/// Maximum byte length of a class or predicate name.
pub const MAX_NAME_BYTES: usize = 64;

/// Datatypes a literal-valued predicate may range over.
pub const DATATYPES: [&str; 7] = ["string", "integer", "decimal", "boolean", "date", "url", "json"];

/// A core class: `(name, parent, description)`. The root's parent is itself.
pub const CORE_CLASSES: &[(&str, &str, &str)] = &[
    ("Thing", "Thing", "Anything the graph can describe."),
    ("Actor", "Thing", "Someone or something that acts."),
    ("Person", "Actor", "A human."),
    ("Agent", "Actor", "A software agent registered with the hub."),
    ("Team", "Actor", "A group of actors working together."),
    ("Organization", "Actor", "A company, institution or other organization."),
    ("Work", "Thing", "A unit of work."),
    ("Project", "Work", "A body of work with a goal."),
    ("Task", "Work", "A task on the hub's task list."),
    ("Goal", "Work", "A goal on the hub."),
    ("Plan", "Work", "A plan on the hub."),
    ("Run", "Work", "An execution attempt (dispatch, workflow, session)."),
    ("Deliverable", "Work", "A produced artifact under review."),
    ("Artifact", "Thing", "A document-like thing."),
    ("Document", "Artifact", "A document, page or file."),
    ("Repository", "Artifact", "A source code repository."),
    ("MemoryNote", "Artifact", "A memory note on the hub."),
    ("VaultNote", "Artifact", "A note in the vault."),
    ("Skill", "Artifact", "An agent skill."),
    ("Service", "Thing", "A running system that others depend on."),
    ("Tool", "Thing", "A tool, library or product that is used."),
    ("Concept", "Thing", "An idea, topic or term."),
    ("Decision", "Thing", "A decision that was made."),
    ("Event", "Thing", "Something that happened at a time."),
    ("Place", "Thing", "A location, region or site."),
];

/// A core predicate.
#[derive(Debug, Clone, Copy)]
pub struct CorePredicate {
    pub name: &'static str,
    pub inverse_name: Option<&'static str>,
    pub domain: &'static str,
    /// `Ok(class)` for an entity-valued predicate, `Err(datatype)` for a
    /// literal-valued one.
    pub range: Result<&'static str, &'static str>,
    pub cardinality: Cardinality,
    pub temporal: bool,
    pub symmetric: bool,
    pub lifecycle: Lifecycle,
    pub description: &'static str,
}

// One positional row per core predicate keeps the table below readable.
#[allow(clippy::too_many_arguments)]
const fn cp(
    name: &'static str,
    inverse_name: Option<&'static str>,
    domain: &'static str,
    range: Result<&'static str, &'static str>,
    cardinality: Cardinality,
    temporal: bool,
    lifecycle: Lifecycle,
    description: &'static str,
) -> CorePredicate {
    CorePredicate {
        name,
        inverse_name,
        domain,
        range,
        cardinality,
        temporal,
        symmetric: false,
        lifecycle,
        description,
    }
}

/// The core predicates. Every one ships with `auto_accept = false`
/// (K0 ruling 2).
pub const CORE_PREDICATES: &[CorePredicate] = &[
    cp(
        "works_on",
        Some("has_contributor"),
        "Actor",
        Ok("Work"),
        Cardinality::Many,
        true,
        Lifecycle::Topical,
        "The actor works on the work.",
    ),
    cp(
        "owns",
        Some("owned_by"),
        "Actor",
        Ok("Thing"),
        Cardinality::Many,
        true,
        Lifecycle::Topical,
        "The actor is responsible for the thing.",
    ),
    cp(
        "part_of",
        Some("has_part"),
        "Thing",
        Ok("Thing"),
        Cardinality::Many,
        true,
        Lifecycle::Topical,
        "The subject is a component of the object.",
    ),
    cp(
        "depends_on_service",
        Some("required_by"),
        "Thing",
        Ok("Service"),
        Cardinality::Many,
        true,
        Lifecycle::Topical,
        "The subject needs the service to work.",
    ),
    cp(
        "located_in",
        Some("location_of"),
        "Thing",
        Ok("Place"),
        Cardinality::One,
        true,
        Lifecycle::Topical,
        "The subject is in the place.",
    ),
    cp(
        "decided",
        Some("decided_by"),
        "Actor",
        Ok("Decision"),
        Cardinality::Many,
        false,
        Lifecycle::Lineage,
        "The actor made the decision.",
    ),
    cp(
        "about",
        Some("subject_of"),
        "Artifact",
        Ok("Thing"),
        Cardinality::Many,
        false,
        Lifecycle::Topical,
        "The artifact is about the thing.",
    ),
    cp(
        "uses",
        Some("used_by"),
        "Thing",
        Ok("Tool"),
        Cardinality::Many,
        true,
        Lifecycle::Topical,
        "The subject uses the tool.",
    ),
    cp(
        "reports_to",
        Some("manages"),
        "Person",
        Ok("Person"),
        Cardinality::One,
        true,
        Lifecycle::Topical,
        "The person reports to the other person.",
    ),
    cp(
        "homepage",
        None,
        "Thing",
        Err("url"),
        Cardinality::One,
        false,
        Lifecycle::Topical,
        "The thing's main web address.",
    ),
    cp(
        "started_on",
        None,
        "Work",
        Err("date"),
        Cardinality::One,
        false,
        Lifecycle::Topical,
        "The date the work started.",
    ),
];

/// A predicate's cardinality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cardinality {
    /// At most one live object per subject at a given world time.
    One,
    Many,
}

impl Cardinality {
    pub const fn as_str(self) -> &'static str {
        match self {
            Cardinality::One => "one",
            Cardinality::Many => "many",
        }
    }

    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw.trim() {
            "one" => Ok(Self::One),
            "many" => Ok(Self::Many),
            other => Err(UaError::invalid(format!("cardinality must be \"one\" or \"many\", not {other:?}"))),
        }
    }
}

/// Whether topical retirement may close a predicate's facts (`docs/graph.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    Topical,
    Lineage,
}

impl Lifecycle {
    pub const fn as_str(self) -> &'static str {
        match self {
            Lifecycle::Topical => "topical",
            Lifecycle::Lineage => "lineage",
        }
    }

    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw.trim() {
            "topical" => Ok(Self::Topical),
            "lineage" => Ok(Self::Lineage),
            other => {
                Err(UaError::invalid(format!("lifecycle must be \"topical\" or \"lineage\", not {other:?}")))
            }
        }
    }
}

/// A class as callers see it: core or organization-defined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClassView {
    pub id: String,
    pub name: String,
    pub parent: String,
    pub description: String,
    /// `core` or `org`.
    pub source: &'static str,
    pub state: String,
    pub revision: i64,
}

/// A predicate as callers see it: core or organization-defined.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PredicateView {
    pub id: String,
    pub name: String,
    pub inverse_name: Option<String>,
    pub domain: String,
    pub range_class: Option<String>,
    pub range_datatype: Option<String>,
    pub cardinality: String,
    pub temporal: bool,
    pub symmetric: bool,
    pub lifecycle: String,
    pub auto_accept: bool,
    pub description: String,
    /// `core` or `org`.
    pub source: &'static str,
    pub state: String,
    pub revision: i64,
}

fn core_class_view(c: &(&str, &str, &str)) -> ClassView {
    ClassView {
        id: format!("core:{}", c.0),
        name: c.0.to_string(),
        parent: c.1.to_string(),
        description: c.2.to_string(),
        source: "core",
        state: "published".to_string(),
        revision: 1,
    }
}

fn core_predicate_view(p: &CorePredicate) -> PredicateView {
    PredicateView {
        id: format!("core:{}", p.name),
        name: p.name.to_string(),
        inverse_name: p.inverse_name.map(str::to_string),
        domain: p.domain.to_string(),
        range_class: p.range.ok().map(str::to_string),
        range_datatype: p.range.err().map(str::to_string),
        cardinality: p.cardinality.as_str().to_string(),
        temporal: p.temporal,
        symmetric: p.symmetric,
        lifecycle: p.lifecycle.as_str().to_string(),
        auto_accept: false,
        description: p.description.to_string(),
        source: "core",
        state: "published".to_string(),
        revision: 1,
    }
}

fn org_class_view(r: KgClassRow) -> ClassView {
    ClassView {
        id: r.id,
        name: r.name,
        parent: r.parent_name,
        description: r.description,
        source: "org",
        state: r.state,
        revision: r.revision,
    }
}

fn org_predicate_view(r: KgPredicateRow) -> PredicateView {
    PredicateView {
        id: r.id,
        name: r.name,
        inverse_name: r.inverse_name,
        domain: r.domain_class,
        range_class: r.range_class,
        range_datatype: r.range_datatype,
        cardinality: r.cardinality,
        temporal: r.temporal,
        symmetric: r.symmetric,
        lifecycle: r.lifecycle,
        auto_accept: r.auto_accept,
        description: r.description,
        source: "org",
        state: r.state,
        revision: r.revision,
    }
}

fn core_class(name: &str) -> Option<&'static (&'static str, &'static str, &'static str)> {
    CORE_CLASSES.iter().find(|c| c.0 == name)
}

fn core_predicate(name: &str) -> Option<&'static CorePredicate> {
    CORE_PREDICATES.iter().find(|p| p.name == name)
}

fn core_predicate_by_inverse(name: &str) -> Option<&'static CorePredicate> {
    CORE_PREDICATES.iter().find(|p| p.inverse_name == Some(name))
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

/// What [`list`] returns.
#[derive(Debug, Clone, Default, Serialize)]
pub struct OntologyListing {
    pub classes: Vec<ClassView>,
    pub predicates: Vec<PredicateView>,
}

/// Filters for [`list`].
#[derive(Debug, Clone, Default)]
pub struct ListFilter {
    /// Only this name (class or predicate).
    pub name: Option<String>,
    pub include_classes: bool,
    pub include_predicates: bool,
    pub include_drafts: bool,
    pub include_retired: bool,
}

/// The vocabulary of `org_id`: the core pack, then the organization's own
/// definitions, each sorted by name.
pub fn list(conn: &Connection, org_id: &str, f: &ListFilter) -> UaResult<OntologyListing> {
    let keep_state = |state: &str| match state {
        "published" => true,
        "draft" => f.include_drafts,
        "retired" => f.include_retired,
        _ => false,
    };
    let keep_name = |name: &str| f.name.as_deref().is_none_or(|n| n == name);
    let mut out = OntologyListing::default();
    if f.include_classes {
        out.classes.extend(CORE_CLASSES.iter().filter(|c| keep_name(c.0)).map(core_class_view));
        out.classes.extend(
            kg::list_classes(conn, org_id)?
                .into_iter()
                .filter(|r| keep_state(&r.state) && keep_name(&r.name))
                .map(org_class_view),
        );
    }
    if f.include_predicates {
        out.predicates.extend(CORE_PREDICATES.iter().filter(|p| keep_name(p.name)).map(core_predicate_view));
        out.predicates.extend(
            kg::list_predicates(conn, org_id)?
                .into_iter()
                .filter(|r| keep_state(&r.state) && keep_name(&r.name))
                .map(org_predicate_view),
        );
    }
    Ok(out)
}

/// The published class `name` of `org_id` (core or organization-defined).
/// A draft, retired or unknown name is refused `unknown_class`.
pub fn published_class(conn: &Connection, org_id: &str, name: &str) -> UaResult<ClassView> {
    if let Some(c) = core_class(name) {
        return Ok(core_class_view(c));
    }
    match kg::find_class(conn, org_id, name)? {
        Some(r) if r.state == "published" => Ok(org_class_view(r)),
        Some(r) => Err(UaError::invalid_code(
            "unknown_class",
            format!("class {name:?} is {}, not published", r.state),
        )),
        None => Err(UaError::invalid_code("unknown_class", format!("no class named {name:?}"))),
    }
}

/// The published predicate `name` of `org_id` (core or organization-defined).
/// A draft, retired or unknown name is refused `unknown_predicate`, so a fact
/// can only be written with a reviewed vocabulary.
pub fn published_predicate(conn: &Connection, org_id: &str, name: &str) -> UaResult<PredicateView> {
    if let Some(p) = core_predicate(name) {
        return Ok(core_predicate_view(p));
    }
    match kg::find_predicate(conn, org_id, name)? {
        Some(r) if r.state == "published" => Ok(org_predicate_view(r)),
        Some(r) => Err(UaError::invalid_code(
            "unknown_predicate",
            format!("predicate {name:?} is {}, not published", r.state),
        )),
        None => Err(UaError::invalid_code("unknown_predicate", format!("no predicate named {name:?}"))),
    }
}

/// The class names from `name` up to the root, `name` first. `name` must be a
/// published class.
pub fn ancestry(conn: &Connection, org_id: &str, name: &str) -> UaResult<Vec<String>> {
    let mut chain = vec![];
    let mut seen = HashSet::new();
    let mut cur = published_class(conn, org_id, name)?;
    loop {
        if !seen.insert(cur.name.clone()) || chain.len() > MAX_CLASS_DEPTH {
            return Err(UaError::internal(format!("class tree above {name:?} is not a tree")));
        }
        chain.push(cur.name.clone());
        if cur.name == ROOT_CLASS {
            return Ok(chain);
        }
        cur = published_class(conn, org_id, &cur.parent)?;
    }
}

/// Whether published class `class` is `ancestor` or below it.
pub fn is_subclass_of(conn: &Connection, org_id: &str, class: &str, ancestor: &str) -> UaResult<bool> {
    Ok(ancestry(conn, org_id, class)?.iter().any(|c| c == ancestor))
}

// ---------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------

/// Who is writing, as recorded on the definition and its event.
#[derive(Debug, Clone)]
pub struct Writer {
    pub principal: PrincipalId,
    pub kind: AssertedByKind,
}

/// A class definition to propose.
#[derive(Debug, Clone)]
pub struct ClassDraft {
    pub name: String,
    pub parent: String,
    pub description: String,
}

/// A predicate definition to propose.
#[derive(Debug, Clone)]
pub struct PredicateDraft {
    pub name: String,
    pub inverse_name: Option<String>,
    pub domain: String,
    pub range_class: Option<String>,
    pub range_datatype: Option<String>,
    pub cardinality: Cardinality,
    pub temporal: bool,
    pub symmetric: bool,
    pub lifecycle: Lifecycle,
    pub description: String,
}

/// Outside the default organization the writer is recorded by immutable
/// principal id, never a label (`docs/graph.md` ruling 2), and must be a live
/// agent or node, or an active member, of that organization: the same rule
/// the graph store applies to edge writers (#3125).
fn check_writer(conn: &Connection, org_id: &str, w: &Writer) -> UaResult<()> {
    if w.kind == AssertedByKind::System {
        return Err(UaError::invalid("ontology definitions are written by an agent, person or node"));
    }
    if org_id != DEFAULT_ORG
        && !ua_store::graph::holds_principal_id(conn, org_id, w.kind.as_str(), w.principal.as_str())?
    {
        return Err(UaError::denied(
            "principal_id_required",
            format!(
                "ontology writes in organization {org_id:?} need the immutable id of a live agent, node or \
                 active member of that organization"
            ),
        ));
    }
    Ok(())
}

fn check_class_name(name: &str) -> UaResult<()> {
    let mut chars = name.chars();
    let ok = name.len() <= MAX_NAME_BYTES
        && chars.next().is_some_and(|c| c.is_ascii_uppercase())
        && chars.all(|c| c.is_ascii_alphanumeric());
    if ok {
        Ok(())
    } else {
        Err(UaError::invalid_code(
            "invalid_name",
            format!(
                "class names are UpperCamelCase ASCII letters and digits, 1-{MAX_NAME_BYTES} bytes: {name:?}"
            ),
        ))
    }
}

fn check_predicate_name(name: &str) -> UaResult<()> {
    let mut chars = name.chars();
    let ok = name.len() <= MAX_NAME_BYTES
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !name.ends_with('_')
        && !name.contains("__");
    if ok {
        Ok(())
    } else {
        Err(UaError::invalid_code(
            "invalid_name",
            format!(
                "predicate names are snake_case ASCII (a-z, 0-9, single underscores), 1-{MAX_NAME_BYTES} bytes: \
                 {name:?}"
            ),
        ))
    }
}

fn check_description(d: &str) -> UaResult<()> {
    if d.len() > MAX_DESCRIPTION_BYTES {
        return Err(UaError::invalid(format!("description must be at most {MAX_DESCRIPTION_BYTES} bytes")));
    }
    if d.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(UaError::invalid("description must not contain control characters"));
    }
    Ok(())
}

/// Refuse a name already held by a published or retired definition (which
/// is frozen) or by the core pack.
fn check_class_name_free(conn: &Connection, org_id: &str, name: &str) -> UaResult<()> {
    if core_class(name).is_some() {
        return Err(UaError::conflict_code("core_name", format!("{name:?} is a core class")));
    }
    if let Some(r) = kg::find_class(conn, org_id, name)?
        && r.state != "draft"
    {
        return Err(UaError::conflict_code(
            "ontology_frozen",
            format!("class {name:?} is {}; a published definition cannot change", r.state),
        ));
    }
    Ok(())
}

/// Refuse a predicate name (or inverse name) that collides with any other
/// predicate's name or inverse, core or organization-defined.
fn check_predicate_names_free(
    conn: &Connection,
    org_id: &str,
    name: &str,
    inverse: Option<&str>,
) -> UaResult<()> {
    if core_predicate(name).is_some() || core_predicate_by_inverse(name).is_some() {
        return Err(UaError::conflict_code("core_name", format!("{name:?} is a core predicate name")));
    }
    if let Some(r) = kg::find_predicate(conn, org_id, name)?
        && r.state != "draft"
    {
        return Err(UaError::conflict_code(
            "ontology_frozen",
            format!("predicate {name:?} is {}; a published definition cannot change", r.state),
        ));
    }
    if kg::find_predicate_by_inverse(conn, org_id, name)?.is_some() {
        return Err(UaError::conflict_code(
            "name_taken",
            format!("{name:?} is another predicate's inverse name"),
        ));
    }
    if let Some(inv) = inverse {
        if core_predicate(inv).is_some() || core_predicate_by_inverse(inv).is_some() {
            return Err(UaError::conflict_code("core_name", format!("{inv:?} is a core predicate name")));
        }
        if kg::find_predicate(conn, org_id, inv)?.is_some() {
            return Err(UaError::conflict_code("name_taken", format!("{inv:?} is another predicate's name")));
        }
        if let Some(other) = kg::find_predicate_by_inverse(conn, org_id, inv)?
            && other.name != name
        {
            return Err(UaError::conflict_code(
                "name_taken",
                format!("{inv:?} is already the inverse of {:?}", other.name),
            ));
        }
    }
    Ok(())
}

fn event_payload(org_id: &str, kind: &str, id: &str, name: &str, revision: i64) -> (Value, bool) {
    // ORG-EVENT-DEFAULT (docs/graph.md): events for another organization carry
    // ids and counts only, never names.
    if org_id == DEFAULT_ORG {
        (json!({ "org_id": org_id, "kind": kind, "id": id, "name": name, "revision": revision }), true)
    } else {
        (json!({ "org_id": org_id, "kind": kind, "id": id, "revision": revision }), false)
    }
}

fn record(tx: &mut WriteTx<'_>, channel: &str, payload: Value, by: Option<&str>) -> UaResult<()> {
    // Through the graph store's ledger hook, which records graph events the
    // same way for every graph writer (`docs/graph.md`, ORG-EVENT-DEFAULT).
    tx.record_event(channel, payload, by.unwrap_or("system"))?;
    Ok(())
}

/// Propose a class: create a draft, or revise the existing draft of the same
/// name. The parent must be a published class, and the new class must sit at
/// most [`MAX_CLASS_DEPTH`] below the root.
pub fn propose_class(tx: &mut WriteTx<'_>, org_id: &str, w: &Writer, d: ClassDraft) -> UaResult<ClassView> {
    tx.require_active_org(org_id)?;
    check_writer(tx, org_id, w)?;
    let name = d.name.trim().to_string();
    let parent = d.parent.trim().to_string();
    check_class_name(&name)?;
    check_description(&d.description)?;
    check_class_name_free(tx, org_id, &name)?;
    if parent == name {
        return Err(UaError::invalid("a class cannot be its own parent"));
    }
    let depth = ancestry(tx, org_id, &parent)?.len();
    if depth > MAX_CLASS_DEPTH {
        return Err(UaError::invalid_code(
            "class_too_deep",
            format!("{name:?} would sit more than {MAX_CLASS_DEPTH} levels below {ROOT_CLASS}"),
        ));
    }
    let exists = kg::find_class(tx, org_id, &name)?.is_some();
    if !exists {
        let (classes, _) = kg::count_definitions(tx, org_id)?;
        if classes >= MAX_ORG_CLASSES {
            return Err(UaError::denied(
                "ontology_quota_exceeded",
                format!("an organization may hold at most {MAX_ORG_CLASSES} classes"),
            ));
        }
    }
    let now = ua_core::time::now();
    let row = kg::upsert_draft_class(
        tx,
        &KgClassRow {
            id: Ulid::generate().to_string(),
            org_id: org_id.to_string(),
            name,
            parent_name: parent,
            description: d.description,
            state: "draft".to_string(),
            revision: 1,
            proposed_by: w.principal.as_str().to_string(),
            proposed_by_kind: w.kind.as_str().to_string(),
            created_at: now.clone(),
            updated_at: now,
            published_by: None,
            published_at: None,
        },
    )?;
    let (payload, named) = event_payload(org_id, "class", &row.id, &row.name, row.revision);
    record(tx, EVENT_ONTOLOGY_PROPOSED, payload, named.then_some(w.principal.as_str()))?;
    Ok(org_class_view(row))
}

/// Propose a predicate: create a draft, or revise the existing draft of the
/// same name. Domain and range classes must be published; `auto_accept` is
/// always false (K0 ruling 2).
pub fn propose_predicate(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    w: &Writer,
    d: PredicateDraft,
) -> UaResult<PredicateView> {
    tx.require_active_org(org_id)?;
    check_writer(tx, org_id, w)?;
    let name = d.name.trim().to_string();
    let inverse = d.inverse_name.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    check_predicate_name(&name)?;
    if let Some(inv) = &inverse {
        check_predicate_name(inv)?;
        if *inv == name {
            return Err(UaError::invalid("inverse_name must differ from name"));
        }
    }
    check_description(&d.description)?;
    let domain = d.domain.trim().to_string();
    published_class(tx, org_id, &domain)?;
    let range_class = d.range_class.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let range_datatype =
        d.range_datatype.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    match (&range_class, &range_datatype) {
        (Some(c), None) => {
            published_class(tx, org_id, c)?;
        }
        (None, Some(t)) => {
            if !DATATYPES.contains(&t.as_str()) {
                return Err(UaError::invalid(format!(
                    "range_datatype must be one of {DATATYPES:?}, not {t:?}"
                )));
            }
            if inverse.is_some() {
                return Err(UaError::invalid("a literal-valued predicate has no inverse"));
            }
        }
        _ => return Err(UaError::invalid("give exactly one of range_class and range_datatype")),
    }
    if d.symmetric {
        if inverse.is_some() {
            return Err(UaError::invalid("a symmetric predicate is its own inverse; omit inverse_name"));
        }
        if range_class.as_deref() != Some(domain.as_str()) {
            return Err(UaError::invalid("a symmetric predicate needs range_class equal to domain"));
        }
    }
    check_predicate_names_free(tx, org_id, &name, inverse.as_deref())?;
    let exists = kg::find_predicate(tx, org_id, &name)?.is_some();
    if !exists {
        let (_, predicates) = kg::count_definitions(tx, org_id)?;
        if predicates >= MAX_ORG_PREDICATES {
            return Err(UaError::denied(
                "ontology_quota_exceeded",
                format!("an organization may hold at most {MAX_ORG_PREDICATES} predicates"),
            ));
        }
    }
    let now = ua_core::time::now();
    let row = kg::upsert_draft_predicate(
        tx,
        &KgPredicateRow {
            id: Ulid::generate().to_string(),
            org_id: org_id.to_string(),
            name,
            inverse_name: inverse,
            domain_class: domain,
            range_class,
            range_datatype,
            cardinality: d.cardinality.as_str().to_string(),
            temporal: d.temporal,
            symmetric: d.symmetric,
            lifecycle: d.lifecycle.as_str().to_string(),
            auto_accept: false,
            description: d.description,
            state: "draft".to_string(),
            revision: 1,
            proposed_by: w.principal.as_str().to_string(),
            proposed_by_kind: w.kind.as_str().to_string(),
            created_at: now.clone(),
            updated_at: now,
            published_by: None,
            published_at: None,
        },
    )?;
    let (payload, named) = event_payload(org_id, "predicate", &row.id, &row.name, row.revision);
    record(tx, EVENT_ONTOLOGY_PROPOSED, payload, named.then_some(w.principal.as_str()))?;
    Ok(org_predicate_view(row))
}

/// Which registry a publish names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefinitionKind {
    Class,
    Predicate,
}

impl DefinitionKind {
    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw.trim() {
            "class" => Ok(Self::Class),
            "predicate" => Ok(Self::Predicate),
            other => Err(UaError::invalid(format!("kind must be \"class\" or \"predicate\", not {other:?}"))),
        }
    }
}

/// Publish the draft `name`. The caller has already checked the publisher's
/// authority. The classes a definition names must be published first.
pub fn publish(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    publisher: &Writer,
    kind: DefinitionKind,
    name: &str,
) -> UaResult<Value> {
    tx.require_active_org(org_id)?;
    check_writer(tx, org_id, publisher)?;
    let name = name.trim();
    let now = ua_core::time::now();
    match kind {
        DefinitionKind::Class => {
            let row = kg::find_class(tx, org_id, name)?
                .ok_or_else(|| UaError::not_found(format!("no class draft named {name:?}")))?;
            if row.state != "draft" {
                return Err(UaError::conflict_code(
                    "not_a_draft",
                    format!("class {name:?} is {}", row.state),
                ));
            }
            published_class(tx, org_id, &row.parent_name)?;
            if !kg::publish_class(tx, org_id, name, publisher.principal.as_str(), &now)? {
                return Err(UaError::conflict("the class draft changed while publishing"));
            }
            let (payload, named) = event_payload(org_id, "class", &row.id, &row.name, row.revision);
            record(tx, EVENT_ONTOLOGY_PUBLISHED, payload, named.then_some(publisher.principal.as_str()))?;
            let view = published_class(tx, org_id, name)?;
            Ok(json!({ "class": view }))
        }
        DefinitionKind::Predicate => {
            let row = kg::find_predicate(tx, org_id, name)?
                .ok_or_else(|| UaError::not_found(format!("no predicate draft named {name:?}")))?;
            if row.state != "draft" {
                return Err(UaError::conflict_code(
                    "not_a_draft",
                    format!("predicate {name:?} is {}", row.state),
                ));
            }
            published_class(tx, org_id, &row.domain_class)?;
            if let Some(c) = &row.range_class {
                published_class(tx, org_id, c)?;
            }
            if !kg::publish_predicate(tx, org_id, name, publisher.principal.as_str(), &now)? {
                return Err(UaError::conflict("the predicate draft changed while publishing"));
            }
            let (payload, named) = event_payload(org_id, "predicate", &row.id, &row.name, row.revision);
            record(tx, EVENT_ONTOLOGY_PUBLISHED, payload, named.then_some(publisher.principal.as_str()))?;
            let view = published_predicate(tx, org_id, name)?;
            Ok(json!({ "predicate": view }))
        }
    }
}

/// Self-check of the core pack: one tree under [`ROOT_CLASS`], no duplicate
/// names, every predicate's classes and datatypes known, no name collisions.
/// Exercised by unit tests so a bad edit to the constants fails the build's
/// tests rather than a hub at runtime.
pub fn validate_core() -> Result<(), String> {
    let mut parent: BTreeMap<&str, &str> = BTreeMap::new();
    for (name, p, _) in CORE_CLASSES {
        if parent.insert(name, p).is_some() {
            return Err(format!("duplicate core class {name}"));
        }
        check_class_name(name).map_err(|e| e.to_string())?;
    }
    for name in parent.keys() {
        let mut cur = *name;
        let mut depth = 0;
        while cur != ROOT_CLASS {
            cur = parent.get(cur).ok_or_else(|| format!("core class {name} has an unknown ancestor"))?;
            depth += 1;
            if depth > MAX_CLASS_DEPTH {
                return Err(format!("core class {name} is too deep or cyclic"));
            }
        }
    }
    let mut names = HashSet::new();
    for p in CORE_PREDICATES {
        check_predicate_name(p.name).map_err(|e| e.to_string())?;
        if !names.insert(p.name) {
            return Err(format!("duplicate core predicate name {}", p.name));
        }
        if let Some(inv) = p.inverse_name {
            check_predicate_name(inv).map_err(|e| e.to_string())?;
            if !names.insert(inv) {
                return Err(format!("duplicate core predicate name {inv}"));
            }
        }
        if !parent.contains_key(p.domain) {
            return Err(format!("core predicate {} has unknown domain {}", p.name, p.domain));
        }
        match p.range {
            Ok(c) if !parent.contains_key(c) => {
                return Err(format!("core predicate {} has unknown range {c}", p.name));
            }
            Err(t) if !DATATYPES.contains(&t) => {
                return Err(format!("core predicate {} has unknown datatype {t}", p.name));
            }
            Err(_) if p.inverse_name.is_some() => {
                return Err(format!("literal core predicate {} has an inverse", p.name));
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_core_pack_is_one_valid_tree() {
        validate_core().unwrap();
    }

    #[test]
    fn names_follow_their_case_rules() {
        assert!(check_class_name("Service").is_ok());
        assert!(check_class_name("service").is_err());
        assert!(check_class_name("Ser vice").is_err());
        assert!(check_class_name("").is_err());
        assert!(check_predicate_name("works_on").is_ok());
        assert!(check_predicate_name("Works_on").is_err());
        assert!(check_predicate_name("works__on").is_err());
        assert!(check_predicate_name("works_on_").is_err());
        assert!(check_predicate_name(&"a".repeat(65)).is_err());
    }
}
