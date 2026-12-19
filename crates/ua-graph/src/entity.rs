//! Entities and their names (`docs/knowledge-graph.md`, "Entities and
//! resolution"), slice K2a.
//!
//! An entity is a `graph_nodes` row of kind `entity` whose `external_id` is
//! `<Class>:<ULID>`, assigned once and never derived from a name. Its names
//! (`label`, `alias`, `key`) live in `graph_node_aliases`.
//!
//! [`resolve_or_create`] runs resolution tiers 1 and 2 and stops at the first
//! tier that decides:
//!
//! 1. **Key match.** A live key of the organization names the entity.
//! 2. **Exact normalised alias within the class.** Exactly one visible, live,
//!    unmerged entity of the same class and the same visibility partition
//!    (visibility, team, owner) carries the label or an alias with the same
//!    normalised form.
//!
//! When the caller gives keys and none matched, an entity that carries keys of
//! its own is not a tier-2 match: keys are exact identifiers.
//!
//! Otherwise a new entity is created. When tier 2 finds several matches, the
//! new entity is created and the matches are returned as `candidates`; the
//! scored decision (tiers 3 and 4, proposed `same_as` edges) is slice K7.
//!
//! Keys are only given to organization-visible entities, so a key match never
//! reveals a private or team entity. Tier 2 only sees entities the caller can
//! see, and only those in the partition the caller asked for: an
//! organization-visible mention does not land on a private namesake, and a
//! private mention does not add its names to an organization entity.

use std::collections::BTreeSet;

use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Value, json};
use ua_core::{DEFAULT_ORG, UaError, UaResult};
use ua_store::WriteTx;
use ua_store::graph::{GraphNodeRow, GraphRead, GraphRepo, NewGraphNode, VisibilityScope};
use ua_store::kg::{self, EntityRow, KgAliasRow};
use ulid::Ulid;
use unicode_normalization::UnicodeNormalization;

use crate::ontology;
use crate::types::{AssertedByKind, OwnerType, PrincipalId, SourceKind, Visibility};

/// Ledger channel for a new entity.
pub const EVENT_ENTITY_CREATED: &str = "agent.kg.entity_created";
/// Ledger channel for names added to an existing entity by resolution.
pub const EVENT_ENTITY_NAMED: &str = "agent.kg.entity_named";

/// Most bytes in one name.
pub const MAX_NAME_BYTES: usize = 256;
/// Most aliases in one call.
pub const MAX_ALIASES: usize = 32;
/// Most keys in one call.
pub const MAX_KEYS: usize = 16;
/// Most tier-2 candidates returned when a name is ambiguous.
pub const MAX_CANDIDATES: usize = 10;

/// The match key of a name: NFKC, lower-cased, runs of whitespace collapsed
/// to one space, trimmed.
pub fn normalize(name: &str) -> String {
    let folded: String = name.nfkc().flat_map(char::to_lowercase).collect();
    folded.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Who writes, and where the write comes from.
#[derive(Debug, Clone)]
pub struct EntityWriter {
    pub principal: PrincipalId,
    pub kind: AssertedByKind,
    pub source_kind: SourceKind,
    pub source_ref: String,
}

/// What the caller knows about one entity.
#[derive(Debug, Clone)]
pub struct EntityInput {
    /// Published class name (core or the organization's).
    pub class: String,
    /// Preferred name.
    pub label: String,
    /// Other names.
    pub aliases: Vec<String>,
    /// Exact external identifiers (a repository URL, an e-mail domain, a
    /// package name). Only for organization-visible entities.
    pub keys: Vec<String>,
    pub visibility: Visibility,
    pub team_id: Option<String>,
    pub owner_type: Option<OwnerType>,
    pub owner_id: Option<String>,
}

/// One call to [`resolve_or_create`].
#[derive(Debug, Clone)]
pub struct ResolveRequest {
    pub org_id: String,
    pub input: EntityInput,
    pub writer: EntityWriter,
    /// What the caller can see; tier 2 only matches visible entities.
    pub scope: VisibilityScope,
    /// Per-organization graph node quota (`0` disables it).
    pub max_nodes_per_org: u64,
}

/// Which tier decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Key,
    Alias,
    Created,
}

/// One live name of an entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NameView {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
}

/// An entity as the knowledge tools return it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntityView {
    pub id: String,
    pub external_id: String,
    pub class: String,
    pub label: Option<String>,
    pub aliases: Vec<NameView>,
    pub keys: Vec<NameView>,
    pub visibility: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<String>,
}

/// The outcome of [`resolve_or_create`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Resolution {
    pub entity: EntityView,
    pub tier: Tier,
    pub created: bool,
    /// Names added to an existing entity.
    pub names_added: usize,
    /// Other entities of the class whose names matched (tier 2 ambiguous).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<String>,
}

struct Names {
    label: (String, String),
    aliases: Vec<(String, String)>,
    keys: Vec<(String, String)>,
}

fn check_name(raw: &str, field: &str) -> UaResult<(String, String)> {
    let name = raw.trim();
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(UaError::invalid(format!("{field} must be 1-{MAX_NAME_BYTES} bytes")));
    }
    if name.chars().any(char::is_control) {
        return Err(UaError::invalid(format!("{field} must not contain control characters")));
    }
    let norm = normalize(name);
    if norm.is_empty() || norm.len() > MAX_NAME_BYTES {
        return Err(UaError::invalid(format!("{field} normalises to an empty or overlong name")));
    }
    Ok((name.to_string(), norm))
}

fn check_names(input: &EntityInput) -> UaResult<Names> {
    if input.aliases.len() > MAX_ALIASES {
        return Err(UaError::invalid(format!("at most {MAX_ALIASES} aliases per call")));
    }
    if input.keys.len() > MAX_KEYS {
        return Err(UaError::invalid(format!("at most {MAX_KEYS} keys per call")));
    }
    let label = check_name(&input.label, "label")?;
    let mut seen = BTreeSet::from([label.1.clone()]);
    let mut aliases = Vec::new();
    for a in &input.aliases {
        let n = check_name(a, "alias")?;
        if seen.insert(n.1.clone()) {
            aliases.push(n);
        }
    }
    let mut seen_keys = BTreeSet::new();
    let mut keys = Vec::new();
    for k in &input.keys {
        let n = check_name(k, "key")?;
        if seen_keys.insert(n.1.clone()) {
            keys.push(n);
        }
    }
    if !keys.is_empty() && input.visibility != Visibility::Org {
        return Err(UaError::invalid_code(
            "key_requires_org_visibility",
            "keys identify an entity across the organization, so only organization-visible entities carry them",
        ));
    }
    Ok(Names { label, aliases, keys })
}

pub(crate) fn check_writer(conn: &Connection, org_id: &str, w: &EntityWriter) -> UaResult<()> {
    let sr = w.source_ref.trim();
    if sr.is_empty() || sr.len() > 256 || sr.chars().any(char::is_control) {
        return Err(UaError::invalid("source_ref must be 1-256 bytes without control characters"));
    }
    if w.kind == AssertedByKind::System {
        if !w.principal.is_system() || !matches!(w.source_kind, SourceKind::Mirror | SourceKind::Import) {
            return Err(UaError::invalid("system entity writes are mirrors or imports"));
        }
        return Ok(());
    }
    if org_id != DEFAULT_ORG
        && !ua_store::graph::holds_principal_id(conn, org_id, w.kind.as_str(), w.principal.as_str())?
    {
        return Err(UaError::denied(
            "principal_id_required",
            format!(
                "entity writes in organization {org_id:?} need the immutable id of a live agent, node or active \
                 member of that organization"
            ),
        ));
    }
    Ok(())
}

fn check_visibility(input: &EntityInput) -> UaResult<()> {
    match input.visibility {
        Visibility::Org => Ok(()),
        Visibility::Team => {
            if input.team_id.as_deref().map(str::trim).is_none_or(str::is_empty) {
                return Err(UaError::invalid("team visibility requires team_id"));
            }
            Ok(())
        }
        Visibility::Private => {
            if input.owner_type.is_none()
                || input.owner_id.as_deref().map(str::trim).is_none_or(str::is_empty)
            {
                return Err(UaError::invalid("private visibility requires owner_type and owner_id"));
            }
            Ok(())
        }
    }
}

fn view(conn: &Connection, row: &EntityRow) -> UaResult<EntityView> {
    let mut label = None;
    let mut aliases = Vec::new();
    let mut keys = Vec::new();
    for a in kg::live_aliases(conn, &row.node.org_id, &row.node.id)? {
        let v = NameView { id: a.id, name: a.alias, kind: a.kind.clone(), lang: a.lang };
        match a.kind.as_str() {
            "label" => label = Some(v.name),
            "key" => keys.push(v),
            _ => aliases.push(v),
        }
    }
    Ok(EntityView {
        id: row.node.id.clone(),
        external_id: row.node.external_id.clone(),
        class: row.class_id.clone(),
        label,
        aliases,
        keys,
        visibility: row.node.visibility.clone(),
        team_id: row.node.team_id.clone(),
        asserted_by: row.node.asserted_by.clone(),
        asserted_by_kind: row.node.asserted_by_kind.clone(),
        created_at: row.node.created_at.clone(),
        merged_into: row.merged_into.clone(),
    })
}

pub(crate) fn view_row(conn: &Connection, row: &EntityRow) -> UaResult<EntityView> {
    view(conn, row)
}

/// Add a single `alias` or `key` to an existing visible entity. Returns
/// `Ok(true)` if a new row was inserted, or `Ok(false)` if the entity already
/// carries that normalised name in the same family.
#[allow(clippy::too_many_arguments)]
pub(crate) fn add_name_to_entity(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    entity_ref: &str,
    kind: &str,
    raw_name: &str,
    lang: Option<String>,
    writer: &EntityWriter,
    scope: &VisibilityScope,
) -> UaResult<bool> {
    tx.require_org_exists(org_id)?;
    check_writer(tx, org_id, writer)?;
    let kind = match kind.trim() {
        "alias" => "alias",
        "key" => "key",
        other => {
            return Err(UaError::invalid(format!("alias kind must be \"alias\" or \"key\", not {other:?}")));
        }
    };
    let name = check_name(raw_name, kind)?;
    let lang = match lang {
        None => None,
        Some(l) => {
            let trimmed = l.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > 16 || trimmed.chars().any(char::is_control) {
                return Err(UaError::invalid("lang must be 1-16 bytes without control characters"));
            } else {
                Some(trimmed.to_string())
            }
        }
    };
    let row = kg::get_entity(tx, org_id, entity_ref.trim(), scope)?
        .ok_or_else(|| UaError::not_found("entity not found"))?;
    let row = canonical(tx, org_id, row, scope)?;
    if kind == "key" && row.node.visibility != Visibility::Org.as_str() {
        return Err(UaError::invalid_code(
            "key_requires_org_visibility",
            "keys identify an entity across the organization, so only organization-visible entities carry them",
        ));
    }
    let live = kg::live_aliases(tx, org_id, &row.node.id)?;
    let is_key = kind == "key";
    if live.iter().any(|a| a.alias_norm == name.1 && (a.kind == "key") == is_key) {
        return Ok(false);
    }
    if is_key
        && let Some(holder) = kg::find_key_holder(tx, org_id, &name.1)?
        && holder != row.node.id
    {
        return Err(UaError::conflict_code(
            "key_already_claimed",
            "that key already identifies another entity in this organization",
        ));
    }
    let now = ua_core::time::now();
    let mut row_to_insert = alias_row(org_id, &row.node.id, &name, kind, writer, &now);
    row_to_insert.lang = lang;
    kg::insert_alias(tx, &row_to_insert)?;
    let label = live.iter().find(|a| a.kind == "label").map_or("", |a| a.alias.as_str());
    let payload = names_payload(
        org_id,
        &row.node.id,
        &row.class_id,
        &row.node.external_id,
        label,
        json!({ "names_added": 1 }),
    );
    tx.record_event(EVENT_ENTITY_NAMED, payload, originator(org_id, writer))?;
    Ok(true)
}

fn names_payload(
    org_id: &str,
    node_id: &str,
    class: &str,
    external_id: &str,
    label: &str,
    extra: Value,
) -> Value {
    // ORG-EVENT-DEFAULT (docs/graph.md): events of another organization carry
    // ids and counts only, never names, classes or text.
    let mut p = if org_id == DEFAULT_ORG {
        json!({ "org_id": org_id, "node_id": node_id, "class": class, "external_id": external_id, "label": label })
    } else {
        json!({ "org_id": org_id, "node_id": node_id })
    };
    if let (Some(obj), Some(extra)) = (p.as_object_mut(), extra.as_object()) {
        for (k, v) in extra {
            obj.insert(k.clone(), v.clone());
        }
    }
    p
}

pub(crate) fn originator<'a>(org_id: &str, w: &'a EntityWriter) -> &'a str {
    if org_id == DEFAULT_ORG { w.principal.as_str() } else { "system" }
}

fn alias_row(
    org_id: &str,
    node_id: &str,
    name: &(String, String),
    kind: &str,
    w: &EntityWriter,
    at: &str,
) -> KgAliasRow {
    KgAliasRow {
        id: Ulid::generate().to_string(),
        org_id: org_id.to_string(),
        node_id: node_id.to_string(),
        alias: name.0.clone(),
        alias_norm: name.1.clone(),
        kind: kind.to_string(),
        lang: None,
        source_kind: w.source_kind.as_str().to_string(),
        source_ref: w.source_ref.trim().to_string(),
        asserted_by: w.principal.as_str().to_string(),
        asserted_by_kind: w.kind.as_str().to_string(),
        created_at: at.to_string(),
        retired_at: None,
    }
}

/// Follow `merged_into` one hop (chains are collapsed when a merge is made),
/// within what `scope` can see.
pub fn canonical(
    conn: &Connection,
    org_id: &str,
    row: EntityRow,
    scope: &VisibilityScope,
) -> UaResult<EntityRow> {
    match row.merged_into.as_deref() {
        None => Ok(row),
        Some(survivor) => kg::get_entity(conn, org_id, survivor, scope)?
            .ok_or_else(|| UaError::not_found("entity not found")),
    }
}

/// The entity `id_or_external` (node id or `<Class>:<ULID>`) as `scope` sees
/// it, following a merge to the survivor. `resolved_from` is the id asked for
/// when it was merged away.
pub fn get(
    conn: &Connection,
    org_id: &str,
    id_or_external: &str,
    scope: &VisibilityScope,
) -> UaResult<(EntityView, Option<String>)> {
    let row = kg::get_entity(conn, org_id, id_or_external.trim(), scope)?
        .ok_or_else(|| UaError::not_found("entity not found"))?;
    let asked = row.node.id.clone();
    let row = canonical(conn, org_id, row, scope)?;
    let from = (row.node.id != asked).then_some(asked);
    Ok((view(conn, &row)?, from))
}

/// Resolve `req.input` to an existing entity (tiers 1 and 2) or create one,
/// inside the caller's write transaction. On a match, names the entity does
/// not carry yet are added to it (a new label becomes an alias).
pub fn resolve_or_create(tx: &mut WriteTx<'_>, req: ResolveRequest) -> UaResult<Resolution> {
    let org_id = req.org_id.as_str();
    tx.require_org_exists(org_id)?;
    check_writer(tx, org_id, &req.writer)?;
    check_visibility(&req.input)?;
    let names = check_names(&req.input)?;
    let class = ontology::published_class(tx, org_id, req.input.class.trim())?.name;

    // Tier 1: key match.
    let mut holders = BTreeSet::new();
    for (_, norm) in &names.keys {
        if let Some(node_id) = kg::find_key_holder(tx, org_id, norm)? {
            holders.insert(node_id);
        }
    }
    if holders.len() > 1 {
        return Err(UaError::invalid_code(
            "key_conflict",
            "the keys given belong to different entities; merge them first",
        ));
    }
    if let Some(node_id) = holders.into_iter().next() {
        let row = kg::get_entity(tx, org_id, &node_id, &VisibilityScope::org_only())?
            .ok_or_else(|| UaError::internal("a key names an entity that is not organization-visible"))?;
        let row = canonical(tx, org_id, row, &VisibilityScope::org_only())?;
        if !related_classes(tx, org_id, &row.class_id, &class)? {
            return Err(UaError::invalid_code(
                "class_mismatch",
                format!("a key names an entity of class {:?}, unrelated to {class:?}", row.class_id),
            ));
        }
        return add_names(tx, &req, row, &names, Tier::Key, Vec::new());
    }

    // Tier 2: exact normalised name within the class and the requested
    // visibility partition. An organization-visible mention never lands on a
    // private or team entity (it would hide shared knowledge), and a private
    // or team mention never adds its names to a wider entity (it would publish
    // them).
    let partition = requested_partition(&req.input);
    let mut found = BTreeSet::new();
    let mut ordered = Vec::new();
    for (_, norm) in std::iter::once(&names.label).chain(names.aliases.iter()) {
        for id in
            kg::find_entities_by_alias(tx, org_id, &class, norm, &req.scope, partition, MAX_CANDIDATES + 1)?
        {
            if found.insert(id.clone()) {
                ordered.push(id);
            }
        }
    }
    // Keys are exact identifiers: when the caller gives keys and none of them
    // matched (tier 1), an entity that carries keys of its own is a different
    // entity, whatever its name.
    if !names.keys.is_empty() {
        let mut keep = Vec::with_capacity(ordered.len());
        for id in ordered {
            if !kg::live_aliases(tx, org_id, &id)?.iter().any(|a| a.kind == "key") {
                keep.push(id);
            }
        }
        ordered = keep;
    }
    if ordered.len() == 1 {
        let row = kg::get_entity(tx, org_id, &ordered[0], &req.scope)?
            .ok_or_else(|| UaError::internal("a matched entity vanished"))?;
        return add_names(tx, &req, row, &names, Tier::Alias, Vec::new());
    }
    let mut candidates = Vec::new();
    for id in ordered.iter().take(MAX_CANDIDATES) {
        if let Some(r) = kg::get_entity(tx, org_id, id, &req.scope)? {
            candidates.push(r.node.external_id);
        }
    }
    create(tx, &req, &class, &names, candidates)
}

/// The visibility columns a new entity for `input` gets; tier 2 matches only
/// entities with the same columns.
fn requested_partition(input: &EntityInput) -> kg::NodePartition<'_> {
    let (team_id, owner_type, owner_id) = match input.visibility {
        Visibility::Org => (None, None, None),
        Visibility::Team => (input.team_id.as_deref(), None, None),
        Visibility::Private => (None, input.owner_type.map(|o| o.as_str()), input.owner_id.as_deref()),
    };
    kg::NodePartition { visibility: input.visibility.as_str(), team_id, owner_type, owner_id }
}

/// Whether `a` and `b` are the same class or one inherits from the other.
pub(crate) fn related_classes(conn: &Connection, org_id: &str, a: &str, b: &str) -> UaResult<bool> {
    Ok(a == b
        || ontology::is_subclass_of(conn, org_id, a, b)?
        || ontology::is_subclass_of(conn, org_id, b, a)?)
}

fn add_names(
    tx: &mut WriteTx<'_>,
    req: &ResolveRequest,
    row: EntityRow,
    names: &Names,
    tier: Tier,
    candidates: Vec<String>,
) -> UaResult<Resolution> {
    let org_id = req.org_id.as_str();
    if !names.keys.is_empty() && row.node.visibility != Visibility::Org.as_str() {
        return Err(UaError::invalid_code(
            "key_requires_org_visibility",
            "keys identify an entity across the organization, so only organization-visible entities carry them",
        ));
    }
    let live = kg::live_aliases(tx, org_id, &row.node.id)?;
    // A name is already carried when a live row of the same family (a key, or
    // a label or alias) has the same normalised form.
    let has = |key: bool, norm: &str| live.iter().any(|a| a.alias_norm == norm && (a.kind == "key") == key);
    let now = ua_core::time::now();
    let mut added = 0usize;
    for name in std::iter::once(&names.label).chain(names.aliases.iter()) {
        if !has(false, &name.1) {
            kg::insert_alias(tx, &alias_row(org_id, &row.node.id, name, "alias", &req.writer, &now))?;
            added += 1;
        }
    }
    for key in &names.keys {
        if !has(true, &key.1) {
            kg::insert_alias(tx, &alias_row(org_id, &row.node.id, key, "key", &req.writer, &now))?;
            added += 1;
        }
    }
    if added > 0 {
        let label = live.iter().find(|a| a.kind == "label").map_or("", |a| a.alias.as_str());
        let payload = names_payload(
            org_id,
            &row.node.id,
            &row.class_id,
            &row.node.external_id,
            label,
            json!({ "names_added": added }),
        );
        tx.record_event(EVENT_ENTITY_NAMED, payload, originator(org_id, &req.writer))?;
    }
    Ok(Resolution { entity: view(tx, &row)?, tier, created: false, names_added: added, candidates })
}

fn create(
    tx: &mut WriteTx<'_>,
    req: &ResolveRequest,
    class: &str,
    names: &Names,
    candidates: Vec<String>,
) -> UaResult<Resolution> {
    let org_id = req.org_id.as_str();
    if req.max_nodes_per_org > 0 && tx.count_org_nodes(org_id)? >= req.max_nodes_per_org {
        return Err(UaError::denied(
            "graph_quota_exceeded",
            format!(
                "organization {org_id:?} has reached graph_max_nodes_per_org ({})",
                req.max_nodes_per_org
            ),
        ));
    }
    let id = Ulid::generate().to_string();
    let external_id = format!("{class}:{}", Ulid::generate());
    let now = ua_core::time::now();
    let input = &req.input;
    let node = NewGraphNode {
        id: id.clone(),
        org_id: org_id.to_string(),
        kind: "entity".to_string(),
        external_id: external_id.clone(),
        display_label: Some(names.label.0.clone()),
        visibility: input.visibility.as_str().to_string(),
        team_id: (input.visibility == Visibility::Team).then(|| input.team_id.clone()).flatten(),
        owner_type: (input.visibility == Visibility::Private)
            .then(|| input.owner_type.map(|o| o.as_str().to_string()))
            .flatten(),
        owner_id: (input.visibility == Visibility::Private).then(|| input.owner_id.clone()).flatten(),
        asserted_by: req.writer.principal.as_str().to_string(),
        asserted_by_kind: req.writer.kind.as_str().to_string(),
        source_kind: req.writer.source_kind.as_str().to_string(),
        source_ref: req.writer.source_ref.trim().to_string(),
        meta_json: "{}".to_string(),
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    kg::insert_entity_node(tx, &node, class)?;
    kg::insert_alias(tx, &alias_row(org_id, &id, &names.label, "label", &req.writer, &now))?;
    for a in &names.aliases {
        kg::insert_alias(tx, &alias_row(org_id, &id, a, "alias", &req.writer, &now))?;
    }
    for k in &names.keys {
        kg::insert_alias(tx, &alias_row(org_id, &id, k, "key", &req.writer, &now))?;
    }
    let payload = names_payload(
        org_id,
        &id,
        class,
        &external_id,
        &names.label.0,
        json!({ "visibility": node.visibility, "names": 1 + names.aliases.len() + names.keys.len() }),
    );
    tx.record_event(EVENT_ENTITY_CREATED, payload, originator(org_id, &req.writer))?;
    let row = EntityRow {
        node: GraphNodeRow {
            id: node.id,
            org_id: node.org_id,
            kind: node.kind,
            external_id: node.external_id,
            display_label: node.display_label,
            visibility: node.visibility,
            team_id: node.team_id,
            owner_type: node.owner_type,
            owner_id: node.owner_id,
            asserted_by: node.asserted_by,
            asserted_by_kind: node.asserted_by_kind,
            source_kind: node.source_kind,
            source_ref: node.source_ref,
            meta_json: node.meta_json,
            created_at: node.created_at,
            updated_at: node.updated_at,
            archived_at: None,
        },
        class_id: class.to_string(),
        merged_into: None,
    };
    Ok(Resolution { entity: view(tx, &row)?, tier: Tier::Created, created: true, names_added: 0, candidates })
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn names_normalise_by_nfkc_case_and_whitespace() {
        assert_eq!(normalize("  Unified   Agent "), "unified agent");
        assert_eq!(normalize("ＡＣＭＥ\tCorp"), "acme corp");
        assert_eq!(normalize("ﬁle"), "file");
        assert_eq!(normalize("Straße"), "straße");
    }
}
