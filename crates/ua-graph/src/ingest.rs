//! Episode ingestion pipeline (`docs/knowledge-graph.md`, "Episodes and
//! ingestion", slice K4, task #3146).
//!
//! Wires [`crate::extract`] (deterministic structural extraction + `#3119`
//! fail-safe) into `graph_nodes(kind = 'episode')`, `graph_edges(kind =
//! 'derived_from')`, [`crate::entity::resolve_or_create`],
//! [`crate::facts::assert_or_attach_episode_fact`],
//! [`crate::facts::close_episode_sources`], and `kg_ingest_log`.
//!
//! # Invariants
//!
//! - **Hash gate:** unchanged `(title, content)` under the same extractor
//!   version is a zero-write no-op unless `force == true`.
//! - **One write transaction per episode:** entity resolution, fact writes,
//!   source rows, replacement close, `kg_ingest_log` update, and the
//!   `agent.kg.episode_ingested` ledger event commit or roll back atomically.
//! - **Fail-safe (`#3119`):** replacing an episode that would close more than
//!   10 of its live facts AND more than 75% of them is refused with
//!   `ingest_failsafe_triggered` (rolling back the transaction) unless
//!   `force == true` (verified reviewer/operator in `ua-tools`), in which case
//!   the override is recorded in `kg_ingest_log` and on the ledger.
//! - **Visibility fencing:** an `episode` carries its source's visibility and
//!   never stores source text. Private episodes never mint org-unique entity
//!   keys and never attach private aliases onto an existing `org`-visible
//!   entity; every extracted fact cites the private `episode_id` so readers
//!   outside the owner's scope see zero leaked entities, aliases, or facts.
//! - **ORG-EVENT-DEFAULT:** outside the default organization,
//!   `agent.kg.episode_ingested` carries ids and counts only (originator
//!   `'system'`), never `source_id`, labels, or content.

use std::collections::{BTreeSet, HashMap};

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{DEFAULT_ORG, UaError, UaResult};
use ua_store::WriteTx;
use ua_store::graph::{GraphRead, GraphRepo, VisibilityScope};
use ua_store::kg::{self, KgIngestLogRow};
use ulid::Ulid;

use crate::entity::{self, EntityInput, EntityWriter, ResolveRequest};
use crate::extract::{
    self, AgentHint, ExtractInput, ExtractionTruncation, FactObject, MemberHint, PredicateHint,
    check_replace_failsafe,
};
use crate::facts::{self, AssertFactRequest, EpisodeFactWrite, FactWriter, SourceInput};
use crate::ontology::{self, ListFilter};
use crate::types::{
    AssertedByKind, EXTERNAL_ID_MAX_BYTES, EdgeKind, EdgeState, NodeKind, OwnerType, PrincipalId, Provenance,
    SOURCE_REF_MAX_BYTES, SourceKind, Visibility,
};
use crate::write::{AssertEdgeRequest, CycleCheckPolicy, EnsureNodeRequest, assert_edge, graph_node_ensure};

/// Extractor identifier stamped on deterministic structural evidence rows.
pub const EXTRACTOR_STRUCTURAL: &str = "structural";

/// Version identifier of the deterministic structural extractor.
pub const EXTRACTOR_VERSION: &str = "1";

/// Ledger channel emitted once per committed episode ingestion.
pub const EVENT_EPISODE_INGESTED: &str = "agent.kg.episode_ingested";

/// Maximum episodes processed per `kg_ingest` tool call (`docs/knowledge-graph.md`).
pub const MAX_EPISODES_PER_CALL: usize = 16;

/// Default maximum episodes ingested per organization per rolling hour.
pub const DEFAULT_MAX_EPISODES_PER_HOUR: u64 = 200;

/// Closed set of episode source kinds accepted by `kg_ingest_log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EpisodeSourceKind {
    MemoryNote,
    VaultNote,
    Task,
    Run,
    Import,
}

impl EpisodeSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemoryNote => "memory_note",
            Self::VaultNote => "vault_note",
            Self::Task => "task",
            Self::Run => "run",
            Self::Import => "import",
        }
    }

    pub const fn source_node_kind(self) -> Option<NodeKind> {
        match self {
            Self::MemoryNote => Some(NodeKind::MemoryNote),
            Self::VaultNote => Some(NodeKind::VaultNote),
            Self::Task => Some(NodeKind::Task),
            Self::Run => Some(NodeKind::Run),
            Self::Import => None,
        }
    }
}

/// Deterministic lowercase hex SHA-256 content hash over canonical
/// `(visibility, title, content)` so narrowing or widening a note's visibility
/// always produces a new episode and closes the prior visibility tier's
/// sources.
pub fn episode_content_hash(visibility: Visibility, title: Option<&str>, content: &str) -> String {
    let mut h = Sha256::new();
    h.update(visibility.as_str().as_bytes());
    h.update([0u8]);
    if let Some(t) = title {
        h.update(t.as_bytes());
    }
    h.update([0u8]);
    h.update(content.as_bytes());
    hex::encode(h.finalize())
}

/// Canonical owner-scope key for `kg_ingest_log` and episode isolation:
/// - `org`
/// - `team:<team_id>`
/// - `private:<owner_type>:<owner_id>`
pub fn episode_owner_scope(
    visibility: Visibility,
    team_id: Option<&str>,
    owner_type: Option<OwnerType>,
    owner_id: Option<&str>,
) -> UaResult<String> {
    match visibility {
        Visibility::Org => Ok("org".to_string()),
        Visibility::Team => {
            let tid = team_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| UaError::invalid("team-scoped episode requires team_id"))?;
            Ok(format!("team:{tid}"))
        }
        Visibility::Private => {
            let ot = owner_type.ok_or_else(|| UaError::invalid("private episode requires owner_type"))?;
            let oid = owner_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| UaError::invalid("private episode requires owner_id"))?;
            Ok(format!("private:{}:{oid}", ot.as_str()))
        }
    }
}

/// Canonical `graph_nodes.external_id` for an `episode` node:
/// `<source_kind>:<source_id>:<hash_prefix>` for `org`, or with a short owner
/// tag for `private`/`team` so distinct owners ingesting identical content
/// never collide on one episode row. Truncated safely to
/// [`EXTERNAL_ID_MAX_BYTES`] while keeping the `<source_kind>:` prefix and
/// `:<hash>` suffix intact.
pub fn episode_external_id(source_kind: EpisodeSourceKind, source_id: &str, content_hash: &str) -> String {
    episode_external_id_for_scope(source_kind, source_id, "org", content_hash)
}

pub fn episode_external_id_for_scope(
    source_kind: EpisodeSourceKind,
    source_id: &str,
    owner_scope: &str,
    content_hash: &str,
) -> String {
    let sk = source_kind.as_str();
    let suffix = if owner_scope == "org" {
        content_hash.chars().take(16).collect::<String>()
    } else {
        let mut h = Sha256::new();
        h.update(owner_scope.as_bytes());
        h.update([0u8]);
        h.update(content_hash.as_bytes());
        hex::encode(h.finalize()).chars().take(16).collect::<String>()
    };
    let full = format!("{sk}:{source_id}:{suffix}");
    if full.len() <= EXTERNAL_ID_MAX_BYTES {
        return full;
    }
    let overhead = sk.len() + 1 + 1 + suffix.len();
    let budget = EXTERNAL_ID_MAX_BYTES.saturating_sub(overhead);
    let mut sid_trunc = String::new();
    for ch in source_id.chars() {
        if sid_trunc.len() + ch.len_utf8() > budget {
            break;
        }
        sid_trunc.push(ch);
    }
    format!("{sk}:{sid_trunc}:{suffix}")
}

/// Inputs to [`ingest_episode`], executed inside one write transaction.
#[derive(Debug, Clone)]
pub struct IngestEpisodeRequest {
    pub org_id: String,
    pub source_kind: EpisodeSourceKind,
    pub source_id: String,
    pub title: Option<String>,
    pub content: String,
    pub visibility: Visibility,
    pub team_id: Option<String>,
    pub owner_type: Option<OwnerType>,
    pub owner_id: Option<String>,
    /// Owner key stamped on the `memory_note` source node when it differs from
    /// the graph `caller_scope` owner key (e.g. `memory.owner_id` principal
    /// UUIDv7 vs verified caller label). `None` reuses `(owner_type, owner_id)`.
    pub source_owner_type: Option<OwnerType>,
    pub source_owner_id: Option<String>,
    /// Visibility scope used to verify the source node (e.g. `ReadScope::vis`
    /// for `memory_note`). `None` reuses `scope`.
    pub source_scope: Option<VisibilityScope>,
    pub writer_principal: PrincipalId,
    pub writer_kind: AssertedByKind,
    pub scope: VisibilityScope,
    pub curator: bool,
    pub force: bool,
    pub known_agents: Vec<AgentHint>,
    pub known_members: Vec<MemberHint>,
    pub max_nodes_per_org: u64,
    pub max_edges_per_org: u64,
    pub max_live_edges_per_node: u64,
    pub max_episodes_per_hour: u64,
    pub now: String,
}

/// Summary returned by [`ingest_episode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EpisodeIngestReport {
    pub source_kind: String,
    pub source_id: String,
    pub episode_id: String,
    pub content_hash: String,
    pub skipped_unchanged: bool,
    pub entities_resolved: usize,
    pub entities_created: usize,
    pub facts_asserted: usize,
    pub facts_attached: usize,
    pub facts_skipped: usize,
    pub sources_closed: usize,
    pub forced: bool,
    pub failsafe_overridden: bool,
    pub truncated: ExtractionTruncation,
}

fn bounded_source_ref(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.len() <= SOURCE_REF_MAX_BYTES && !trimmed.chars().any(char::is_control)
    {
        trimmed.to_string()
    } else {
        fallback.to_string()
    }
}

fn one_hour_ago(now: &str) -> UaResult<String> {
    let ts: Timestamp =
        now.parse().map_err(|e| UaError::invalid(format!("invalid RFC 3339 timestamp {now:?}: {e}")))?;
    let earlier = ts
        .checked_sub(SignedDuration::from_hours(1))
        .map_err(|e| UaError::internal(format!("timestamp arithmetic overflow: {e}")))?;
    Ok(ua_core::time::format_ts(earlier))
}

fn coerce_literal_value(datatype: &str, raw: &str) -> Value {
    let t = raw.trim();
    match datatype {
        "integer" => t.parse::<i64>().map(Value::from).unwrap_or_else(|_| Value::String(t.to_string())),
        "decimal" => t
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(t.to_string())),
        "boolean" => match t.to_ascii_lowercase().as_str() {
            "true" | "yes" => Value::Bool(true),
            "false" | "no" => Value::Bool(false),
            _ => Value::String(t.to_string()),
        },
        "json" => serde_json::from_str::<Value>(t).unwrap_or_else(|_| Value::String(t.to_string())),
        _ => Value::String(t.to_string()),
    }
}

fn resolve_entity_for_episode(
    tx: &mut WriteTx<'_>,
    req: &IngestEpisodeRequest,
    class: &str,
    label: &str,
    aliases: &[String],
    keys: &[String],
    writer: &EntityWriter,
) -> UaResult<(String, String, bool)> {
    let is_org = req.visibility == Visibility::Org;
    let (use_aliases, use_keys) = if is_org {
        (aliases.to_vec(), keys.to_vec())
    } else {
        // Private episodes never mint org-unique keys and never attach private
        // aliases onto an existing org-visible entity.
        let norm_label = entity::normalize(label);
        let org_partition = kg::NodePartition {
            visibility: Visibility::Org.as_str(),
            team_id: None,
            owner_type: None,
            owner_id: None,
        };
        let org_matches = kg::find_entities_by_alias(
            tx,
            &req.org_id,
            class,
            &norm_label,
            &VisibilityScope::org_only(),
            org_partition,
            2,
        )?;
        if org_matches.len() == 1 {
            // Exact match to one org-visible entity: reference it read-only
            // without mutating its aliases or keys.
            return Ok((org_matches[0].clone(), class.to_string(), false));
        }
        let mut combined = aliases.to_vec();
        for k in keys {
            if !combined.iter().any(|a| a.eq_ignore_ascii_case(k)) {
                combined.push(k.clone());
            }
        }
        combined.truncate(entity::MAX_ALIASES);
        (combined, Vec::new())
    };

    let res = entity::resolve_or_create(
        tx,
        ResolveRequest {
            org_id: req.org_id.clone(),
            input: EntityInput {
                class: class.to_string(),
                label: label.to_string(),
                aliases: use_aliases,
                keys: use_keys,
                visibility: req.visibility,
                team_id: req.team_id.clone(),
                owner_type: req.owner_type,
                owner_id: req.owner_id.clone(),
            },
            writer: writer.clone(),
            scope: req.scope.clone(),
            max_nodes_per_org: req.max_nodes_per_org,
        },
    )?;
    Ok((res.entity.id, res.entity.class, res.created))
}

struct PredicateMeta {
    domain: String,
    range_class: Option<String>,
    range_datatype: Option<String>,
}

fn push_by_name(
    by_name: &mut HashMap<String, Vec<(String, String)>>,
    norm_name: String,
    class: &str,
    entity_id: &str,
) {
    let entries = by_name.entry(norm_name).or_default();
    if !entries.iter().any(|(c, id)| c == class && id == entity_id) {
        entries.push((class.to_string(), entity_id.to_string()));
    }
}

/// Resolve an entity candidate for `norm_name` taking predicate domain/range
/// class compatibility into account so same-label entities in different classes
/// resolve to the matching class instead of skipping facts (#3180).
fn resolve_candidate_for_class(
    tx: &WriteTx<'_>,
    org_id: &str,
    norm_name: &str,
    preferred_class: Option<&str>,
    expected_class: Option<&str>,
    by_class_name: &HashMap<(String, String), String>,
    by_name: &HashMap<String, Vec<(String, String)>>,
) -> UaResult<Option<String>> {
    if let Some(pref) = preferred_class
        && let Some(id) = by_class_name.get(&(pref.to_string(), norm_name.to_string()))
        && match expected_class {
            Some(exp) => ontology::is_subclass_of(tx, org_id, pref, exp)?,
            None => true,
        }
    {
        return Ok(Some(id.clone()));
    }
    let Some(candidates) = by_name.get(norm_name) else {
        return Ok(None);
    };
    let mut exact_pref: Option<&str> = None;
    let mut exact_exp: Option<&str> = None;
    let mut first_compat: Option<&str> = None;
    for (cand_class, cand_id) in candidates {
        let compat = match expected_class {
            Some(exp) => ontology::is_subclass_of(tx, org_id, cand_class, exp)?,
            None => true,
        };
        if !compat {
            continue;
        }
        if exact_pref.is_none() && preferred_class.is_some_and(|p| cand_class == p) {
            exact_pref = Some(cand_id.as_str());
        }
        if exact_exp.is_none() && expected_class.is_some_and(|e| cand_class == e) {
            exact_exp = Some(cand_id.as_str());
        }
        if first_compat.is_none() {
            first_compat = Some(cand_id.as_str());
        }
    }
    Ok(exact_pref.or(exact_exp).or(first_compat).map(str::to_string))
}

/// Count `(live_facts_total, would_close_count)` for facts currently backed by
/// `prior_episode_id` in `org_id` AFTER the new episode's sources have been
/// attached. Any fact whose live sources all come from `prior_episode_id` and
/// was not asserted directly by a `person` will close when
/// `close_episode_sources(prior_episode_id)` runs.
fn count_prior_episode_closure_impact(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    prior_episode_id: &str,
) -> UaResult<(usize, usize)> {
    let sources = kg::live_sources_for_episode(tx, org_id, prior_episode_id)?;
    let mut edge_ids = BTreeSet::new();
    let mut literal_ids = BTreeSet::new();
    for s in sources {
        if let Some(eid) = s.edge_id {
            edge_ids.insert(eid);
        }
        if let Some(lid) = s.literal_id {
            literal_ids.insert(lid);
        }
    }

    let mut live_total = 0usize;
    let mut would_close = 0usize;
    for eid in edge_ids {
        let Some(edge) = kg::fetch_fact_edge(tx, org_id, &eid)? else { continue };
        if edge.valid_to.is_some() {
            continue;
        }
        live_total += 1;
        if edge.asserted_by_kind == "person" {
            continue;
        }
        let has_other_live = kg::sources_for_edge(tx, org_id, &eid)?
            .into_iter()
            .any(|s| s.closed_at.is_none() && s.episode_id != prior_episode_id);
        if !has_other_live {
            would_close += 1;
        }
    }
    for lid in literal_ids {
        let Some(lit) = kg::fetch_literal(tx, org_id, &lid)? else { continue };
        if lit.valid_to.is_some() {
            continue;
        }
        live_total += 1;
        if lit.asserted_by_kind == "person" {
            continue;
        }
        let has_other_live = kg::sources_for_literal(tx, org_id, &lid)?
            .into_iter()
            .any(|s| s.closed_at.is_none() && s.episode_id != prior_episode_id);
        if !has_other_live {
            would_close += 1;
        }
    }
    Ok((live_total, would_close))
}

/// Ingest one episode inside the caller's write transaction: hash gate, hourly
/// rate cap, deterministic structural extraction, `episode` + `derived_from`,
/// entity resolution, fact assertion/source attachment, `#3119` fail-safe on
/// replacement, prior episode source closure, `kg_ingest_log` update, and one
/// `agent.kg.episode_ingested` ledger event.
pub fn ingest_episode(tx: &mut WriteTx<'_>, req: IngestEpisodeRequest) -> UaResult<EpisodeIngestReport> {
    let org_id = req.org_id.as_str();
    tx.require_active_org(org_id)?;
    let sk = req.source_kind.as_str();
    let source_id = req.source_id.trim();
    if source_id.is_empty()
        || source_id.len() > EXTERNAL_ID_MAX_BYTES
        || source_id.chars().any(char::is_control)
    {
        return Err(UaError::invalid(format!(
            "source_id must be 1-{EXTERNAL_ID_MAX_BYTES} bytes without control characters"
        )));
    }
    let owner_scope =
        episode_owner_scope(req.visibility, req.team_id.as_deref(), req.owner_type, req.owner_id.as_deref())?;
    let content_hash = episode_content_hash(req.visibility, req.title.as_deref(), &req.content);

    // 1. Hash gate: scoped per `(org, source_kind, source_id, owner_scope, extractor)`
    //    and verified against `req.scope` so an unchanged re-ingest never hands
    //    out another caller's hidden `episode_id`.
    let prior_same_scope =
        kg::active_ingest_log(tx, org_id, sk, source_id, &owner_scope, EXTRACTOR_STRUCTURAL)?;
    if let Some(ref prev) = prior_same_scope
        && prev.content_hash == content_hash
        && prev.extractor_version == EXTRACTOR_VERSION
        && !req.force
        && kg::episode_visible(tx, org_id, &prev.episode_id, &req.scope)?
    {
        return Ok(EpisodeIngestReport {
            source_kind: sk.to_string(),
            source_id: source_id.to_string(),
            episode_id: prev.episode_id.clone(),
            content_hash,
            skipped_unchanged: true,
            entities_resolved: 0,
            entities_created: 0,
            facts_asserted: 0,
            facts_attached: 0,
            facts_skipped: 0,
            sources_closed: 0,
            forced: false,
            failsafe_overridden: false,
            truncated: ExtractionTruncation::default(),
        });
    }
    // Collect prior active log rows whose episode is visible to `req.scope`
    // (same owner_scope, or a broader tier such as `org` being narrowed to
    // `private`/`team`). Hidden episodes owned by another caller are never
    // read, superseded, or closed.
    let prior_visible =
        kg::active_visible_ingest_logs(tx, org_id, sk, source_id, EXTRACTOR_STRUCTURAL, &req.scope)?;

    // 2. Per-organization rolling hourly episode cap.
    if req.max_episodes_per_hour > 0 {
        let cutoff = one_hour_ago(&req.now)?;
        let recent = kg::count_ingests_since(tx, org_id, &cutoff)?;
        if recent >= i64::try_from(req.max_episodes_per_hour).unwrap_or(i64::MAX) {
            return Err(UaError::denied(
                "kg_ingest_rate_limited",
                format!(
                    "organization {org_id:?} reached its hourly KG ingest limit ({})",
                    req.max_episodes_per_hour
                ),
            ));
        }
    }

    // 3. Load published ontology predicates (core + org) for front-matter mapping.
    let ont = ontology::list(
        tx,
        org_id,
        &ListFilter {
            name: None,
            include_classes: false,
            include_predicates: true,
            include_drafts: false,
            include_retired: false,
        },
    )?;
    let mut extra_predicates: Vec<PredicateHint> = Vec::new();
    let mut pred_meta: HashMap<String, PredicateMeta> = HashMap::new();
    for p in &ont.predicates {
        pred_meta.insert(
            p.name.trim().to_ascii_lowercase(),
            PredicateMeta {
                domain: p.domain.clone(),
                range_class: p.range_class.clone(),
                range_datatype: p.range_datatype.clone(),
            },
        );
        if p.source != "core" {
            extra_predicates.push(PredicateHint {
                name: p.name.clone(),
                is_literal: p.range_datatype.is_some(),
                range_class: p.range_class.clone(),
            });
        }
    }

    let extracted = extract::extract_structural(&ExtractInput {
        title: req.title.as_deref(),
        content: &req.content,
        members: &req.known_members,
        agents: &req.known_agents,
        extra_predicates: &extra_predicates,
    });

    // 4. Ensure episode node (`<source_kind>:<source_id>:<hash>`) and optional
    //    source node + `derived_from` lineage edge. Episode stores NO text.
    //    Deterministic extracted rows carry `system` / `mirror` provenance so
    //    episode replacement always closes stale extracted facts (never
    //    mistaken for a direct `person` assertion in `close_episode_sources`),
    //    while `kg_ingest_log` and `agent.kg.episode_ingested` record the
    //    triggering caller's identity.
    let ep_ext = episode_external_id_for_scope(req.source_kind, source_id, &owner_scope, &content_hash);
    let mirror_ref = bounded_source_ref(&format!("mirror:kg_ingest:{sk}:{source_id}"), "mirror:kg_ingest");
    let ep_prov = Provenance {
        asserted_by: PrincipalId::system(),
        asserted_by_kind: AssertedByKind::System,
        source_kind: SourceKind::Mirror,
        source_ref: mirror_ref.clone(),
    };
    let (episode_node, _) = graph_node_ensure(
        tx,
        EnsureNodeRequest {
            org_id: org_id.to_string(),
            kind: NodeKind::Episode,
            external_id: ep_ext,
            display_label: None,
            visibility: req.visibility,
            team_id: req.team_id.clone(),
            owner_type: req.owner_type,
            owner_id: req.owner_id.clone(),
            provenance: ep_prov.clone(),
            meta_json: Some(json!({
                "source_kind": sk,
                "content_hash": content_hash,
                "extractor": EXTRACTOR_STRUCTURAL,
                "extractor_version": EXTRACTOR_VERSION,
            })),
            max_nodes_per_org: req.max_nodes_per_org,
        },
    )?;

    if let Some(src_node_kind) = req.source_kind.source_node_kind() {
        let src_owner_type = req.source_owner_type.or(req.owner_type);
        let src_owner_id = req.source_owner_id.clone().or_else(|| req.owner_id.clone());
        let (src_node, _) = graph_node_ensure(
            tx,
            EnsureNodeRequest {
                org_id: org_id.to_string(),
                kind: src_node_kind,
                external_id: source_id.to_string(),
                display_label: None,
                visibility: req.visibility,
                team_id: req.team_id.clone(),
                owner_type: src_owner_type,
                owner_id: src_owner_id,
                provenance: ep_prov.clone(),
                meta_json: None,
                max_nodes_per_org: req.max_nodes_per_org,
            },
        )?;
        if !kg::has_live_derived_from(tx, org_id, &episode_node.id, &src_node.id)? {
            if let Some(ref src_scope) = req.source_scope
                && src_scope != &req.scope
            {
                // Private `memory_note` nodes use `memory.owner_id` (principal
                // UUIDv7) in `push_memory_note_eligibility_sql`, while
                // `episode` nodes use `caller_scope` (verified label). Verify
                // each endpoint under its own authoritative scope and check
                // org/node edge caps before inserting the lineage edge.
                if tx.get_node_by_id(org_id, &episode_node.id, &req.scope)?.is_none()
                    || tx.get_node_by_id(org_id, &src_node.id, src_scope)?.is_none()
                {
                    return Err(UaError::not_found("graph endpoint node not found"));
                }
                if req.max_edges_per_org > 0 && tx.count_org_edges(org_id)? >= req.max_edges_per_org {
                    return Err(UaError::denied(
                        "graph_quota_exceeded",
                        format!("organization {org_id:?} has reached graph_max_edges_per_org"),
                    ));
                }
                if req.max_live_edges_per_node > 0 {
                    let cap = req.max_live_edges_per_node.min(usize::MAX as u64) as usize;
                    for ep_id in [&episode_node.id, &src_node.id] {
                        if tx.count_node_live_edges_capped(org_id, ep_id, cap)? >= cap {
                            return Err(UaError::denied(
                                "node_edge_limit_exceeded",
                                format!("graph node {ep_id} has reached graph_max_live_edges_per_node"),
                            ));
                        }
                    }
                }
                let edge_id = Ulid::generate().to_string();
                kg::insert_derived_from_edge(
                    tx,
                    &edge_id,
                    org_id,
                    &episode_node.id,
                    &src_node.id,
                    ep_prov.asserted_by.as_str(),
                    ep_prov.asserted_by_kind.as_str(),
                    ep_prov.source_kind.as_str(),
                    &ep_prov.source_ref,
                    &req.now,
                )?;
            } else {
                assert_edge(
                    tx,
                    AssertEdgeRequest {
                        org_id: org_id.to_string(),
                        src_id: episode_node.id.clone(),
                        dst_id: src_node.id,
                        kind: EdgeKind::DerivedFrom,
                        assertion_scope: String::new(),
                        state: EdgeState::Active,
                        weight: 1.0,
                        provenance: ep_prov.clone(),
                        valid_from: None,
                        valid_to: None,
                        meta_json: None,
                        scope: req.scope.clone(),
                        generic: false,
                        max_edges_per_org: req.max_edges_per_org,
                        max_live_edges_per_node: req.max_live_edges_per_node,
                        cycle_bounds: CycleCheckPolicy::default(),
                    },
                )?;
            }
        }
    }

    // 5. Resolve/create extracted entities.
    let ent_writer = EntityWriter {
        principal: PrincipalId::system(),
        kind: AssertedByKind::System,
        source_kind: SourceKind::Mirror,
        source_ref: mirror_ref.clone(),
    };
    let mut entities_resolved = 0usize;
    let mut entities_created = 0usize;
    let mut by_class_name: HashMap<(String, String), String> = HashMap::new();
    let mut by_name: HashMap<String, Vec<(String, String)>> = HashMap::new();

    for ent in &extracted.entities {
        let (eid, resolved_class, created) = resolve_entity_for_episode(
            tx,
            &req,
            &ent.class,
            &ent.label,
            &ent.aliases,
            &ent.keys,
            &ent_writer,
        )?;
        entities_resolved += 1;
        if created {
            entities_created += 1;
        }
        let norm_label = entity::normalize(&ent.label);
        by_class_name.insert((resolved_class.clone(), norm_label.clone()), eid.clone());
        push_by_name(&mut by_name, norm_label, &resolved_class, &eid);
        for a in &ent.aliases {
            let na = entity::normalize(a);
            by_class_name.entry((resolved_class.clone(), na.clone())).or_insert_with(|| eid.clone());
            push_by_name(&mut by_name, na, &resolved_class, &eid);
        }
        for k in &ent.keys {
            let nk = entity::normalize(k);
            push_by_name(&mut by_name, nk, &resolved_class, &eid);
        }
    }

    // 6. Assert or attach extracted facts citing `episode_node.id`.
    let fact_writer = FactWriter {
        principal: PrincipalId::system(),
        kind: AssertedByKind::System,
        source_kind: SourceKind::Mirror,
        source_ref: mirror_ref,
    };
    let mut facts_asserted = 0usize;
    let mut facts_attached = 0usize;
    let mut facts_skipped = 0usize;

    for f in &extracted.facts {
        let pred_key = f.predicate.trim().to_ascii_lowercase();
        let pred = pred_meta.get(&pred_key);
        let expected_domain = pred.map(|p| p.domain.as_str());
        let norm_subj = entity::normalize(&f.subject_label);
        let Some(subject_id) = resolve_candidate_for_class(
            tx,
            org_id,
            &norm_subj,
            Some(f.subject_class.as_str()),
            expected_domain,
            &by_class_name,
            &by_name,
        )?
        else {
            facts_skipped += 1;
            continue;
        };
        let (object_id, literal_val) = match &f.object {
            FactObject::Entity { class, label, key } => {
                let norm_obj = entity::normalize(label);
                let expected_range = pred.and_then(|p| p.range_class.as_deref());
                let existing = resolve_candidate_for_class(
                    tx,
                    org_id,
                    &norm_obj,
                    Some(class.as_str()),
                    expected_range,
                    &by_class_name,
                    &by_name,
                )?;
                let oid = match existing {
                    Some(id) => id,
                    None => {
                        let target_class = match expected_range {
                            Some(exp) if !ontology::is_subclass_of(tx, org_id, class, exp)? => exp,
                            _ => class.as_str(),
                        };
                        let keys_slice: Vec<String> = key.iter().cloned().collect();
                        match resolve_entity_for_episode(
                            tx,
                            &req,
                            target_class,
                            label,
                            &[],
                            &keys_slice,
                            &ent_writer,
                        ) {
                            Ok((id, resolved_class, created)) => {
                                entities_resolved += 1;
                                if created {
                                    entities_created += 1;
                                }
                                by_class_name.insert((resolved_class.clone(), norm_obj.clone()), id.clone());
                                push_by_name(&mut by_name, norm_obj, &resolved_class, &id);
                                id
                            }
                            Err(_) => {
                                facts_skipped += 1;
                                continue;
                            }
                        }
                    }
                };
                if oid == subject_id {
                    facts_skipped += 1;
                    continue;
                }
                (Some(oid), None)
            }
            FactObject::Literal { value } => {
                let dt = pred.and_then(|p| p.range_datatype.as_deref()).unwrap_or("string");
                (None, Some(coerce_literal_value(dt, value)))
            }
        };

        let write_res = facts::assert_or_attach_episode_fact(
            tx,
            AssertFactRequest {
                org_id: org_id.to_string(),
                subject: subject_id,
                predicate: f.predicate.clone(),
                object: object_id,
                value: literal_val,
                world_from: None,
                world_to: None,
                valid_from: None,
                confidence: None,
                sources: vec![SourceInput {
                    episode_id: episode_node.id.clone(),
                    span: Some(f.span_json.clone()),
                    extractor: EXTRACTOR_STRUCTURAL.to_string(),
                    extractor_version: EXTRACTOR_VERSION.to_string(),
                    confidence: f.confidence,
                }],
                writer: fact_writer.clone(),
                scope: req.scope.clone(),
                curator: req.curator,
            },
        );
        match write_res {
            Ok(EpisodeFactWrite::Asserted(_)) => facts_asserted += 1,
            Ok(EpisodeFactWrite::Attached { .. }) => facts_attached += 1,
            Ok(EpisodeFactWrite::SkippedHidden) => facts_skipped += 1,
            Err(UaError::InvalidArgument { .. } | UaError::NotFound(_)) => {
                // Informal front-matter values that don't match the resolved
                // subject/object class or datatype are skipped rather than
                // aborting the rest of the episode.
                facts_skipped += 1;
            }
            Err(err) => return Err(err),
        }
    }

    // 7. Replacement + `#3119` fail-safe check and prior source closure over
    //    visible prior episodes only (never closing another caller's hidden
    //    private episode).
    let mut sources_closed = 0usize;
    let mut failsafe_overridden = false;
    let mut superseded_ids = std::collections::BTreeSet::new();
    for prev in &prior_visible {
        if prev.episode_id != episode_node.id {
            let (live_total, would_close) = count_prior_episode_closure_impact(tx, org_id, &prev.episode_id)?;
            if check_replace_failsafe(live_total, would_close, req.force)? {
                failsafe_overridden = true;
            }
            sources_closed += facts::close_episode_sources(tx, org_id, &prev.episode_id, &req.now)?;
        }
        kg::supersede_ingest_log(tx, org_id, &prev.id, &req.now)?;
        superseded_ids.insert(prev.id.clone());
    }
    if let Some(ref prev) = prior_same_scope
        && !superseded_ids.contains(&prev.id)
    {
        kg::supersede_ingest_log(tx, org_id, &prev.id, &req.now)?;
    }

    // 8. Record the new active `kg_ingest_log` row.
    let truncated_json = serde_json::to_string(&extracted.truncated)?;
    let log_row = KgIngestLogRow {
        id: Ulid::generate().to_string(),
        org_id: org_id.to_string(),
        source_kind: sk.to_string(),
        source_id: source_id.to_string(),
        owner_scope,
        content_hash: content_hash.clone(),
        extractor: EXTRACTOR_STRUCTURAL.to_string(),
        extractor_version: EXTRACTOR_VERSION.to_string(),
        episode_id: episode_node.id.clone(),
        status: "active".to_string(),
        entities_count: i64::try_from(entities_resolved).unwrap_or(i64::MAX),
        facts_count: i64::try_from(facts_asserted + facts_attached).unwrap_or(i64::MAX),
        sources_closed: i64::try_from(sources_closed).unwrap_or(i64::MAX),
        forced: req.force,
        truncated_json,
        asserted_by: req.writer_principal.as_str().to_string(),
        asserted_by_kind: req.writer_kind.as_str().to_string(),
        created_at: req.now.clone(),
        superseded_at: None,
    };
    kg::insert_ingest_log(tx, &log_row)?;

    // 9. Emit one `agent.kg.episode_ingested` event on `org_id`'s ledger
    //    (ORG-EVENT-DEFAULT: ids and counts only outside `default`).
    let is_default = org_id == DEFAULT_ORG;
    let originator = if is_default { req.writer_principal.as_str() } else { "system" };
    let payload = if is_default {
        json!({
            "org_id": org_id,
            "episode_id": episode_node.id,
            "source_kind": sk,
            "source_id": source_id,
            "content_hash": content_hash,
            "extractor": EXTRACTOR_STRUCTURAL,
            "extractor_version": EXTRACTOR_VERSION,
            "entities_resolved": entities_resolved,
            "entities_created": entities_created,
            "facts_asserted": facts_asserted,
            "facts_attached": facts_attached,
            "facts_skipped": facts_skipped,
            "sources_closed": sources_closed,
            "forced": req.force,
            "failsafe_overridden": failsafe_overridden,
            "truncated": extracted.truncated,
        })
    } else {
        json!({
            "org_id": org_id,
            "episode_id": episode_node.id,
            "source_kind": sk,
            "entities_resolved": entities_resolved,
            "entities_created": entities_created,
            "facts_asserted": facts_asserted,
            "facts_attached": facts_attached,
            "facts_skipped": facts_skipped,
            "sources_closed": sources_closed,
            "forced": req.force,
            "failsafe_overridden": failsafe_overridden,
        })
    };
    kg::record_kg_event(tx, org_id, EVENT_EPISODE_INGESTED, payload, originator)?;

    Ok(EpisodeIngestReport {
        source_kind: sk.to_string(),
        source_id: source_id.to_string(),
        episode_id: episode_node.id,
        content_hash,
        skipped_unchanged: false,
        entities_resolved,
        entities_created,
        facts_asserted,
        facts_attached,
        facts_skipped,
        sources_closed,
        forced: req.force,
        failsafe_overridden,
        truncated: extracted.truncated,
    })
}
