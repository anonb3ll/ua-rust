//! Governed graph writes: domain-only `graph_node_ensure`, typed edge
//! assertions with hard-bounded acyclicity checks, and edge retraction
//! (`docs/graph.md`).

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ua_core::{DEFAULT_ORG, UaError, UaResult};
use ua_store::graph::{
    AcyclicReachOutcome, GraphEdgeRow, GraphNodePatch, GraphNodeRow, GraphRead, GraphRepo, NewGraphEdge,
    NewGraphNode, VisibilityScope,
};
use ulid::Ulid;

use crate::types::{
    ASSERTION_SCOPE_MAX_BYTES, AssertedByKind, DISPLAY_LABEL_MAX_BYTES, EDGE_META_MAX_BYTES,
    EXTERNAL_ID_MAX_BYTES, EdgeKind, EdgeState, NODE_META_MAX_BYTES, NodeKind, OWNER_ID_MAX_BYTES, OwnerType,
    PrincipalId, Provenance, SourceKind, TEAM_ID_MAX_BYTES, Visibility, encode_meta_json,
    normalize_timestamp,
};

/// Ledger channel for node creation.
pub const EVENT_NODE_CREATED: &str = "agent.graph.node_created";
/// Ledger channel for domain-only node mutable-field updates (C2 slice 1).
pub const EVENT_NODE_UPDATED: &str = "agent.graph.node_updated";
/// Ledger channel for edge assertion.
pub const EVENT_EDGE_ASSERTED: &str = "agent.graph.edge_asserted";
/// Ledger channel for domain-only edge mutable-field updates (C2 slice 1).
pub const EVENT_EDGE_UPDATED: &str = "agent.graph.edge_updated";
/// Ledger channel for edge retraction.
pub const EVENT_EDGE_RETRACTED: &str = "agent.graph.edge_retracted";

/// Maximum nodes visited during one write-time acyclicity check (primary
/// deterministic work bound).
pub const CYCLE_CHECK_MAX_NODES: usize = 1_000;
/// Maximum edges visited during one write-time acyclicity check (primary
/// deterministic work bound).
pub const CYCLE_CHECK_MAX_EDGES: usize = 5_000;
/// Generous wall-clock backstop (ms) for one write-time acyclicity check.
/// Deterministic node and edge caps are the primary limit; the wall-clock
/// backstop interrupts a pathological query via SQLite's progress handler
/// without falsely rejecting small writes under parallel CPU contention.
pub const CYCLE_CHECK_DEADLINE_MS: u64 = 2_000;
/// Sentinel `deadline_ms` value that disables the wall-clock deadline while
/// keeping deterministic node and edge caps (used by schema migrations and
/// bulk imports so slow disks never non-deterministically skip legacy rows).
pub const CYCLE_CHECK_NO_DEADLINE_MS: u64 = u64::MAX;

/// Bounds governing one write-time acyclicity check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CycleCheckBounds {
    pub max_nodes: usize,
    pub max_edges: usize,
    pub deadline_ms: u64,
}

impl CycleCheckBounds {
    /// Default write-time acyclicity bounds for a specific edge kind.
    pub const fn for_kind(kind: EdgeKind) -> Self {
        match kind {
            EdgeKind::DependsOn
            | EdgeKind::SubtaskOf
            | EdgeKind::GoalParent
            | EdgeKind::DelegatesTo
            | EdgeKind::EscalatesTo => Self {
                max_nodes: CYCLE_CHECK_MAX_NODES,
                max_edges: CYCLE_CHECK_MAX_EDGES,
                deadline_ms: CYCLE_CHECK_DEADLINE_MS,
            },
            _ => Self {
                max_nodes: CYCLE_CHECK_MAX_NODES,
                max_edges: CYCLE_CHECK_MAX_EDGES,
                deadline_ms: CYCLE_CHECK_DEADLINE_MS,
            },
        }
    }

    /// Migration / import bounds: keeps the deterministic node and edge caps
    /// while lifting the wall-clock deadline.
    pub const fn for_import(kind: EdgeKind) -> Self {
        let mut b = Self::for_kind(kind);
        b.deadline_ms = CYCLE_CHECK_NO_DEADLINE_MS;
        b
    }
}

impl Default for CycleCheckBounds {
    fn default() -> Self {
        Self {
            max_nodes: CYCLE_CHECK_MAX_NODES,
            max_edges: CYCLE_CHECK_MAX_EDGES,
            deadline_ms: CYCLE_CHECK_DEADLINE_MS,
        }
    }
}

/// Per-edge-kind write-time acyclicity bounds (`docs/graph.md`).
///
/// Parameterizes node, edge, and deadline caps independently for each acyclic
/// edge kind (`depends_on`, `subtask_of`, `goal_parent`, `delegates_to`,
/// `escalates_to`) so individual domains (for example `depends_on` in C2+) can
/// tune their own caps without widening other kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CycleCheckPolicy {
    pub depends_on: CycleCheckBounds,
    pub subtask_of: CycleCheckBounds,
    pub goal_parent: CycleCheckBounds,
    pub delegates_to: CycleCheckBounds,
    pub escalates_to: CycleCheckBounds,
}

impl Default for CycleCheckPolicy {
    fn default() -> Self {
        Self {
            depends_on: CycleCheckBounds::for_kind(EdgeKind::DependsOn),
            subtask_of: CycleCheckBounds::for_kind(EdgeKind::SubtaskOf),
            goal_parent: CycleCheckBounds::for_kind(EdgeKind::GoalParent),
            delegates_to: CycleCheckBounds::for_kind(EdgeKind::DelegatesTo),
            escalates_to: CycleCheckBounds::for_kind(EdgeKind::EscalatesTo),
        }
    }
}

impl CycleCheckPolicy {
    /// Apply uniform `bounds` to every acyclic edge kind.
    pub const fn all(bounds: CycleCheckBounds) -> Self {
        Self {
            depends_on: bounds,
            subtask_of: bounds,
            goal_parent: bounds,
            delegates_to: bounds,
            escalates_to: bounds,
        }
    }

    /// Migration / import policy: keeps every edge kind's deterministic node
    /// and edge caps while lifting the wall-clock deadline.
    pub const fn for_import() -> Self {
        Self {
            depends_on: CycleCheckBounds::for_import(EdgeKind::DependsOn),
            subtask_of: CycleCheckBounds::for_import(EdgeKind::SubtaskOf),
            goal_parent: CycleCheckBounds::for_import(EdgeKind::GoalParent),
            delegates_to: CycleCheckBounds::for_import(EdgeKind::DelegatesTo),
            escalates_to: CycleCheckBounds::for_import(EdgeKind::EscalatesTo),
        }
    }

    /// Return the configured bounds for `kind`, or `None` when `kind` is not
    /// enforced acyclic.
    pub const fn bounds_for(&self, kind: EdgeKind) -> Option<CycleCheckBounds> {
        match kind {
            EdgeKind::DependsOn => Some(self.depends_on),
            EdgeKind::SubtaskOf => Some(self.subtask_of),
            EdgeKind::GoalParent => Some(self.goal_parent),
            EdgeKind::DelegatesTo => Some(self.delegates_to),
            EdgeKind::EscalatesTo => Some(self.escalates_to),
            _ => None,
        }
    }

    /// Return a copy of this policy with `bounds` set for `kind` (no-op for
    /// non-acyclic kinds).
    pub const fn with_kind(mut self, kind: EdgeKind, bounds: CycleCheckBounds) -> Self {
        match kind {
            EdgeKind::DependsOn => self.depends_on = bounds,
            EdgeKind::SubtaskOf => self.subtask_of = bounds,
            EdgeKind::GoalParent => self.goal_parent = bounds,
            EdgeKind::DelegatesTo => self.delegates_to = bounds,
            EdgeKind::EscalatesTo => self.escalates_to = bounds,
            _ => {}
        }
        self
    }
}

/// Request for the internal domain-only [`graph_node_ensure`] primitive.
#[derive(Debug, Clone)]
pub struct EnsureNodeRequest {
    pub org_id: String,
    pub kind: NodeKind,
    pub external_id: String,
    pub display_label: Option<String>,
    pub visibility: Visibility,
    pub team_id: Option<String>,
    pub owner_type: Option<OwnerType>,
    pub owner_id: Option<String>,
    pub provenance: Provenance,
    pub meta_json: Option<Value>,
    /// Per-organization node quota (`0` disables the quota check).
    pub max_nodes_per_org: u64,
}

/// Request to assert a new graph edge.
#[derive(Debug, Clone)]
pub struct AssertEdgeRequest {
    pub org_id: String,
    pub src_id: String,
    pub dst_id: String,
    pub kind: EdgeKind,
    pub assertion_scope: String,
    pub state: EdgeState,
    pub weight: f64,
    pub provenance: Provenance,
    /// Optional explicit `valid_from` (permitted only for `SourceKind::Import`).
    pub valid_from: Option<String>,
    /// Optional explicit `valid_to` (refused for generic assertions; must be `<= now`).
    pub valid_to: Option<String>,
    pub meta_json: Option<Value>,
    /// Caller's visibility scope; both endpoints must be visible in `org_id`.
    pub scope: VisibilityScope,
    /// True when invoked from the public `graph_edge_assert` tool (restricts to
    /// generic-assertable kinds and enforces `contradicts` as `proposed`).
    pub generic: bool,
    /// Per-organization edge quota (`0` disables the quota check).
    pub max_edges_per_org: u64,
    /// Per-node live (`valid_to IS NULL`) incident edge cap (`0` disables the check).
    pub max_live_edges_per_node: u64,
    /// Per-edge-kind write-time acyclicity bounds (each acyclic kind defaults to
    /// `1,000` nodes / `5,000` edges / `2,000 ms`).
    pub cycle_bounds: CycleCheckPolicy,
}

/// Request to retract (close with `valid_to = now`) an existing live edge.
#[derive(Debug, Clone)]
pub struct RetractEdgeRequest {
    pub org_id: String,
    pub edge_id: String,
    pub retractor: PrincipalId,
    pub retractor_kind: AssertedByKind,
    /// Optional explicit `valid_to` (defaults to current hub time; must be `<= now`).
    pub valid_to: Option<String>,
    /// True when invoked from the public `graph_edge_retract` tool (refuses
    /// domain-owned edge kinds).
    pub generic: bool,
}

/// Whether `who` is shaped as the immutable id of a `kind` principal (an
/// agent's, node's, or user's UUIDv7, slice I7e of `docs/identity-migration.md`
/// and #3125). Only the shape: `ua-store` checks that the id is a live
/// principal or active organization member when a node or edge row is written
/// (`principal_id_required`).
fn is_principal_id(who: &PrincipalId, kind: AssertedByKind) -> bool {
    match kind {
        AssertedByKind::Agent => who.as_str().parse::<ua_core::names::AgentId>().is_ok(),
        AssertedByKind::Node => who.as_str().parse::<ua_core::names::NodeId>().is_ok(),
        AssertedByKind::Person => who.as_str().parse::<ua_core::names::UserId>().is_ok(),
        AssertedByKind::System => false,
    }
}

/// The non-default-organization fence (`docs/graph.md`, ruling 2, moved to
/// ids by slice I7e and #3125): outside `'default'`, a write names its
/// principal by immutable id (an agent's, node's, or user's UUIDv7), never by
/// label, or is the hub's own mirror or import. A caller without an id is
/// refused.
fn principal_id_refusal(org_id: &str) -> UaError {
    UaError::denied(
        "principal_id_required",
        format!(
            "non-system graph writes in non-default organization {org_id:?} must name the writer by its \
             immutable principal id (an agent's, node's, or user's); a label, or a principal without an id, \
             is refused"
        ),
    )
}

fn check_non_default_org_principal(org_id: &str, prov: &Provenance) -> UaResult<()> {
    if org_id != DEFAULT_ORG {
        let is_system_mirror_or_import = prov.asserted_by.is_system()
            && prov.asserted_by_kind == AssertedByKind::System
            && matches!(prov.source_kind, SourceKind::Mirror | SourceKind::Import);
        if !is_system_mirror_or_import && !is_principal_id(&prov.asserted_by, prov.asserted_by_kind) {
            return Err(principal_id_refusal(org_id));
        }
    }
    Ok(())
}

/// Fail-closed bounded reachability check: verifies no live same-kind path from
/// `dst_id` back to `src_id` exists in `org_id`.
///
/// Returns:
/// - `Ok(())` when reachable nodes are exhausted without reaching `src_id`;
/// - `Err(invalid_argument, reason_code = "cycle_detected")` on a real cycle;
/// - `Err(invalid_argument, reason_code = "cycle_check_bound_exceeded")` when
///   any of `(max_nodes, max_edges, deadline_ms)` is exceeded before exhaustion.
pub fn check_acyclic<R: GraphRead>(
    repo: &mut R,
    org_id: &str,
    src_id: &str,
    dst_id: &str,
    kind: EdgeKind,
    bounds: CycleCheckBounds,
) -> UaResult<()> {
    if src_id == dst_id {
        return Err(UaError::invalid_code(
            "cycle_detected",
            format!("edge {kind} from {src_id} to itself would create a cycle"),
        ));
    }
    let no_deadline = bounds.deadline_ms == CYCLE_CHECK_NO_DEADLINE_MS;
    let started = Instant::now();
    let deadline_at = if no_deadline {
        started + Duration::from_secs(86_400 * 365)
    } else {
        let deadline = Duration::from_millis(bounds.deadline_ms);
        if bounds.deadline_ms == 0 || started.elapsed() >= deadline {
            return Err(UaError::invalid_code(
                "cycle_check_bound_exceeded",
                format!("acyclicity check for {kind} exceeded deadline of {} ms", bounds.deadline_ms),
            ));
        }
        started + deadline
    };
    let outcome = repo.bounded_acyclic_reach(
        org_id,
        src_id,
        dst_id,
        kind.as_str(),
        bounds.max_nodes,
        bounds.max_edges,
        deadline_at,
    )?;
    match outcome {
        AcyclicReachOutcome::Acyclic => Ok(()),
        AcyclicReachOutcome::CycleDetected => Err(UaError::invalid_code(
            "cycle_detected",
            format!("asserting {kind} ({src_id} -> {dst_id}) would create a cycle"),
        )),
        AcyclicReachOutcome::BoundExceeded("deadline") => Err(UaError::invalid_code(
            "cycle_check_bound_exceeded",
            format!("acyclicity check for {kind} exceeded deadline of {} ms", bounds.deadline_ms),
        )),
        AcyclicReachOutcome::BoundExceeded(which) => Err(UaError::invalid_code(
            "cycle_check_bound_exceeded",
            format!(
                "acyclicity check for {kind} exceeded {which} cap (max_nodes={}, max_edges={})",
                bounds.max_nodes, bounds.max_edges
            ),
        )),
    }
}

fn validate_optional_id(val: Option<&str>, field: &str, max_bytes: usize) -> UaResult<()> {
    if let Some(raw) = val {
        let trimmed = raw.trim();
        if trimmed.is_empty() || raw.len() > max_bytes {
            return Err(UaError::invalid(format!("{field} must be 1-{max_bytes} bytes")));
        }
        if raw.chars().any(char::is_control) {
            return Err(UaError::invalid(format!("{field} must not contain control characters")));
        }
    }
    Ok(())
}

/// Domain-only internal primitive: create a `graph_nodes` row if
/// `(org_id, kind, external_id)` is absent, and touch nothing if it already
/// exists. Never exposed as a public tool (`docs/graph.md`, Security model §1).
pub fn graph_node_ensure<R: GraphRepo>(
    repo: &mut R,
    req: EnsureNodeRequest,
) -> UaResult<(GraphNodeRow, bool)> {
    if req.kind == NodeKind::Entity {
        return Err(UaError::invalid(
            "entity nodes are written by ua_graph::entity::resolve_or_create, not graph_node_ensure",
        ));
    }
    repo.require_org_exists(&req.org_id)?;
    req.provenance.validate()?;
    check_non_default_org_principal(&req.org_id, &req.provenance)?;

    let ext = req.external_id.trim();
    if ext.is_empty() || ext.len() > EXTERNAL_ID_MAX_BYTES {
        return Err(UaError::invalid(format!("external_id must be 1-{EXTERNAL_ID_MAX_BYTES} bytes")));
    }
    if ext.chars().any(char::is_control) {
        return Err(UaError::invalid("external_id must not contain control characters"));
    }
    if let Some(ref lbl) = req.display_label
        && lbl.len() > DISPLAY_LABEL_MAX_BYTES
    {
        return Err(UaError::invalid(format!(
            "display_label must be at most {DISPLAY_LABEL_MAX_BYTES} bytes"
        )));
    }
    validate_optional_id(req.team_id.as_deref(), "team_id", TEAM_ID_MAX_BYTES)?;
    validate_optional_id(req.owner_id.as_deref(), "owner_id", OWNER_ID_MAX_BYTES)?;
    match req.visibility {
        Visibility::Team => {
            if req.team_id.as_deref().map(str::trim).is_none_or(str::is_empty) {
                return Err(UaError::invalid("team visibility requires team_id"));
            }
        }
        Visibility::Private => {
            if req.owner_type.is_none() || req.owner_id.as_deref().map(str::trim).is_none_or(str::is_empty) {
                return Err(UaError::invalid("private visibility requires owner_type and owner_id"));
            }
        }
        Visibility::Org => {}
    }
    let meta_json = encode_meta_json(req.meta_json.as_ref(), NODE_META_MAX_BYTES)?;

    if let Some(existing) = repo.find_node_by_external_internal(&req.org_id, req.kind.as_str(), ext)? {
        return Ok((existing, false));
    }

    if req.max_nodes_per_org > 0 {
        let count = repo.count_org_nodes(&req.org_id)?;
        if count >= req.max_nodes_per_org {
            return Err(UaError::denied(
                "graph_quota_exceeded",
                format!(
                    "organization {:?} has reached graph_max_nodes_per_org ({})",
                    req.org_id, req.max_nodes_per_org
                ),
            ));
        }
    }

    let id = Ulid::generate().to_string();
    let now_str = ua_core::time::now();

    // ORG-EVENT-DEFAULT: non-default org events omit display_label, external_id,
    // and meta_json, and stamp originator 'system'.
    let is_default = req.org_id == DEFAULT_ORG;
    let originator = if is_default { req.provenance.asserted_by.as_str() } else { "system" };
    let payload = if is_default {
        json!({
            "org_id": req.org_id,
            "node_id": id,
            "kind": req.kind.as_str(),
            "external_id": ext,
            "visibility": req.visibility.as_str(),
            "asserted_by": req.provenance.asserted_by.as_str(),
            "asserted_by_kind": req.provenance.asserted_by_kind.as_str(),
        })
    } else {
        json!({
            "org_id": req.org_id,
            "node_id": id,
            "kind": req.kind.as_str(),
            "visibility": req.visibility.as_str(),
        })
    };
    let seq = repo.record_event(EVENT_NODE_CREATED, payload, originator)?;
    let (source_kind, source_ref) = match (req.provenance.source_kind, seq) {
        (SourceKind::Event, Some(s)) => (SourceKind::Event.as_str().to_string(), format!("event:{s}")),
        (SourceKind::Event, None) => {
            (SourceKind::Tool.as_str().to_string(), req.provenance.source_ref.trim().to_string())
        }
        (k, _) => (k.as_str().to_string(), req.provenance.source_ref.trim().to_string()),
    };

    let new_node = NewGraphNode {
        id,
        org_id: req.org_id,
        kind: req.kind.as_str().to_string(),
        external_id: ext.to_string(),
        display_label: req.display_label,
        visibility: req.visibility.as_str().to_string(),
        team_id: req.team_id,
        owner_type: req.owner_type.map(|o| o.as_str().to_string()),
        owner_id: req.owner_id,
        asserted_by: req.provenance.asserted_by.as_str().to_string(),
        asserted_by_kind: req.provenance.asserted_by_kind.as_str().to_string(),
        source_kind,
        source_ref,
        meta_json,
        created_at: now_str.clone(),
        updated_at: now_str,
    };
    repo.ensure_node(&new_node)
}

/// Assert a typed graph edge inside the caller's write transaction.
///
/// Never creates missing nodes; both endpoints must already exist in `org_id`
/// and be visible in `req.scope` (else returns `not_found`, identical for
/// nonexistent, foreign-org, and hidden endpoints).
pub fn assert_edge<R: GraphRepo>(repo: &mut R, req: AssertEdgeRequest) -> UaResult<GraphEdgeRow> {
    repo.require_org_exists(&req.org_id)?;
    req.provenance.validate()?;

    if req.generic && !req.kind.is_generic_assertable() {
        return Err(UaError::denied(
            "domain_owned_edge",
            format!(
                "edge kind {:?} is domain-owned and cannot be asserted via generic graph tools",
                req.kind.as_str()
            ),
        ));
    }
    check_non_default_org_principal(&req.org_id, &req.provenance)?;

    if !req.weight.is_finite() || req.weight <= 0.0 || req.weight > 1000.0 {
        return Err(UaError::invalid("weight must be finite and in (0.0, 1000.0]"));
    }
    if req.generic && !req.assertion_scope.is_empty() {
        return Err(UaError::denied(
            "reserved_assertion_scope",
            "generic graph edge assertions must use an empty assertion_scope; scoped assertions are reserved for domain code",
        ));
    }
    if req.assertion_scope.len() > ASSERTION_SCOPE_MAX_BYTES {
        return Err(UaError::invalid(format!(
            "assertion_scope must be at most {ASSERTION_SCOPE_MAX_BYTES} bytes"
        )));
    }
    if req.assertion_scope.chars().any(char::is_control) {
        return Err(UaError::invalid("assertion_scope must not contain control characters"));
    }
    if req.src_id.trim().is_empty() || req.dst_id.trim().is_empty() {
        return Err(UaError::invalid("src_id and dst_id must be non-empty"));
    }
    if req.src_id == req.dst_id {
        return Err(UaError::invalid("self-loop edges (src_id == dst_id) are not allowed"));
    }

    // Generic assertions: `contradicts` must be `proposed`; other generic kinds must be `active`.
    if req.generic {
        match req.kind {
            EdgeKind::Contradicts if req.state != EdgeState::Proposed => {
                return Err(UaError::invalid("generic contradicts assertions must use state = 'proposed'"));
            }
            EdgeKind::Contradicts => {}
            _ if req.state != EdgeState::Active => {
                return Err(UaError::invalid("only contradicts edges may use state = 'proposed'"));
            }
            _ => {}
        }
        if req.valid_from.is_some() {
            return Err(UaError::invalid(
                "generic edge assertions cannot supply valid_from (set by hub to asserted_at)",
            ));
        }
        if req.valid_to.is_some() {
            return Err(UaError::invalid(
                "generic edge assertions cannot supply valid_to (assert live, retract later)",
            ));
        }
    } else if req.state == EdgeState::Proposed && req.kind != EdgeKind::Contradicts {
        return Err(UaError::invalid("only contradicts edges may use state = 'proposed'"));
    }

    let meta_json = encode_meta_json(req.meta_json.as_ref(), EDGE_META_MAX_BYTES)?;

    // Zero existence oracle: both endpoints must exist in org_id and be visible.
    let src = repo
        .get_node_by_id(&req.org_id, &req.src_id, &req.scope)?
        .ok_or_else(|| UaError::not_found("graph endpoint node not found"))?;
    let dst = repo
        .get_node_by_id(&req.org_id, &req.dst_id, &req.scope)?
        .ok_or_else(|| UaError::not_found("graph endpoint node not found"))?;

    let src_kind = NodeKind::parse(&src.kind)?;
    let dst_kind = NodeKind::parse(&dst.kind)?;
    if !req.kind.allowed_endpoints(src_kind, dst_kind) {
        return Err(UaError::invalid_code(
            "invalid_endpoint_kind",
            format!(
                "edge kind {:?} does not allow endpoints ({} -> {})",
                req.kind.as_str(),
                src_kind.as_str(),
                dst_kind.as_str()
            ),
        ));
    }

    if req.max_edges_per_org > 0 {
        let count = repo.count_org_edges(&req.org_id)?;
        if count >= req.max_edges_per_org {
            return Err(UaError::denied(
                "graph_quota_exceeded",
                format!(
                    "organization {:?} has reached graph_max_edges_per_org ({})",
                    req.org_id, req.max_edges_per_org
                ),
            ));
        }
    }

    if req.max_live_edges_per_node > 0 && req.valid_to.is_none() {
        let cap = req.max_live_edges_per_node.min(usize::MAX as u64) as usize;
        for endpoint_id in [&src.id, &dst.id] {
            let live_count = repo.count_node_live_edges_capped(&req.org_id, endpoint_id, cap)?;
            if live_count >= cap {
                return Err(UaError::denied(
                    "node_edge_limit_exceeded",
                    format!(
                        "graph node {endpoint_id} has reached graph_max_live_edges_per_node ({})",
                        req.max_live_edges_per_node
                    ),
                ));
            }
        }
    }

    // Write-time bounded acyclicity check (fail-closed), parameterized per edge kind.
    if req.valid_to.is_none()
        && let Some(bounds) = req.cycle_bounds.bounds_for(req.kind)
    {
        check_acyclic(repo, &req.org_id, &src.id, &dst.id, req.kind, bounds)?;
    }

    let edge_id = Ulid::generate().to_string();
    let asserted_at = ua_core::time::now();
    let valid_from = match req.valid_from.as_deref() {
        Some(raw) => {
            if req.provenance.source_kind != SourceKind::Import {
                return Err(UaError::invalid("valid_from may be supplied only for source_kind = 'import'"));
            }
            let vf = normalize_timestamp(raw, "valid_from")?;
            if vf > asserted_at {
                return Err(UaError::invalid("import valid_from must be <= asserted_at"));
            }
            vf
        }
        None => asserted_at.clone(),
    };
    let valid_to = match req.valid_to.as_deref() {
        Some(raw) => {
            let vt = normalize_timestamp(raw, "valid_to")?;
            if vt > asserted_at {
                return Err(UaError::invalid_code("future_valid_to", "valid_to must be <= current hub time"));
            }
            if vt < valid_from {
                return Err(UaError::invalid("valid_to must be >= valid_from"));
            }
            Some(vt)
        }
        None => None,
    };

    // Same-transaction ledger append; if insert_edge fails on a uniqueness
    // constraint, the enclosing WriteTx rolls back both writes atomically.
    let is_default = req.org_id == DEFAULT_ORG;
    let originator = if is_default { req.provenance.asserted_by.as_str() } else { "system" };
    let payload = if is_default {
        json!({
            "org_id": req.org_id,
            "edge_id": edge_id,
            "src_id": src.id,
            "dst_id": dst.id,
            "kind": req.kind.as_str(),
            "state": req.state.as_str(),
            "asserted_by": req.provenance.asserted_by.as_str(),
            "asserted_by_kind": req.provenance.asserted_by_kind.as_str(),
        })
    } else {
        json!({
            "org_id": req.org_id,
            "edge_id": edge_id,
            "src_id": src.id,
            "dst_id": dst.id,
            "kind": req.kind.as_str(),
            "state": req.state.as_str(),
        })
    };
    let seq = repo.record_event(EVENT_EDGE_ASSERTED, payload, originator)?;
    let (source_kind, source_ref) = match (req.provenance.source_kind, seq) {
        (SourceKind::Event | SourceKind::Tool, Some(s)) if req.generic => {
            (SourceKind::Event.as_str().to_string(), format!("event:{s}"))
        }
        (SourceKind::Event, Some(s)) => (SourceKind::Event.as_str().to_string(), format!("event:{s}")),
        (SourceKind::Event, None) => {
            (SourceKind::Tool.as_str().to_string(), req.provenance.source_ref.trim().to_string())
        }
        (k, _) => (k.as_str().to_string(), req.provenance.source_ref.trim().to_string()),
    };

    let new_edge = NewGraphEdge {
        id: edge_id,
        org_id: req.org_id,
        src_id: src.id,
        dst_id: dst.id,
        kind: req.kind.as_str().to_string(),
        assertion_scope: req.assertion_scope,
        state: req.state.as_str().to_string(),
        weight: req.weight,
        asserted_by: req.provenance.asserted_by.as_str().to_string(),
        asserted_by_kind: req.provenance.asserted_by_kind.as_str().to_string(),
        asserted_at,
        source_kind,
        source_ref,
        valid_from,
        valid_to,
        meta_json,
    };
    repo.insert_edge(&new_edge)
}

/// Explicit patch state for a nullable mutable field on `graph_nodes`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FieldPatch<T> {
    /// Leave the existing column value untouched.
    #[default]
    Unchanged,
    /// Clear the column to `NULL`.
    Clear,
    /// Set the column to a new value.
    Set(T),
}

impl<T> FieldPatch<T> {
    fn apply(self, current: Option<T>) -> Option<T> {
        match self {
            FieldPatch::Unchanged => current,
            FieldPatch::Clear => None,
            FieldPatch::Set(v) => Some(v),
        }
    }
}

/// Request for the domain-only [`graph_node_update`] primitive (`docs/graph.md`, C2 slice 1).
///
/// Updates only mutable columns (`visibility`, `team_id`, `owner_type`,
/// `owner_id`, `display_label`, `meta_json`, `archived_at`) and never touches
/// identity or provenance columns. Never exposed as a generic or public tool.
#[derive(Debug, Clone)]
pub struct UpdateNodeRequest {
    pub org_id: String,
    pub node_id: String,
    /// Verified principal performing the update. Pre-#2790: in non-default
    /// organizations, only `PrincipalId::system()` with `AssertedByKind::System`
    /// is permitted.
    pub actor: PrincipalId,
    pub actor_kind: AssertedByKind,
    /// Optional new visibility tier (`private`, `team`, `org`).
    pub visibility: Option<Visibility>,
    /// Patch for `team_id` (required when resulting visibility is `team`).
    pub team_id: FieldPatch<String>,
    /// Patch for `owner_type` (required when resulting visibility is `private`).
    pub owner_type: FieldPatch<OwnerType>,
    /// Patch for `owner_id` (required when resulting visibility is `private`).
    pub owner_id: FieldPatch<String>,
    /// Patch for `display_label` (at most `DISPLAY_LABEL_MAX_BYTES` UTF-8 bytes).
    pub display_label: FieldPatch<String>,
    /// Optional replacement JSON object for `meta_json` (at most `NODE_META_MAX_BYTES`).
    pub meta_json: Option<Value>,
    /// Patch for `archived_at` (RFC 3339 timestamp `<= now`, or `Clear` to unarchive).
    pub archived_at: FieldPatch<String>,
}

/// Request for the domain-only [`graph_edge_update_weight`] primitive
/// (`docs/graph.md`, C2 slice 1).
///
/// Updates only `weight` on a live (`valid_to IS NULL`) edge in `org_id` and
/// appends `agent.graph.edge_updated` in the same write transaction. Never
/// exposed as a generic or public tool.
#[derive(Debug, Clone)]
pub struct UpdateEdgeWeightRequest {
    pub org_id: String,
    pub edge_id: String,
    /// Verified principal performing the update. Pre-#2790: in non-default
    /// organizations, only `PrincipalId::system()` with `AssertedByKind::System`
    /// is permitted.
    pub actor: PrincipalId,
    pub actor_kind: AssertedByKind,
    /// New finite edge weight in `(0.0, 1000.0]`.
    pub weight: f64,
}

fn validate_actor(org_id: &str, actor: &PrincipalId, actor_kind: AssertedByKind) -> UaResult<()> {
    if actor.is_system() != (actor_kind == AssertedByKind::System) {
        return Err(UaError::invalid("actor = 'system' requires actor_kind = 'system' and vice versa"));
    }
    if org_id != DEFAULT_ORG && actor_kind != AssertedByKind::System && !is_principal_id(actor, actor_kind) {
        return Err(principal_id_refusal(org_id));
    }
    Ok(())
}

/// Domain-only internal primitive (`docs/graph.md`, C2 slice 1): update only
/// the mutable columns (`visibility`, `team_id`, `owner_type`, `owner_id`,
/// `display_label`, `meta_json`, `archived_at`) of an existing node in
/// `org_id`, appending an attributed `agent.graph.node_updated` ledger event in
/// the same write transaction.
///
/// Returns `(row, changed)`. When no mutable field actually changes, touches
/// neither `graph_nodes` nor `event_log` and returns `(existing, false)`.
/// Never exposed as a generic or public tool.
pub fn graph_node_update<R: GraphRepo>(
    repo: &mut R,
    req: UpdateNodeRequest,
) -> UaResult<(GraphNodeRow, bool)> {
    repo.require_org_exists(&req.org_id)?;
    validate_actor(&req.org_id, &req.actor, req.actor_kind)?;

    let existing = repo
        .find_node_by_id_internal(&req.org_id, &req.node_id)?
        .ok_or_else(|| UaError::not_found("graph node not found"))?;

    let new_visibility = match req.visibility {
        Some(v) => v,
        None => match existing.visibility.as_str() {
            "private" => Visibility::Private,
            "team" => Visibility::Team,
            "org" => Visibility::Org,
            other => return Err(UaError::internal(format!("invalid stored node visibility {other:?}"))),
        },
    };
    let new_team_id = req.team_id.apply(existing.team_id.clone());
    let new_owner_type = match req.owner_type {
        FieldPatch::Unchanged => existing.owner_type.clone(),
        FieldPatch::Clear => None,
        FieldPatch::Set(ot) => Some(ot.as_str().to_string()),
    };
    let new_owner_id = req.owner_id.apply(existing.owner_id.clone());
    let new_display_label = req.display_label.apply(existing.display_label.clone());
    if let Some(ref lbl) = new_display_label
        && lbl.len() > DISPLAY_LABEL_MAX_BYTES
    {
        return Err(UaError::invalid(format!(
            "display_label must be at most {DISPLAY_LABEL_MAX_BYTES} bytes"
        )));
    }
    validate_optional_id(new_team_id.as_deref(), "team_id", TEAM_ID_MAX_BYTES)?;
    validate_optional_id(new_owner_id.as_deref(), "owner_id", OWNER_ID_MAX_BYTES)?;
    match new_visibility {
        Visibility::Team => {
            if new_team_id.as_deref().map(str::trim).is_none_or(str::is_empty) {
                return Err(UaError::invalid("team visibility requires team_id"));
            }
        }
        Visibility::Private => {
            if new_owner_type.is_none() || new_owner_id.as_deref().map(str::trim).is_none_or(str::is_empty) {
                return Err(UaError::invalid("private visibility requires owner_type and owner_id"));
            }
        }
        Visibility::Org => {}
    }
    let new_meta_json = match req.meta_json.as_ref() {
        Some(v) => encode_meta_json(Some(v), NODE_META_MAX_BYTES)?,
        None => existing.meta_json.clone(),
    };
    let now_str = ua_core::time::now();
    let new_archived_at = match req.archived_at {
        FieldPatch::Unchanged => existing.archived_at.clone(),
        FieldPatch::Clear => None,
        FieldPatch::Set(raw) => {
            let ts = normalize_timestamp(&raw, "archived_at")?;
            if ts > now_str {
                return Err(UaError::invalid_code(
                    "future_archived_at",
                    "archived_at must be <= current hub time",
                ));
            }
            Some(ts)
        }
    };

    let mut changed_fields: Vec<&'static str> = Vec::new();
    if new_visibility.as_str() != existing.visibility {
        changed_fields.push("visibility");
    }
    if new_team_id != existing.team_id {
        changed_fields.push("team_id");
    }
    if new_owner_type != existing.owner_type {
        changed_fields.push("owner_type");
    }
    if new_owner_id != existing.owner_id {
        changed_fields.push("owner_id");
    }
    if new_display_label != existing.display_label {
        changed_fields.push("display_label");
    }
    if new_meta_json != existing.meta_json {
        changed_fields.push("meta_json");
    }
    if new_archived_at != existing.archived_at {
        changed_fields.push("archived_at");
    }
    if changed_fields.is_empty() {
        return Ok((existing, false));
    }

    let patch = GraphNodePatch {
        display_label: new_display_label,
        visibility: new_visibility.as_str().to_string(),
        team_id: new_team_id,
        owner_type: new_owner_type,
        owner_id: new_owner_id,
        meta_json: new_meta_json,
        archived_at: new_archived_at,
        updated_at: now_str,
    };
    let updated = repo
        .update_node_mutable(&req.org_id, &existing.id, &patch)?
        .ok_or_else(|| UaError::not_found("graph node not found"))?;

    // ORG-EVENT-DEFAULT: non-default org events stamp originator `'system'` and
    // omit display_label, meta_json, owner_id, team_id, and actor labels — keeping
    // only org_id, node_id, kind, changed_fields, and safe structural transitions.
    let is_default = req.org_id == DEFAULT_ORG;
    let originator = if is_default { req.actor.as_str() } else { "system" };
    let mut payload = if is_default {
        json!({
            "org_id": req.org_id,
            "node_id": updated.id,
            "kind": updated.kind,
            "changed_fields": changed_fields,
            "updated_by": req.actor.as_str(),
            "updated_by_kind": req.actor_kind.as_str(),
        })
    } else {
        json!({
            "org_id": req.org_id,
            "node_id": updated.id,
            "kind": updated.kind,
            "changed_fields": changed_fields,
        })
    };
    if let Some(obj) = payload.as_object_mut() {
        if existing.visibility != updated.visibility {
            obj.insert("old_visibility".into(), json!(existing.visibility));
            obj.insert("new_visibility".into(), json!(updated.visibility));
        }
        if is_default && existing.owner_type != updated.owner_type {
            obj.insert("old_owner_type".into(), json!(existing.owner_type));
            obj.insert("new_owner_type".into(), json!(updated.owner_type));
        }
        if existing.archived_at != updated.archived_at {
            if is_default {
                obj.insert("old_archived_at".into(), json!(existing.archived_at));
                obj.insert("new_archived_at".into(), json!(updated.archived_at));
            } else {
                obj.insert("old_archived".into(), json!(existing.archived_at.is_some()));
                obj.insert("new_archived".into(), json!(updated.archived_at.is_some()));
            }
        }
    }
    repo.record_event(EVENT_NODE_UPDATED, payload, originator)?;
    Ok((updated, true))
}

/// Domain-only internal primitive (`docs/graph.md`, C2 slice 1): update
/// `graph_edges.weight` on a live (`valid_to IS NULL`) edge in `org_id`,
/// appending an attributed `agent.graph.edge_updated` ledger event in the same
/// write transaction.
///
/// Returns `(row, changed)`. Closed edges are refused (`edge_already_closed`)
/// to preserve historical `as_of` snapshots. Never exposed as a public tool.
pub fn graph_edge_update_weight<R: GraphRepo>(
    repo: &mut R,
    req: UpdateEdgeWeightRequest,
) -> UaResult<(GraphEdgeRow, bool)> {
    repo.require_org_exists(&req.org_id)?;
    validate_actor(&req.org_id, &req.actor, req.actor_kind)?;
    if !req.weight.is_finite() || req.weight <= 0.0 || req.weight > 1000.0 {
        return Err(UaError::invalid("weight must be finite and in (0.0, 1000.0]"));
    }

    let existing = repo
        .get_edge_by_id(&req.org_id, &req.edge_id)?
        .ok_or_else(|| UaError::not_found("graph edge not found"))?;
    if existing.valid_to.is_some() {
        return Err(UaError::conflict_code(
            "edge_already_closed",
            format!("graph edge {} is already retracted/closed", existing.id),
        ));
    }
    if existing.weight == req.weight {
        return Ok((existing, false));
    }

    let updated = repo
        .update_edge_weight(&req.org_id, &existing.id, req.weight)?
        .ok_or_else(|| UaError::not_found("graph edge not found"))?;

    let is_default = req.org_id == DEFAULT_ORG;
    let originator = if is_default { req.actor.as_str() } else { "system" };
    let payload = if is_default {
        json!({
            "org_id": req.org_id,
            "edge_id": updated.id,
            "src_id": updated.src_id,
            "dst_id": updated.dst_id,
            "kind": updated.kind,
            "changed_fields": ["weight"],
            "old_weight": existing.weight,
            "new_weight": updated.weight,
            "updated_by": req.actor.as_str(),
            "updated_by_kind": req.actor_kind.as_str(),
        })
    } else {
        json!({
            "org_id": req.org_id,
            "edge_id": updated.id,
            "src_id": updated.src_id,
            "dst_id": updated.dst_id,
            "kind": updated.kind,
            "changed_fields": ["weight"],
            "old_weight": existing.weight,
            "new_weight": updated.weight,
        })
    };
    repo.record_event(EVENT_EDGE_UPDATED, payload, originator)?;
    Ok((updated, true))
}

/// Retract (close with `valid_to`) a live graph edge, preserving `as_of`
/// history and original `asserted_by`.
///
/// Authority checks (original asserter vs `Operator`/`LifecycleOperator`) run
/// in `ua-tools` (`families/graph_store.rs`) via `ua-org::authz` before calling
/// this function.
pub fn retract_edge<R: GraphRepo>(repo: &mut R, req: RetractEdgeRequest) -> UaResult<GraphEdgeRow> {
    repo.require_org_exists(&req.org_id)?;
    validate_actor(&req.org_id, &req.retractor, req.retractor_kind)?;

    let edge = repo
        .get_edge_by_id(&req.org_id, &req.edge_id)?
        .ok_or_else(|| UaError::not_found("graph edge not found"))?;
    let kind = EdgeKind::parse(&edge.kind)?;
    if req.generic && !kind.is_generic_assertable() {
        return Err(UaError::denied(
            "domain_owned_edge",
            format!(
                "edge kind {:?} is domain-owned and cannot be retracted via generic graph tools",
                kind.as_str()
            ),
        ));
    }
    if edge.valid_to.is_some() {
        return Err(UaError::conflict_code(
            "edge_already_closed",
            format!("graph edge {} is already retracted/closed", edge.id),
        ));
    }

    let vt = match req.valid_to.as_deref() {
        Some(raw) => normalize_timestamp(raw, "valid_to")?,
        None => ua_core::time::now(),
    };
    let closed = repo
        .close_edge(&req.org_id, &edge.id, &vt)?
        .ok_or_else(|| UaError::not_found("graph edge not found"))?;

    let is_default = req.org_id == DEFAULT_ORG;
    let originator = if is_default { req.retractor.as_str() } else { "system" };
    let payload = if is_default {
        json!({
            "org_id": req.org_id,
            "edge_id": closed.id,
            "src_id": closed.src_id,
            "dst_id": closed.dst_id,
            "kind": closed.kind,
            "valid_to": closed.valid_to,
            "retracted_by": req.retractor.as_str(),
            "retracted_by_kind": req.retractor_kind.as_str(),
        })
    } else {
        json!({
            "org_id": req.org_id,
            "edge_id": closed.id,
            "src_id": closed.src_id,
            "dst_id": closed.dst_id,
            "kind": closed.kind,
            "valid_to": closed.valid_to,
        })
    };
    repo.record_event(EVENT_EDGE_RETRACTED, payload, originator)?;
    Ok(closed)
}
