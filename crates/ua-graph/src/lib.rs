//! Shared tenant-scoped graph store domain (`docs/graph.md`, C1).
//!
//! This crate owns:
//! - the `graph.v1` and `organization.v1.graph` schema parts ([`schema`]),
//! - the closed node/edge kind enums, endpoint-kind matrix, and validated
//!   provenance types ([`types`]),
//! - domain-internal `graph_node_ensure`, governed edge assertion with
//!   hard-bounded write-time acyclicity checks, and edge retraction ([`write`]),
//! - bounded graph traversals: `neighbors`, `k_hop`, bidirectional
//!   `shortest_path`, and `seed_expand` Personalized PageRank ([`query`]).
//!
//! Depends on `ua-core` and `ua-store` only; never on `ua-org` or the tool
//! registry (`tests/it/dependencies.rs`). Authority checks run in `ua-tools`
//! (`families/graph_store.rs`) before calling here.

pub mod code_links;
pub mod communities;
pub mod entity;
pub mod extract;
pub mod facts;
pub mod ingest;
pub mod interchange;
pub mod merge;
pub mod model_extract;
pub mod okf;
pub mod ontology;
pub mod projection;
pub mod query;
pub mod resolution;
pub mod retrieval;
pub mod review_queue;
pub mod schema;
pub mod types;
pub mod write;

pub use query::{
    KHopRequest, KHopResult, MAX_SKIP_HUBS_OVER, NeighborItem, NeighborsRequest, NeighborsResult,
    SeedExpandGraphStats, SeedExpandItem, SeedExpandRequest, SeedExpandResult, SeedInput,
    ShortestPathRequest, ShortestPathResult, k_hop, neighbors, node_get, seed_expand, shortest_path,
};
pub use schema::{
    COUNTERS_NO_DELETE_SCHEMA, COUNTERS_SCHEMA, COUNTERS_TENANT_PART, SCHEMA, TENANT_PART, schema_parts,
};
pub use types::{
    AssertedByKind, EdgeKind, EdgeState, NodeKind, OwnerType, PrincipalId, Provenance, SourceKind,
    Visibility, WalkDirection, normalize_timestamp,
};
pub use write::{
    AssertEdgeRequest, CYCLE_CHECK_DEADLINE_MS, CYCLE_CHECK_MAX_EDGES, CYCLE_CHECK_MAX_NODES,
    CycleCheckBounds, CycleCheckPolicy, EVENT_EDGE_ASSERTED, EVENT_EDGE_RETRACTED, EVENT_EDGE_UPDATED,
    EVENT_NODE_CREATED, EVENT_NODE_UPDATED, EnsureNodeRequest, FieldPatch, RetractEdgeRequest,
    UpdateEdgeWeightRequest, UpdateNodeRequest, assert_edge, check_acyclic, graph_edge_update_weight,
    graph_node_ensure, graph_node_update, retract_edge,
};
