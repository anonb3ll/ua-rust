//! Memory notes: persistent, searchable notes shared by every agent session.
//!
//! This crate is the memory domain: the storage schema ([`schema`]), the note
//! model and eligibility filter (`note`, crate-private), saving ([`save`]), search, listing
//! and reads ([`search`]) with their rank fusion ([`rank`]) and embeddings
//! ([`embed`]), delete, restore and feedback ([`lifecycle`]), the
//! report-only maintenance passes ([`maintenance`]), the token-budgeted
//! context pack ([`pack`]), and the retrieval
//! benchmark ([`bench`]). It depends on `ua-core`
//! and `ua-store` only, never on the tool registry.
//!
//! The tools (`memory_save`, `memory_search`, `memory_list`, `memory_get`,
//! `memory_delete`, `memory_restore`, `memory_feedback`,
//! `memory_prune_candidates`, `recall_maintenance` and `context_pack`) are registered by
//! `ua-tools` (`families/memory`), which parses their arguments and calls the
//! functions here. Adapters do not call this crate directly: every memory
//! operation an agent or a person makes runs through the governed registry.
//!
//! Storage: the `memory` table, an FTS5 index over title, content and tags
//! (`memory_fts`), prior versions captured by a trigger (`memory_versions`),
//! and optional note vectors (`memory_embeddings`, little-endian f32 BLOBs).
//! The operations also use three tables owned elsewhere: the ledger
//! (`ua_store::ledger::SCHEMA`), `idempotency_keys` (a save's
//! `idempotency_key`) and `agents` (the host stamped on a new note). The hub
//! (`ua_tools::schema_parts`) applies all of them.
//!
//! Search fuses a lexical leg (scoped BM25 over `memory_fts`), an optional semantic leg (cosine
//! over stored vectors, see [`embed`]) and a recency leg with reciprocal rank
//! fusion, then applies a bounded prior from salience, feedback confidence
//! and upvotes. Without the `embeddings` cargo feature the semantic leg is
//! off and search is lexical only.

pub mod bench;
pub mod chunks;
pub mod code_notes;
pub mod distill;
pub mod embed;
pub mod entities;
pub mod lifecycle;
pub mod maintenance;
pub mod models;
pub(crate) mod note;
pub mod okf;
pub mod pack;
pub mod rank;
pub mod save;
pub mod schema;
pub mod scope;
pub mod search;
pub mod tier;
pub mod workbench;

pub use embed::{
    BruteForceIndex, EmbedError, Embedder, HttpEmbedderFactory, HttpEmbedderRequest, NoopEmbedder,
    VectorIndex, embed_batch, embedder_for, embedder_for_org, embedder_for_with_remote_flag, local_embedder,
    openai_compat_revision, org_allows_remote_embedder, register_embedder, register_http_embedder_factory,
    register_remote_embedder, registered_embedder, vector_identity,
};
pub use maintenance::{
    BackfillBudget, BackfillReport, EmbeddingCounts, MAX_BACKFILL_BATCHES_PER_PASS, MAX_SCAN_ROWS_PER_PASS,
    backfill_all_orgs_step, backfill_all_orgs_step_budgeted, backfill_embeddings,
    backfill_embeddings_budgeted, backfill_embeddings_capped, embedding_freshness_counts,
};
pub use note::{Filter, mark_untrusted};
/// The ORG-EVENT-DEFAULT rule for memory events, exposed so `ua-tools` can
/// test it against its own copy; not an API for other callers.
#[doc(hidden)]
pub use note::{ledger_label, ledger_originator, ledger_text};
pub use schema::{
    CHUNKS_SCHEMA, CHUNKS_TENANT_PART, EMBEDDINGS_SCHEMA, EPISODES_PART, EPISODES_PART_NAME,
    FEEDBACK_PART_NAME, FEEDBACK_SCHEMA, FEEDBACK_TENANT_PART, IDENTITY_PART, IDENTITY_PART_NAME,
    IDENTITY_REFS, LINKS_PART, LINKS_PART_NAME, LINKS_TENANT_PART, ORG_SCOPE, SCHEMA, SCOPE_BACKFILL_PART,
    SCOPE_BACKFILL_PART_NAME, SCOPE_PART, SCOPE_PART_NAME, TENANT_PART, TIER_PART, TIER_PART_NAME,
    VERSIONS_SCHEMA, org_parts, schema_parts,
};

use ua_core::{UaError, UaResult};

/// True when this build has local ONNX embeddings (`embeddings` or
/// `embeddings-dynamic` cargo feature).
pub const EMBEDDINGS_ENABLED: bool = cfg!(any(feature = "embeddings", feature = "embeddings-dynamic"));

/// Run blocking work (an embedding model) off the async runtime.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> UaResult<T> + Send + 'static) -> UaResult<T> {
    ua_store::hold::spawn_blocking(f)
        .await
        .map_err(|e| UaError::internal(format!("blocking task failed: {e}")))?
}
