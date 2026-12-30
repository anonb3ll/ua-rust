//! SQLite storage for ua-rust.
//!
//! One database file in WAL mode. All writes go through a single writer
//! connection inside `BEGIN IMMEDIATE` transactions, so concurrent agent
//! sessions serialize cleanly instead of failing with `SQLITE_BUSY`. Reads use
//! a small pool of read-only connections and never block the writer.
//!
//! Each feature area contributes schema parts: static [`SchemaPart`]s and
//! [`Procedure`]s, both converted into [`Part`]. Parts are applied once, in
//! registration order, and recorded by name, so independent modules can add
//! tables without coordinating version numbers.

pub mod agent_sessions;
pub mod approvals;
pub mod attempt_binding;
pub mod attribution;
pub mod backup;
pub mod board;
pub mod code_calls;
pub mod code_contracts;
pub mod code_links;
pub mod code_symbols;
pub mod code_views;
pub mod computation;
pub mod cost_events;
pub mod db;
pub mod dispatch_halt;
pub mod evidence;
pub mod evidence_bundle;
pub mod graph;
pub mod handoff_bindings;
pub mod hold;
pub mod identity;
pub mod inbox_owed;
pub mod kg;
pub mod kg_communities;
pub mod ledger;
pub mod ledger_anchor;
pub mod lock;
pub mod mcp_handles;
pub mod mcp_tasks;
pub mod memory_conflicts;
pub mod memory_entities;
pub mod memory_episodes;
pub mod memory_feedback;
pub mod memory_graph;
pub mod memory_lexical;
pub mod memory_tier;
pub mod metrics;
pub mod metrics_store;
pub mod node_rebuild;
pub mod org;
pub mod people;
pub mod plan_starts;
pub mod principal_backfill;
pub mod principal_ids;
pub mod principal_rebuild;
pub mod principal_refs;
pub mod principals;
pub mod private_fs;
pub mod profiles;
pub mod questions;
pub mod retention;
pub mod schema;
pub mod session_credentials;
pub mod session_profiles;
pub mod sessions;
pub mod steering;
pub mod sync_guard;
pub mod task_comments;
pub mod task_dependencies;
pub mod task_reads;
pub mod task_review;
pub mod tool_calls;
pub mod tool_outputs;
pub mod workflows;

pub use db::{Db, Fence, WriteTx, WriterHealth};
pub use ledger::{Event, EventInput};
pub use lock::{HubLock, ServeLock};
pub use schema::{NewerSchema, Part, Procedure, SchemaPart};
