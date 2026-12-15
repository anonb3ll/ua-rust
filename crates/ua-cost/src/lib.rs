//! The cost ledger (`docs/cost-ledger.md`, slice S1, task #3077).
//!
//! - [`money`]: integer micro-USD and exact parsing of USD amounts.
//! - [`class`]: usage sources, billings, cost classes and the per-run state
//!   that keeps incompleteness and `api` billing sticky.
//! - [`record`]: one spend event and its `agent.cost.recorded` ledger event
//!   in one write transaction, idempotent per organization, with a run
//!   fenced to the principal that holds it.
//! - [`rollup`]: per-group totals over a window, classes decided per run.
//! - [`schema`]: the `cost.v1` part and its tenant part.
//!
//! The crate depends on `ua-core` and `ua-store` only and never on the tool
//! registry; its SQL lives in `ua_store::cost_events`. The `cost_record` and
//! `cost_rollup` tools in `ua-tools` (`families/cost.rs`) decide who the
//! caller is and what it may see, then call it.

pub mod class;
pub mod money;
pub mod record;
pub mod rollup;
pub mod schema;

pub use class::{Billing, CostClass, RunState, Source};
pub use money::{MICROUSD_PER_USD, Rounding, checked_sum, parse_usd, parse_usd_f64};
pub use record::{CHANNEL_RECORDED, NewEvent, Principal, Recorded, RunFence, Tokens, record};
pub use rollup::{GroupBy, month_window, rollup};
pub use schema::{SCHEMA, SCHEMA_PART_NAME, TENANT_PART, TENANT_PART_NAME};
