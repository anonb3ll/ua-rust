//! The hub's boundary to the outside world (`docs/ingress.md`).
//!
//! This crate is where talking to other systems is meant to live, so each
//! guard is written once:
//!
//! - [`addr`]: the one classifier that says whether an IP address is public
//!   and, if not, why;
//! - [`Outbound`]: the one guarded HTTP client. Every call names a
//!   [`Policy`] (one per destination class) that fixes the schemes, hosts,
//!   ports and addresses it may reach, whether redirects are followed, the
//!   response body cap and the timeouts.
//!
//! - [`inbound`]: the one inbound-delivery table (first sight, duplicates,
//!   deliveries taken on and never finished), with its schema parts;
//! - [`socket`]: the one WebSocket dial (resolve, address check, TCP, TLS
//!   with the platform verifier) under a WebSocket [`Policy`];
//! - [`probe`]: whether something listens on a loopback address (a connect
//!   that sends nothing).
//!
//! Signature checks for inbound deliveries move here in later slices. A ratchet test
//! (`tests/it/ingress_guard.rs`) counts the duplicates that are still outside
//! the crate; the counts may only go down.
//!
//! The crate depends on `ua-core`, `ua-store` and third-party crates only.

pub mod addr;
pub mod inbound;
pub mod outbound;
pub mod policy;
pub mod probe;
pub mod socket;

pub use outbound::{
    Body, Lookup, Outbound, OutboundError, Request, ResolvedEndpoint, Response, resolve_endpoint,
    resolve_endpoint_with_lookup,
};
pub use policy::{Addresses, Hosts, Policy, Schemes};
/// HTTP types used in the [`Outbound`] API, so callers need no `reqwest`
/// dependency of their own.
pub use reqwest::{Method, StatusCode, header};
pub use url::Url;
