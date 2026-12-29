//! A standalone, offline verifier for ua evidence bundles.
//!
//! This crate implements both the core (`spec/evidence/SPEC.md` §1–§9) and
//! open-schema extended (§10) conformance levels plus an opt-in detached
//! handoff check. It reads a bundle directory and out-of-band trust, and
//! returns a verdict with an exit code (`0` verified, `1` refused, `2` cannot
//! verify). It never opens a database, a network connection or a workspace
//! crate; `tests/it/boundary.rs` holds it to that.
//!
//! ```no_run
//! use std::path::Path;
//! use ua_verify::{Trust, TrustFile, verify_bundle};
//!
//! let tf: TrustFile = serde_json::from_str(&std::fs::read_to_string("trust.json").unwrap()).unwrap();
//! let verdict = verify_bundle(Path::new("bundle"), &Trust::from_file(tf).unwrap());
//! std::process::exit(verdict.exit_code.into());
//! ```

pub mod anchor;
pub mod attempt_trace;
pub mod canonical;
pub mod dsse;
pub mod extended;
pub mod handoff;
pub mod jcs;
pub mod merkle;
pub mod model;
pub mod policy_trace;
mod verify;

pub use attempt_trace::{ATTEMPT_TRACE_MISMATCH_REASONS, AttemptTraceReport, evaluate_attempt_trace};
pub use merkle::{MerkleTree, PinnedMerkleHead, resolve_pinned_merkle_heads};
pub use policy_trace::{PolicyTraceReport, TraceResult, evaluate_policy_trace};
pub use verify::{
    AnchorDetail, Claim, ComputationsReport, ConformanceProfile, EgressPolicy, EgressRefusal, HubCrossCheck,
    INHERENT_NOT_CHECKED, LegacyPrefixReport, MAX_FILE_BYTES, MAX_TOTAL_BYTES, NOT_CHECKED, PinnedCheckpoint,
    PinnedHub, PinnedOrg, RedactedEventsReport, Status, Trust, TrustFile, TrustKey, V4_OPTIONAL_NOT_CHECKED,
    Verdict, VerifyOptions, compute_not_checked, compute_not_checked_for_format,
    load_verified_hub_cross_check, verify_bundle, verify_bundle_with_limits, verify_bundle_with_options,
    verify_ed25519,
};

/// The spec version this verifier implements.
pub const SPEC_VERSION: &str = "1.0";
