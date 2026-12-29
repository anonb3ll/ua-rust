//! Core types shared by every ua-rust crate.
//!
//! Nothing here touches the database or the network. The crate holds the
//! configuration model, caller identity, session profiles, the error type every
//! tool returns, and the path and command resolvers that keep tools inside
//! their sandbox.

pub mod canonical;
pub mod config;
pub mod error;
pub mod identity;
pub mod names;
pub mod org;
pub mod profiles;
pub mod redact;
pub mod safety;
pub mod time;

pub use config::{
    Config, DEFAULT_SYNC_GUARD_MAX_SHARE, DEFAULT_SYNC_GUARD_MIN_REMOVED, MemoryConfig, RetentionConfig,
    RetentionPolicy, SlackIdentity, SyncGuardConfig, TelemetryConfig, redact_url_origin,
};
pub use error::{UaError, UaResult};
pub use identity::{ActorKind, Caller, CallerOAuth, CallerProvenance, ProvenanceSource};
pub use names::{AgentId, NameKind, NodeId, PrincipalKind, UserId};
pub use org::DEFAULT_ORG;
pub use profiles::{
    ManagerSpec, Profile, ProfileCatalog, ProfileConstraints, ProfileConstraintsPatch, ProfileDef, ProfileId,
    ProfileMode, ResolvedProfile, ToolUniverse, VaultWriteScope,
};
