//! The egress allow-list: which ledger channels an evidence bundle carries in
//! clear, and the type of every field it may carry (`docs/evidence-export.md`,
//! What an auditor can read).
//!
//! A ledger row is exported in clear only when its channel has an
//! [`Disposition::Export`] rule here, every payload key is listed in that rule
//! with a value of its declared type, and the pattern scanner (the backstop)
//! finds nothing. Every other row is a hash-only stub:
//! - [`CLASS_UNLISTED_PAYLOAD`]: a channel with no rule (client `sdk.*` and
//!   `agent.log` payloads, unknown channels), or a listed channel whose row
//!   carries a key or value the rule does not allow;
//! - [`CLASS_FREE_TEXT_PAYLOAD`]: a listed channel whose row carries free text
//!   (a title, a note, a reason), or a hub-authored channel stubbed whole by
//!   its rule;
//! - [`super::egress::CLASS_SCANNER_WITHHELD`]: a row the backstop scanner
//!   flagged.
//!
//! A row is never edited field by field: `hash_v` 1 and 2 commit to the
//! payload bytes as one string, so replacing a free-text field with its digest
//! would leave the row's `entry_hash` unverifiable. A row with free text is
//! therefore stubbed whole.
//!
//! Every hub channel literal in the workspace must match a rule here (or be a
//! restricted channel); `tests/it/evidence_bundle.rs`
//! (`every_hub_channel_is_classified_for_egress`) fails on a new channel that
//! is not classified on purpose.

use serde_json::Value;

use crate::evidence::CheckpointClass;

/// A channel with no rule, or a row whose keys or values its rule does not
/// allow. Client payloads (`sdk.*`, `agent.log`) always land here.
pub const CLASS_UNLISTED_PAYLOAD: &str = "unlisted_payload";
/// A hub-authored row carrying free text (titles, notes, reasons, bodies), or
/// a hub channel whose rule stubs it whole.
pub const CLASS_FREE_TEXT_PAYLOAD: &str = "free_text_payload";

/// The type of one exported payload field. `null` is accepted for every type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    /// An integer.
    Int,
    Bool,
    /// One of the listed strings.
    Enum(&'static [&'static str]),
    /// A 26-character ULID.
    Ulid,
    /// An opaque identifier: an integer, or 1..=128 characters of
    /// `[A-Za-z0-9._:-]`.
    Id,
    /// 1..=128 hexadecimal characters (a digest).
    Hex,
    /// An RFC 3339 timestamp.
    Timestamp,
    /// A known-safe label (an identity, a tool or secret name, a repository
    /// slug, a path): 1..=200 characters of `[A-Za-z0-9._:@/+-]`, no
    /// whitespace.
    Label,
    /// An array of integers (ids).
    IntArray,
    /// An array of [`FieldType::Id`] values.
    IdArray,
    /// An array of [`FieldType::Label`] values.
    LabelArray,
    /// Operator configuration text (a policy diff): exported in clear only in
    /// operator-only `hub` bundles; free text in an `org` bundle.
    HubOnlyText,
    /// Free text: `null` or `""` export; anything else stubs the row.
    FreeText,
    /// The ledger's stamped actor (slice I7e of `docs/identity-migration.md`):
    /// exactly `{org_id, kind, id}`, an organization label, a principal kind
    /// and an id. `null` is the cross-organization redaction.
    Actor,
    /// Either the stamped [`FieldType::Actor`] object (post-`#2887` rows) or a
    /// historical safe [`FieldType::Label`] string (pre-`#2887` rows on
    /// channels that previously recorded a string `"actor"` in payload).
    ActorOrLegacyLabel,
    /// Optional append-only monotonic watermark (`docs/attested-computations.md` §3):
    /// exactly `{table, max_id_or_seq}`, a safe table label and a non-negative integer.
    Watermark,
    /// Verified OAuth client identifier (`#3425` Slice 2): either a DCR
    /// [`FieldType::Id`] string or a canonical CIMD `https://` document URL
    /// without credentials, port, query, fragment, dot segments, or secrets.
    OAuthClientId,
}

/// What a bundle does with a channel's rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Export in clear when every key is listed with a value of its type.
    Export(&'static [(&'static str, FieldType)]),
    /// Always a hash-only stub under the named class.
    Stub(&'static str),
}

/// One channel rule. `prefix` rules match the channel itself and any
/// channel under it (`agent.plan` matches `agent.plan.created`); an exact
/// rule takes precedence over a prefix rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelRule {
    pub channel: &'static str,
    pub prefix: bool,
    pub disposition: Disposition,
}

const fn export(channel: &'static str, fields: &'static [(&'static str, FieldType)]) -> ChannelRule {
    ChannelRule { channel, prefix: false, disposition: Disposition::Export(fields) }
}

const fn stub_family(channel: &'static str) -> ChannelRule {
    ChannelRule { channel, prefix: true, disposition: Disposition::Stub(CLASS_FREE_TEXT_PAYLOAD) }
}

const fn stub_exact(channel: &'static str) -> ChannelRule {
    ChannelRule { channel, prefix: false, disposition: Disposition::Stub(CLASS_FREE_TEXT_PAYLOAD) }
}

use FieldType::{
    Actor, ActorOrLegacyLabel, Bool, Enum, FreeText, Hex, HubOnlyText, Id, IdArray, Int, IntArray, Label,
    LabelArray, OAuthClientId, Timestamp, Watermark,
};

/// The revocation reason codes the hub writes on token and OAuth session
/// revocations (`governance/lifecycle.rs`, `ua-cli/src/ops/init.rs`,
/// `tokens.rs`): hub-chosen codes, not free text.
const REVOKE_REASONS: &[&str] =
    &["agent_retired", "agent_forgotten", "ua_init_failed", "operator_revoke", "refresh_reuse"];

const DELIVERABLE_RELEASE_FIELDS: &[(&str, FieldType)] = &[
    ("task_id", Int),
    ("deliverable_id", Int),
    ("revision_id", Int),
    ("sha256", Hex),
    ("size_bytes", Int),
    ("approval_id", Int),
    ("approver", Label),
    ("destination", Label),
    ("root_identity", Label),
    ("actor", Actor),
];

/// `agent.session.rotated` (`ua-store/src/sessions.rs`,
/// `docs/team-board-and-steering.md` §5): structured ids, generations, counts,
/// and commit hex digests only; never free text or credentials.
const SESSION_ROTATED_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("old_session_id", Id),
    ("new_session_id", Id),
    ("old_generation", Int),
    ("new_generation", Int),
    ("task_id", Int),
    ("handoff_note_id", Int),
    ("board_retire_seq", Int),
    ("workflow_head_sha", Hex),
    ("deliverable_revision_id", Int),
    ("revoked_credential_count", Int),
    ("terminated_item_id", Id),
    ("terminated_run_id", Id),
    ("actor", Actor),
];

/// `agent.board.posted` (`docs/team-board-and-steering.md` §3.6): structured
/// metadata only. Board `content` and `detail` are never placed on the ledger.
const BOARD_POSTED_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("board_id", Id),
    ("entry_id", FieldType::Ulid),
    ("entry_seq", Int),
    (
        "entry_type",
        Enum(&["FACT", "OBSERVED", "FAIL", "CLAIM", "PATCH_SUMMARY", "SUGGESTION", "ONBOARD", "RETIRE"]),
    ),
    ("task_id", Int),
    ("has_detail", Bool),
    ("actor", Actor),
];

/// `agent.steering.nudge` (`ua-store/src/steering.rs`,
/// `docs/team-board-and-steering.md` §6): structured ids, enums, counts,
/// window timestamps, and self-trigger markers only; never free text.
const STEERING_NUDGE_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("rule", Enum(&["idle_watchdog", "publish_nudge"])),
    ("subject", Id),
    ("window_start", Int),
    ("claim_key", Id),
    ("task_id", Int),
    ("session_id", Id),
    ("nudge_index", Int),
    ("outcome", Enum(&["sent", "refused"])),
    ("error_code", Label),
    ("reactor_marker", Enum(&["steering_reactor"])),
    ("steering_reactor", Bool),
    ("actor", Actor),
];

/// `agent.steering.halt` (`ua-store/src/steering.rs`, `docs/steering-halts.md`
/// §5, task #3226): structured ids, enums, fence, cessation state, and
/// self-trigger markers only; never free text.
const STEERING_HALT_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("rule", Enum(&["silence_watchdog", "duplicate_claim_guard"])),
    ("action", Enum(&["warn", "halt_requested", "cancelled", "refused", "breaker_tripped"])),
    ("target_kind", Enum(&["dispatch_run", "node_item", "board_claim", "session"])),
    ("target_id", Id),
    ("task_id", Int),
    ("fence", Int),
    ("winner_target_id", Id),
    ("cessation", Enum(&["requested", "confirmed", "unknown"])),
    ("error_code", Label),
    ("reactor_marker", Enum(&["steering_reactor"])),
    ("steering_reactor", Bool),
    ("actor", Actor),
];

/// `agent.cost.recorded` (`docs/cost-ledger.md` §5): the explicit
/// allow-list. No field carries free text.
const COST_RECORDED_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("cost_event_id", FieldType::Ulid),
    ("run_id", Id),
    ("task_id", Int),
    ("session_id", Id),
    ("attempt", Int),
    ("source", Enum(&["executor_parsed", "harness_reported", "gateway_reported", "manual_reconcile"])),
    ("billing", Enum(&["api", "subscription", "local", "unknown"])),
    ("provider", Label),
    ("model", Label),
    ("input_tokens", Int),
    ("output_tokens", Int),
    ("cache_read_tokens", Int),
    ("cache_write_tokens", Int),
    ("reasoning_tokens", Int),
    ("cost_microusd", Int),
    ("cost_complete", Bool),
    ("actor", Actor),
];

/// Budget scope kinds in `agent.budget.*` ledger events (`docs/cost-ledger.md` §5).
const BUDGET_SCOPES: &[&str] = &["org", "agent", "task"];

const BUDGET_WARNING_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("budget_name", Label),
    ("scope_kind", Enum(BUDGET_SCOPES)),
    ("scope_id", Id),
    ("period_key", Id),
    ("committed_microusd", Int),
    ("limit_microusd", Int),
    ("effective_limit_microusd", Int),
    ("committed_tokens", Int),
    ("limit_tokens", Int),
    ("warn_pct", Int),
    ("uncovered_unknown_runs", Int),
    ("uncovered_unknown_microusd", Int),
    ("actor", Actor),
];

const BUDGET_BLOCKED_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("budget_name", Label),
    ("scope_kind", Enum(BUDGET_SCOPES)),
    ("scope_id", Id),
    ("period_key", Id),
    ("committed_microusd", Int),
    ("limit_microusd", Int),
    ("effective_limit_microusd", Int),
    ("reserve_microusd", Int),
    ("committed_tokens", Int),
    ("limit_tokens", Int),
    ("gate", Label),
    ("actor", Actor),
];

const BUDGET_RUN_STOP_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("budget_name", Label),
    ("run_id", Id),
    ("period_key", Id),
    ("committed_microusd", Int),
    ("limit_microusd", Int),
    ("effective_limit_microusd", Int),
    ("committed_tokens", Int),
    ("limit_tokens", Int),
    ("halt_scope", Label),
    ("actor", Actor),
];

const BUDGET_OVERRIDE_GRANTED_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("override_id", FieldType::Ulid),
    ("budget_name", Label),
    ("scope_kind", Enum(BUDGET_SCOPES)),
    ("scope_id", Id),
    ("extra_microusd", Int),
    ("approval_id", Int),
    ("expires_at", Timestamp),
    ("actor", Actor),
];

const BUDGET_OVERRIDE_REVOKED_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("override_id", FieldType::Ulid),
    ("budget_name", Label),
    ("scope_kind", Enum(BUDGET_SCOPES)),
    ("scope_id", Id),
    ("revoked_at", Timestamp),
    ("actor", Actor),
];

const COMPUTATION_RUNTIMES: &[&str] = &["sqlite"];
const COMPUTATION_SCOPE_MODES: &[&str] = &["all", "note_reader", "own_calls", "own_principal", "org_only"];
const COMPUTATION_MISMATCH_CODES: &[&str] = &[
    "sql_mismatch",
    "definition_not_found",
    "dimension_not_allowed",
    "result_mismatch",
    "stale_definition",
    "scope_violation",
    "tampered_receipt",
];

const COMPUTATION_EXECUTED_FIELDS: &[(&str, FieldType)] = &[
    ("computation_id", FieldType::Ulid),
    ("computation_sha256", Hex),
    ("semantic_model", Label),
    ("semantic_model_version", Id),
    ("runtime", Enum(COMPUTATION_RUNTIMES)),
    ("metric", Label),
    ("params_digest", Id),
    ("compiled_sql_sha256", Hex),
    ("result_commitment", Id),
    ("as_of", Timestamp),
    ("watermark", Watermark),
    ("source_query_id", Id),
    ("scope_mode", Enum(COMPUTATION_SCOPE_MODES)),
    ("org_id", Label),
    ("actor", Actor),
];

const COMPUTATION_VERIFIED_FIELDS: &[(&str, FieldType)] = &[
    ("verdict_id", FieldType::Ulid),
    ("computation_id", FieldType::Ulid),
    ("receipt_ulid", FieldType::Ulid),
    ("receipt_entry_hash", Hex),
    ("computation_sha256", Hex),
    ("semantic_model", Label),
    ("semantic_model_version", Id),
    ("runtime", Enum(COMPUTATION_RUNTIMES)),
    ("attester_version", Label),
    ("params_digest", Id),
    ("compiled_sql_sha256", Hex),
    ("recompiled_sql_sha256", Hex),
    ("result_commitment", Id),
    ("recomputed_result_commitment", Id),
    ("as_of", Timestamp),
    ("attested_at", Timestamp),
    ("org_id", Label),
    ("actor", Actor),
];

const COMPUTATION_DEFINITION_PUBLISHED_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("semantic_model", Label),
    ("semantic_model_version", Id),
    ("metric", Label),
    ("computation_sha256", Hex),
    ("runtime", Enum(COMPUTATION_RUNTIMES)),
    ("previous_version", Id),
    ("stale_after", Timestamp),
    ("published_by_kind", Enum(&["user", "agent", "node", "system"])),
    ("published_by_id", Id),
    ("published_at", Timestamp),
    ("actor", Actor),
];

const COMPUTATION_DEFINITION_RETIRED_FIELDS: &[(&str, FieldType)] = &[
    ("org_id", Label),
    ("semantic_model", Label),
    ("semantic_model_version", Id),
    ("metric", Label),
    ("computation_sha256", Hex),
    ("runtime", Enum(COMPUTATION_RUNTIMES)),
    ("retired_by_kind", Enum(&["user", "agent", "node", "system"])),
    ("retired_by_id", Id),
    ("retired_at", Timestamp),
    ("actor", Actor),
];

const COMPUTATION_FAILED_FIELDS: &[(&str, FieldType)] = &[
    ("verdict_id", FieldType::Ulid),
    ("computation_id", FieldType::Ulid),
    ("receipt_ulid", FieldType::Ulid),
    ("receipt_entry_hash", Hex),
    ("computation_sha256", Hex),
    ("semantic_model", Label),
    ("semantic_model_version", Id),
    ("runtime", Enum(COMPUTATION_RUNTIMES)),
    ("attester_version", Label),
    ("params_digest", Id),
    ("compiled_sql_sha256", Hex),
    ("recompiled_sql_sha256", Hex),
    ("result_commitment", Id),
    ("recomputed_result_commitment", Id),
    ("mismatch_code", Enum(COMPUTATION_MISMATCH_CODES)),
    ("as_of", Timestamp),
    ("attested_at", Timestamp),
    ("org_id", Label),
    ("actor", Actor),
];

/// The verified principal kinds a recorded pair can name (S5).
const PRINCIPAL_KINDS: &[&str] = &["agent", "node", "user", "system"];

/// The principal kinds a stamped `actor` can name (`principal_names.kind`).
const ACTOR_KINDS: &[&str] = &["agent", "node", "user"];

/// The checked-in egress table. Exact `Export` rules name the hub-authored
/// channels an auditor reads in clear; `Stub` family rules classify every
/// other hub channel on purpose. A channel no rule matches is stubbed as
/// [`CLASS_UNLISTED_PAYLOAD`].
pub static CHANNEL_RULES: &[ChannelRule] = &[
    // Approvals (`ua-tools/src/approvals.rs`).
    export(
        "agent.approval.requested",
        &[
            ("approval_id", Int),
            ("tool", Label),
            ("requested_by", Label),
            ("payload_sha256", Hex),
            ("via", Label),
            // S5: the requester's verified pair. Absent when the credential
            // names no principal, `null` for another organization's approval;
            // an unlisted key would stub the whole row, so both are here.
            ("requested_by_kind", Enum(PRINCIPAL_KINDS)),
            ("requested_by_id", Id),
            // #3186 Slice 1: client-asserted caller provenance (optional,
            // normalized at ingress to safe Label tokens / closed Enum).
            ("provenance_source", Enum(ua_core::identity::ProvenanceSource::ALL)),
            ("client_name", Label),
            ("client_version", Label),
            ("harness", Label),
            ("policy_revision", Int),
            ("policy_document_sha256", Hex),
            (
                "policy_binding_mode",
                Enum(&["config_revision", "unregistered_drift", "unregistered_builtin", "legacy_label_only"]),
            ),
            ("policy_rule", Label),
            ("actor", Actor),
        ],
    ),
    export(
        "agent.approval.resolved",
        &[
            ("approval_id", Int),
            ("tool", Label),
            ("decision", Enum(&["approve", "deny", "revoke"])),
            ("resolved_by", Label),
            ("transport", Label),
            ("payload_sha256", Hex),
            ("expires_at", Timestamp),
            ("resolved_by_kind", Enum(PRINCIPAL_KINDS)),
            ("resolved_by_id", Id),
            // The decision's own answer to "was this the requester?", which
            // the receipt needs when the label is redacted (#2880). Absent on
            // a decision recorded before the field existed.
            ("resolver_is_requester", Bool),
            // An org_owner approving its own request in its own organization
            // (owner decision 2026-12-16, #3102). Absent otherwise.
            ("self_approved", Bool),
            ("policy_revision", Int),
            ("policy_document_sha256", Hex),
            (
                "policy_binding_mode",
                Enum(&["config_revision", "unregistered_drift", "unregistered_builtin", "legacy_label_only"]),
            ),
            ("actor", Actor),
        ],
    ),
    export(
        "agent.approval.consumed",
        &[
            ("approval_id", Int),
            ("pass_id", Int),
            ("pass_scope", Enum(&["once", "session", "repo", "session_and_repo"])),
            ("tool", Label),
            ("payload_sha256", Hex),
            ("via", Label),
            // #3186 Slice 1: presenting caller's client-asserted provenance.
            ("provenance_source", Enum(ua_core::identity::ProvenanceSource::ALL)),
            ("client_name", Label),
            ("client_version", Label),
            ("harness", Label),
            ("policy_revision", Int),
            ("policy_document_sha256", Hex),
            (
                "policy_binding_mode",
                Enum(&["config_revision", "unregistered_drift", "unregistered_builtin", "legacy_label_only"]),
            ),
            ("actor", Actor),
        ],
    ),
    export(
        "agent.approval.pass_granted",
        &[
            ("pass_id", Int),
            ("source_approval_id", Int),
            ("tool", Label),
            ("scope_kind", Enum(&["session", "repo", "session_and_repo"])),
            ("max_uses", Int),
            ("expires_at", Timestamp),
            ("requester_kind", Enum(PRINCIPAL_KINDS)),
            ("requester_id", Id),
            ("approved_by", Label),
            ("approved_by_kind", Enum(PRINCIPAL_KINDS)),
            ("approved_by_id", Id),
            ("transport", Label),
            ("actor", Actor),
        ],
    ),
    export(
        "agent.approval.pass_revoked",
        &[
            ("pass_id", Int),
            ("source_approval_id", Int),
            ("tool", Label),
            ("revoked_by", Label),
            ("revoked_by_kind", Enum(PRINCIPAL_KINDS)),
            ("revoked_by_id", Id),
            ("actor", Actor),
        ],
    ),
    // Refusals carry the presented payload's changed field names and a reason.
    stub_exact("agent.approval.refused"),
    // Policy, profile and approval-rule revisions (`ua-tools/src/config_revisions.rs`).
    export(
        "agent.config.revision",
        &[
            ("schema", Int),
            ("kind", Enum(&["policy", "profile", "approval_rule"])),
            ("revision", Int),
            ("action", Enum(&["capture", "commit", "rollback"])),
            ("actor", ActorOrLegacyLabel),
            ("parent_revision", Int),
            ("restores_revision", Int),
            ("document_sha256", Hex),
            ("raw_sha256", Hex),
            ("approval_id", Int),
            ("diff", HubOnlyText),
        ],
    ),
    stub_exact("agent.config"),
    // Unregistered live policy digest observation (`ua-tools/src/policy_binding.rs`,
    // `#3416`, `#3397` R3): canonical digest, closed binding mode enum, and optional
    // latest captured policy revision only.
    export(
        "agent.policy.observed",
        &[
            ("policy_digest", Hex),
            ("policy_binding_mode", Enum(&["config_revision", "unregistered_drift", "unregistered_builtin"])),
            ("latest_captured_revision", Int),
            ("actor", Actor),
        ],
    ),
    // Deliverables (`ua-deliverables`).
    export(
        "agent.deliverable.created",
        &[
            ("org_id", Label),
            ("deliverable_id", Int),
            ("task_id", Int),
            ("kind", Label),
            ("repo", Label),
            ("actor", Actor),
        ],
    ),
    export(
        "agent.deliverable.revised",
        &[
            ("org_id", Label),
            ("deliverable_id", Int),
            ("task_id", Int),
            ("revision_id", Int),
            ("rev_no", Int),
            ("kind", Label),
            ("identity", Hex),
            ("repo", Label),
            ("size_bytes", Int),
            ("run_id", Id),
            ("attempt", Int),
            ("fence", Int),
            (
                "binding_origin",
                Enum(&["run_credential", "live_run", "carried_from_revision", "operator_cited"]),
            ),
            ("actor", Actor),
        ],
    ),
    export("agent.deliverable.release_authorized", DELIVERABLE_RELEASE_FIELDS),
    export("agent.deliverable.released", DELIVERABLE_RELEASE_FIELDS),
    export("agent.deliverable.release_cancelled", DELIVERABLE_RELEASE_FIELDS),
    export(
        "agent.deliverable.tampered",
        &[("task_id", Int), ("deliverable_id", Int), ("revision_id", Int), ("sha256", Hex), ("actor", Actor)],
    ),
    // Agent tokens and OAuth sessions (`ua-tools/src/families/tokens.rs`,
    // `governance/lifecycle.rs`, `ua-server/src/oauth`).
    export("agent.token.issued", &[("agent", Label), ("token_id", Int), ("actor", Actor)]),
    export(
        "agent.token.rotated",
        &[("agent", Label), ("previous_token_id", Int), ("new_token_id", Int), ("actor", Actor)],
    ),
    export(
        "agent.token.revoked",
        &[
            ("agent", Label),
            ("agent_id", Id),
            ("count", Int),
            ("token_ids", IntArray),
            ("reason", Enum(REVOKE_REASONS)),
            ("revoked_at", Timestamp),
            ("actor", Actor),
        ],
    ),
    export(
        "agent.oauth.sessions_revoked",
        &[
            ("identity", Label),
            ("revoked_sessions", Int),
            ("revoked_tokens", Int),
            ("reason", Enum(REVOKE_REASONS)),
            ("session_id", Id),
            ("sessions", Int),
            ("actor", Actor),
        ],
    ),
    export(
        "agent.oauth.refresh_reuse",
        &[
            ("client_id", Id),
            ("identity", Label),
            ("session_id", Id),
            ("revoked_tokens", Int),
            ("actor", Actor),
        ],
    ),
    export("agent.oauth.code_reuse", &[("client_id", Id), ("session_id", Id), ("actor", Actor)]),
    // Node session credentials (`ua-tools/src/families/node_queue/credentials.rs`).
    export(
        "hub.session_credential.minted",
        &[
            ("credential_id", Id),
            ("item_id", Id),
            ("attempt", Int),
            ("node", Label),
            ("task_id", Int),
            ("run_id", Id),
            ("agent_label", Label),
            ("tools", LabelArray),
            ("idle_expires_at", Timestamp),
            ("expires_at", Timestamp),
            ("superseded", IdArray),
            ("actor", Actor),
        ],
    ),
    export(
        "hub.session_credential.revoked",
        &[("credential_id", Id), ("kind", Label), ("reason", Label), ("actor", ActorOrLegacyLabel)],
    ),
    export("hub.session_credential.refused", &[("check", Label), ("credential_id", Id), ("actor", Actor)]),
    // The ledger's stamping boundary (`ledger::ACTOR_MARKER_CHANNEL`, slice
    // I7e): written once by the hub, originator `system`, never stamped. A
    // bundle carries it so a reader splits legacy from stamped rows by the
    // hash chain, not by an unhashed meta row.
    export("identity.actor.stamped_from", &[("from_seq", Int), ("actor", Actor)]),
    // MCP server registry (`ua-tools/src/families/mcp/mod.rs`): secret names
    // only, never values.
    export(
        "agent.mcp_server",
        &[
            ("op", Label),
            ("name", Label),
            ("spec_sha256", Hex),
            ("review_expires_at", Timestamp),
            ("approval_id", Int),
            ("orphaned_secrets", LabelArray),
            ("actor", Actor),
        ],
    ),
    // Tasks: ids only; a title is free text.
    export(
        "agent.task.created",
        &[("task_id", Int), ("title", FreeText), ("priority", Int), ("parent_id", Int), ("actor", Actor)],
    ),
    export("agent.task.completed", &[("task_id", Int), ("actor", Actor)]),
    export(
        "agent.task.review_sent_back",
        &[
            ("task_id", Int),
            ("run_id", Id),
            ("review_generation", Int),
            ("recipient", Label),
            ("comment_id", Int),
            ("message_id", Id),
            ("actor", Actor),
        ],
    ),
    // Who was assigned a task and who took it (`ua-tools/src/families/delegation.rs`,
    // `ua-tools/src/families/tasks/write.rs`): ids, agent labels, a lease and a claim counter.
    // No row holds the assignment text (`task_spec`), and the other delegation events
    // (`completed`, `failed`, `cancelled`, `released`, `retried`) carry results or reasons and
    // stay under the `agent.delegation` stub rule.
    export(
        "agent.task.claimed",
        &[
            ("task_id", Int),
            ("agent", Label),
            ("lock_expires_at", Timestamp),
            ("renewal", Bool),
            ("replaced_expired_claim", Label),
            ("actor", Actor),
        ],
    ),
    export(
        "agent.delegation.created",
        &[
            ("delegation_id", Int),
            ("task_id", Int),
            ("from_agent", Label),
            ("to_agent", Label),
            // The writer accepts any ISO-8601 form, a bare date included, so
            // this is a label and not a strict RFC 3339 timestamp.
            ("deadline", Label),
            ("callback", Enum(&["notify", "memory", "none"])),
            ("actor", Actor),
        ],
    ),
    export(
        "agent.delegation.claimed",
        &[
            ("delegation_id", Int),
            ("task_id", Int),
            ("agent", Label),
            ("claim_generation", Int),
            ("actor", Actor),
        ],
    ),
    // Task workflow check/verify events (`ua-tools/src/families/continuity/workflow.rs`, #3155):
    // `capsule`, `review_ready`, and `review_ready_suppressed` carry other `kind` values and
    // extra keys and automatically stub whole as `CLASS_UNLISTED_PAYLOAD`.
    export(
        "agent.task.workflow",
        &[
            ("kind", Enum(&["check", "verify"])),
            ("task_id", Int),
            ("name", Label),
            ("head_sha", Hex),
            ("outcome", Enum(&["pass", "fail"])),
            ("grade", Enum(&["attested", "verified", "unknown"])),
            ("verdict", Enum(&["verified", "mismatch", "insufficient", "unverifiable"])),
            ("actor", Actor),
        ],
    ),
    // Git merge events (`ua-tools/src/families/workspace/git.rs`, #3155):
    // `cleanup_skipped` and `branch_retained` are typed `FreeText` so clean merges (`null`/`""`)
    // export in clear while merges carrying retention/cleanup notes stub whole.
    export(
        "agent.git.merged",
        &[
            ("task_id", Int),
            ("branch", Label),
            ("head", Hex),
            ("target", Label),
            ("commit_hash", Hex),
            ("cleanup_skipped", FreeText),
            ("branch_retained", FreeText),
            ("policy_authorization_id", Int),
            ("approval_id", Int),
            ("policy_revision", Int),
            ("policy_document_sha256", Hex),
            (
                "policy_binding_mode",
                Enum(&["config_revision", "unregistered_drift", "unregistered_builtin", "legacy_label_only"]),
            ),
            ("run_id", Id),
            ("attempt", Int),
            ("fence", Int),
            (
                "binding_origin",
                Enum(&["run_credential", "live_run", "carried_from_revision", "operator_cited"]),
            ),
            ("actor", Actor),
        ],
    ),
    // Pull requests merged on the forge (`ua-tools/src/families/continuity/merged.rs`,
    // #3221): the row is written for every resolved merge whether or not a
    // handoff links, so it exports in clear with typed fields only.
    export(
        "agent.github.pr_merged",
        &[
            ("task_id", Int),
            ("repo", Label),
            ("pr", Int),
            ("head", Hex),
            ("merge_commit", Hex),
            ("base_ref", Label),
            ("merge_source", Enum(&["webhook", "poll", "queue"])),
            ("run_id", Id),
            ("attempt", Int),
            ("fence", Int),
            (
                "binding_origin",
                Enum(&["run_credential", "live_run", "carried_from_revision", "operator_cited"]),
            ),
            ("actor", Actor),
        ],
    ),
    // Standing policy authorizations (`ua-tools/src/families/github/authz.rs`, #3155):
    // `revoked` and `restored` carry free-text `reason` and stay stubbed by `stub_family("agent.github")`.
    export(
        "agent.github.policy_authorization.recorded",
        &[
            ("authorization_id", Int),
            ("repo", Label),
            ("pr", Int),
            ("head_sha", Hex),
            ("task_id", Int),
            ("policy_ref", Label),
            ("expires_at", Timestamp),
            ("allow_in_flight", Bool),
            ("payload_sha256", Hex),
            ("policy_revision", Int),
            ("policy_document_sha256", Hex),
            (
                "policy_binding_mode",
                Enum(&["config_revision", "unregistered_drift", "unregistered_builtin", "legacy_label_only"]),
            ),
            ("run_id", Id),
            ("attempt", Int),
            ("fence", Int),
            (
                "binding_origin",
                Enum(&["run_credential", "live_run", "carried_from_revision", "operator_cited"]),
            ),
            ("actor", Actor),
        ],
    ),
    export(
        "agent.github.policy_authorization.consumed",
        &[
            ("authorization_id", Int),
            ("task_id", Int),
            ("head_sha", Hex),
            ("tool", Label),
            ("payload_sha256", Hex),
            ("policy_revision", Int),
            ("policy_document_sha256", Hex),
            (
                "policy_binding_mode",
                Enum(&["config_revision", "unregistered_drift", "unregistered_builtin", "legacy_label_only"]),
            ),
            ("run_id", Id),
            ("attempt", Int),
            ("fence", Int),
            (
                "binding_origin",
                Enum(&["run_credential", "live_run", "carried_from_revision", "operator_cited"]),
            ),
            ("actor", Actor),
        ],
    ),
    // Dispatch run state transitions (`ua-tools/src/families/dispatch/mod.rs`, `#3397` S2):
    // structured run/attempt/fence transitions export in clear when free-text fields
    // (`failure_reason`, `evidence_ref`, `reason`, `note`) are null/empty; rows carrying
    // non-empty free text are stubbed whole as `free_text_payload`.
    export(
        "agent.dispatch.transition",
        &[
            ("org_id", Label),
            ("actor_label", Label),
            ("run_id", Id),
            ("task_id", Int),
            ("agent_label", Label),
            ("harness", Label),
            ("state", Label),
            ("run_state", Label),
            ("fence", Int),
            ("attempt", Int),
            ("retry_count", Int),
            ("termination_outcome", Enum(&["requested", "confirmed", "unknown"])),
            ("timestamp", Timestamp),
            ("approval_id", Int),
            ("previous_fence", Int),
            ("source", Label),
            ("termination", Label),
            ("routed", Label),
            ("node", Label),
            ("item_id", Id),
            ("backend", Label),
            ("stub", Bool),
            ("pid", Int),
            ("credential_id", Id),
            ("cancelled_by", Label),
            ("failure_reason", FreeText),
            ("evidence_ref", FreeText),
            ("reason", FreeText),
            ("note", FreeText),
            ("actor", Actor),
        ],
    ),
    export("agent.session.reaped", &[("session_ids", IdArray), ("count", Int), ("actor", Actor)]),
    // Atomic worker generation rotation (`ua-store/src/sessions.rs`,
    // `docs/team-board-and-steering.md` §5): ids, generations, counts, and hex
    // digests only; never free text or credentials.
    export("agent.session.rotated", SESSION_ROTATED_FIELDS),
    // Mission gist board (`ua-store/src/board.rs`, `docs/team-board-and-steering.md` §3.6):
    // ids, enums, sequence numbers, and booleans only; never content or detail.
    export("agent.board.posted", BOARD_POSTED_FIELDS),
    // Built-in steering reactor (`ua-store/src/steering.rs`,
    // `docs/team-board-and-steering.md` §6 & `docs/steering-halts.md` §5):
    // structured ids, enums, counts, and self-trigger markers only; never free text.
    export("agent.steering.nudge", STEERING_NUDGE_FIELDS),
    export("agent.steering.halt", STEERING_HALT_FIELDS),
    // Cost ledger (`ua-cost/src/record.rs`, `docs/cost-ledger.md` §5): ids,
    // enums, counts and integer micro-USD only. `cost_record` refuses a run
    // or session id that is not an `Id`, and a provider or model that is not
    // a `Label`; the idempotency key and the caller's label are never in the
    // payload. The payload's `org_id` decides the row's owner.
    export("agent.cost.recorded", COST_RECORDED_FIELDS),
    // Budget enforcement and overrides (`ua-cost/src/budget.rs`, `docs/cost-ledger.md` §5):
    // ids, enums, counts, timestamps and integer micro-USD only; no free text.
    export("agent.budget.warning", BUDGET_WARNING_FIELDS),
    export("agent.budget.blocked", BUDGET_BLOCKED_FIELDS),
    export("agent.budget.run_stop", BUDGET_RUN_STOP_FIELDS),
    export("agent.budget.override_granted", BUDGET_OVERRIDE_GRANTED_FIELDS),
    export("agent.budget.override_revoked", BUDGET_OVERRIDE_REVOKED_FIELDS),
    // Attested computations (`ua-store/src/computation.rs`,
    // `docs/attested-computations.md` §3, task #3158 Slice 1): structured ids,
    // hashes, enums, timestamps, and optional `{table, max_id_or_seq}` watermark;
    // never free text, SQL, rows, or `result_salt`.
    export("agent.computation.executed", COMPUTATION_EXECUTED_FIELDS),
    export("agent.computation.verified", COMPUTATION_VERIFIED_FIELDS),
    export("agent.computation.failed", COMPUTATION_FAILED_FIELDS),
    export("agent.computation.definition_published", COMPUTATION_DEFINITION_PUBLISHED_FIELDS),
    export("agent.computation.definition_retired", COMPUTATION_DEFINITION_RETIRED_FIELDS),
    // Tenant-scoped organization session profile revisions (`ua-store/src/profiles.rs`,
    // `docs/profiles.md` §5, task #2743 Slice 2): structured ids, hashes, enums,
    // integer version and approval_id only; never free text or descriptions.
    export(
        "agent.profile.revision",
        &[
            ("org_id", Label),
            ("profile", Label),
            ("version", Int),
            ("action", Enum(&["create", "update", "delete", "rollback"])),
            ("prev_sha256", Hex),
            ("definition_sha256", Hex),
            ("approval_id", Int),
            ("actor", Actor),
        ],
    ),
    // Evidence key store and checkpoints (`ua-store/src/evidence.rs`).
    export("evidence.key.added", &[("key_id", Label), ("algorithm", Label), ("actor", Actor)]),
    export("evidence.key.retired", &[("key_id", Label), ("retired_at", Timestamp), ("actor", Actor)]),
    export("evidence.key.revoked", &[("key_id", Label), ("revoked_at", Timestamp), ("actor", Actor)]),
    export(
        "evidence.checkpoint.written",
        &[("checkpoint_id", Label), ("class", Enum(&["hub", "org"])), ("key_id", Label), ("actor", Actor)],
    ),
    export("evidence.checkpoint.signed", &[("checkpoint_id", Label), ("key_id", Label), ("actor", Actor)]),
    // Every other hub family is stubbed whole: their payloads carry titles,
    // notes, bodies, paths, commands or caller-supplied text.
    stub_family("agent.agent"),
    stub_family("agent.audit"),
    stub_family("agent.cmd"),
    stub_family("agent.code"),
    stub_family("agent.cycle"),
    stub_family("agent.delegation"),
    stub_family("agent.deliverable"),
    stub_family("agent.dispatch"),
    stub_family("agent.export"),
    stub_family("agent.fs"),
    stub_family("agent.gateway"),
    stub_family("agent.git"),
    stub_family("agent.github"),
    stub_family("agent.goal"),
    stub_family("agent.governance"),
    stub_family("agent.graph"),
    stub_family("agent.harness_config"),
    stub_family("agent.journal"),
    stub_family("agent.kg"),
    stub_family("agent.lifecycle"),
    stub_family("agent.mcp_gateway"),
    stub_family("agent.memory"),
    stub_family("agent.node"),
    stub_family("agent.notify"),
    stub_family("agent.oauth"),
    stub_family("agent.org"),
    stub_family("agent.plan"),
    stub_family("agent.profile"),
    stub_family("agent.project"),
    stub_family("agent.python_lint"),
    stub_family("agent.question"),
    stub_family("agent.queue"),
    stub_family("agent.routine"),
    stub_family("agent.session"),
    stub_family("agent.slack"),
    stub_family("agent.state"),
    stub_family("agent.sync"),
    stub_family("agent.task"),
    stub_family("agent.token"),
    stub_family("agent.ui"),
    stub_family("agent.user"),
    stub_family("agent.vault"),
    stub_family("agent.wake"),
    stub_family("agent.workflow"),
    stub_family("agent.work_proposal"),
    stub_family("agent.zulip"),
    stub_family("evidence"),
    stub_family("github.credential"),
    stub_family("hub.session_credential"),
    // Client-written payloads: never exported in clear.
    ChannelRule {
        channel: "agent.log",
        prefix: true,
        disposition: Disposition::Stub(CLASS_UNLISTED_PAYLOAD),
    },
    ChannelRule { channel: "sdk", prefix: true, disposition: Disposition::Stub(CLASS_UNLISTED_PAYLOAD) },
];

fn rule_matches(rule: &ChannelRule, channel: &str) -> bool {
    if rule.prefix {
        channel == rule.channel
            || (channel.len() > rule.channel.len()
                && channel.starts_with(rule.channel)
                && channel.as_bytes()[rule.channel.len()] == b'.')
    } else {
        channel == rule.channel
    }
}

/// The rule for `channel`: an exact rule first, then the longest prefix rule.
pub fn rule_for(channel: &str) -> Option<&'static ChannelRule> {
    if let Some(r) = CHANNEL_RULES.iter().find(|r| !r.prefix && r.channel == channel) {
        return Some(r);
    }
    CHANNEL_RULES.iter().filter(|r| r.prefix && rule_matches(r, channel)).max_by_key(|r| r.channel.len())
}

fn is_ulid(s: &str) -> bool {
    s.len() == 26
        && s.bytes().all(|b| {
            b.is_ascii_digit()
                || (b.is_ascii_alphabetic() && !matches!(b.to_ascii_uppercase(), b'I' | b'L' | b'O' | b'U'))
        })
}

fn is_id_str(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Whether `s` is a valid OAuth grant family id for ledger provenance and
/// clear evidence export (`#3425` Slice 2): strict [`is_id_str`] and free of
/// secret-shaped patterns.
pub fn is_oauth_grant_id(s: &str) -> bool {
    is_id_str(s) && super::egress::find_forbidden_in_text(s).is_none()
}

/// Whether `s` is a valid OAuth client identifier for ledger provenance and
/// clear evidence export (`#3425` Slice 2): either a strict DCR [`is_id_str`]
/// or a canonical CIMD `https://` client metadata document URL (matching
/// `ua-server::oauth::cimd::validate_client_id_url`, minus the runtime host
/// allow-list), and free of secret-shaped patterns.
pub fn is_oauth_client_id(s: &str) -> bool {
    if super::egress::find_forbidden_in_text(s).is_some() {
        return false;
    }
    is_id_str(s) || is_cimd_client_id_url(s)
}

fn is_cimd_client_id_url(s: &str) -> bool {
    if s.len() > 2048 || !s.is_ascii() {
        return false;
    }
    if s.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return false;
    }
    if s.contains('\\') || s.contains('%') || s.contains('?') || s.contains('#') {
        return false;
    }
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let Some((authority, path_tail)) = rest.split_once('/') else {
        return false;
    };
    if authority.is_empty()
        || authority.ends_with('.')
        || authority.contains('@')
        || authority.contains(':')
        || authority.contains('[')
        || authority.contains(']')
    {
        return false;
    }
    let labels: Vec<&str> = authority.split('.').collect();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if labels.len() < 2 || !labels.iter().all(|l| label_ok(l)) {
        return false;
    }
    let Some(&tld) = labels.last() else {
        return false;
    };
    let tld_ok = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()))
        || (tld.starts_with("xn--") && tld.len() > 4);
    if !tld_ok {
        return false;
    }
    if path_tail.is_empty() {
        return false;
    }
    if path_tail.split('/').any(|seg| seg == "." || seg == "..") {
        return false;
    }
    path_tail
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b':' | b'-'))
}

/// Whether `s` is a known-safe label: 1..=200 characters of
/// `[A-Za-z0-9._:@/+-]`.
pub fn is_safe_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'+' | b'-'))
}

/// The outcome of checking one field value against its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldCheck {
    Ok,
    /// Non-empty free text: the row is stubbed as free text.
    FreeText,
    /// The value is not of the declared type: the row is stubbed as unlisted.
    Invalid,
}

/// Check one value against its declared type in a bundle of `class`.
pub fn check_field(ty: FieldType, v: &Value, class: CheckpointClass) -> FieldCheck {
    if v.is_null() {
        return FieldCheck::Ok;
    }
    let ok = |b: bool| if b { FieldCheck::Ok } else { FieldCheck::Invalid };
    match ty {
        Int => ok(v.as_i64().is_some() || v.as_u64().is_some()),
        Bool => ok(v.is_boolean()),
        Enum(allowed) => ok(v.as_str().is_some_and(|s| allowed.contains(&s))),
        FieldType::Ulid => ok(v.as_str().is_some_and(is_ulid)),
        Id => ok(v.as_i64().is_some() || v.as_u64().is_some() || v.as_str().is_some_and(is_id_str)),
        Hex => ok(v
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_hexdigit()))),
        Timestamp => ok(v.as_str().is_some_and(super::is_strict_rfc3339)),
        Label => ok(v.as_str().is_some_and(is_safe_label)),
        IntArray => {
            ok(v.as_array().is_some_and(|a| a.len() <= 4096 && a.iter().all(|x| x.as_i64().is_some())))
        }
        IdArray => ok(v.as_array().is_some_and(|a| {
            a.len() <= 4096 && a.iter().all(|x| x.as_i64().is_some() || x.as_str().is_some_and(is_id_str))
        })),
        LabelArray => ok(v
            .as_array()
            .is_some_and(|a| a.len() <= 4096 && a.iter().all(|x| x.as_str().is_some_and(is_safe_label)))),
        HubOnlyText => match v.as_str() {
            Some("") => FieldCheck::Ok,
            Some(_) if class == CheckpointClass::Hub => FieldCheck::Ok,
            Some(_) => FieldCheck::FreeText,
            None => FieldCheck::Invalid,
        },
        FreeText => match v.as_str() {
            Some("") => FieldCheck::Ok,
            Some(_) => FieldCheck::FreeText,
            None => FieldCheck::Invalid,
        },
        Actor => ok(is_actor_object(v)),
        ActorOrLegacyLabel => ok(is_actor_object(v) || v.as_str().is_some_and(is_safe_label)),
        Watermark => ok(is_watermark_object(v)),
        OAuthClientId => ok(v.as_str().is_some_and(is_oauth_client_id)),
    }
}

/// Optional ledger-stamped OAuth provenance fields allowed on any
/// `Disposition::Export` channel (`#3425` Slice 2). Stamped exclusively by
/// `ua_store::ledger::append` from verified `OAuthCallContext` and validated
/// with the same predicates at both write and export time.
fn ledger_oauth_field_type(key: &str) -> Option<FieldType> {
    match key {
        "oauth_grant_id" => Some(Id),
        "oauth_client_id" => Some(OAuthClientId),
        _ => None,
    }
}

fn is_watermark_object(v: &Value) -> bool {
    v.as_object().is_some_and(|o| {
        o.len() == 2
            && o.get("table").and_then(Value::as_str).is_some_and(is_safe_label)
            && o.get("max_id_or_seq").and_then(Value::as_i64).is_some_and(|n| n >= 0)
    })
}

fn is_actor_object(v: &Value) -> bool {
    v.as_object().is_some_and(|o| {
        o.len() == 3
            && o.get("org_id").and_then(Value::as_str).is_some_and(is_safe_label)
            && o.get("kind").and_then(Value::as_str).is_some_and(|k| ACTOR_KINDS.contains(&k))
            && o.get("id").and_then(Value::as_str).is_some_and(is_id_str)
    })
}

/// Whether a row's envelope fields (originator, episode, causal parent,
/// dedupe key) are typed: each absent, or a safe label.
pub fn envelope_is_typed(fields: &[Option<&str>]) -> bool {
    fields.iter().all(|f| f.is_none_or(is_safe_label))
}

/// Why a row may not be exported in clear, as its stub class, or `None` when
/// the channel's rule allows its parsed payload.
pub fn schema_stub_class(channel: &str, payload: &Value, class: CheckpointClass) -> Option<&'static str> {
    let Some(rule) = rule_for(channel) else {
        return Some(CLASS_UNLISTED_PAYLOAD);
    };
    let fields = match rule.disposition {
        Disposition::Stub(c) => return Some(c),
        Disposition::Export(fields) => fields,
    };
    let Some(obj) = payload.as_object() else {
        return Some(CLASS_UNLISTED_PAYLOAD);
    };
    let mut free_text = false;
    for (k, v) in obj {
        let Some(ty) = fields
            .iter()
            .find(|(name, _)| name == k)
            .map(|(_, ty)| *ty)
            .or_else(|| ledger_oauth_field_type(k))
        else {
            return Some(CLASS_UNLISTED_PAYLOAD);
        };
        match check_field(ty, v, class) {
            FieldCheck::Ok => {}
            FieldCheck::FreeText => free_text = true,
            FieldCheck::Invalid => return Some(CLASS_UNLISTED_PAYLOAD),
        }
    }
    free_text.then_some(CLASS_FREE_TEXT_PAYLOAD)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const HUB: CheckpointClass = CheckpointClass::Hub;
    const ORG: CheckpointClass = CheckpointClass::Org;

    /// Facts that call every entity the default organization's.
    struct AllOwned;
    impl crate::evidence_bundle::OwnerFacts for AllOwned {
        fn entity(&self, _: crate::evidence_bundle::OwnedEntity, _: &str) -> Option<bool> {
            Some(true)
        }
    }

    /// S03 pin: every channel the allow-list exports in clear has an
    /// ownership rule, so a default-organization bundle never exports a row
    /// on its fallback; a channel with no rule is of unknown owner even with
    /// a labelled originator and facts that own everything.
    #[test]
    fn every_exported_channel_has_an_ownership_rule() {
        use crate::evidence_bundle::{RowOwner, has_ownership_arm, row_owner};
        for rule in CHANNEL_RULES {
            if let Disposition::Export(_) = rule.disposition {
                assert!(has_ownership_arm(rule.channel), "{} has no ownership rule", rule.channel);
            }
        }
        for ch in ["agent.future.channel", "agent.memory.saved", "sdk.call"] {
            assert!(!has_ownership_arm(ch), "{ch}");
            assert_eq!(
                row_owner(ch, &json!({ "agent": "builder-1", "task_id": 1 }), Some("builder-1"), &AllOwned),
                RowOwner::Unknown,
                "{ch}"
            );
        }
    }

    /// `agent.cost.recorded` exports in clear in both bundle classes with its
    /// typed fields, its owner is its payload `org_id`, and a key outside the
    /// allow-list or a mistyped value stubs the whole row.
    #[test]
    fn cost_recorded_rows_export_typed_fields_only() {
        use crate::evidence_bundle::{RowOwner, row_owner};
        let row = json!({
            "org_id": "default", "cost_event_id": "01JF0000000000000000000000", "run_id": "run-1",
            "task_id": 7, "session_id": "sess-1", "attempt": 1, "source": "harness_reported",
            "billing": "api", "provider": "anthropic", "model": "model-a", "input_tokens": 10,
            "output_tokens": 5, "cache_read_tokens": 0, "cache_write_tokens": 0, "reasoning_tokens": 0,
            "cost_microusd": 1250, "cost_complete": true,
            "actor": {"org_id": "default", "kind": "agent", "id": "agent-1"},
        });
        for class in [HUB, ORG] {
            assert_eq!(schema_stub_class("agent.cost.recorded", &row, class), None);
        }
        let mut unknown = row.clone();
        unknown["cost_microusd"] = Value::Null;
        unknown["provider"] = Value::Null;
        assert_eq!(schema_stub_class("agent.cost.recorded", &unknown, HUB), None);
        assert_eq!(row_owner("agent.cost.recorded", &row, Some("builder-1"), &AllOwned), RowOwner::Default);
        let mut foreign = row.clone();
        foreign["org_id"] = json!("org-b");
        assert_eq!(row_owner("agent.cost.recorded", &foreign, None, &AllOwned), RowOwner::Foreign);
        for (k, v) in [
            ("idempotency_key", json!("builder-1:run-1:1")),
            ("agent_label", json!("builder-1")),
            ("model", json!("model with spaces")),
            ("cost_microusd", json!(1.5)),
            ("billing", json!("free")),
        ] {
            let mut bad = row.clone();
            bad[k] = v;
            assert_eq!(
                schema_stub_class("agent.cost.recorded", &bad, HUB),
                Some(CLASS_UNLISTED_PAYLOAD),
                "{k}"
            );
        }
    }

    #[test]
    fn budget_events_export_typed_fields_only() {
        use crate::evidence_bundle::{RowOwner, row_owner};
        let warn = json!({
            "org_id": "default",
            "budget_name": "org-monthly",
            "scope_kind": "org",
            "scope_id": "default",
            "period_key": "2026-12",
            "committed_microusd": 400_000_000,
            "limit_microusd": 500_000_000,
            "effective_limit_microusd": 500_000_000,
            "committed_tokens": 80_000,
            "limit_tokens": 100_000,
            "warn_pct": 80,
            "uncovered_unknown_runs": 2,
            "uncovered_unknown_microusd": 500_000,
            "actor": {"org_id": "default", "kind": "agent", "id": "agent-1"},
        });
        let token_only_blocked = json!({
            "org_id": "default",
            "budget_name": "sub-token-cap",
            "scope_kind": "task",
            "scope_id": "42",
            "period_key": "total",
            "committed_microusd": 0,
            "limit_microusd": null,
            "effective_limit_microusd": null,
            "reserve_microusd": 0,
            "committed_tokens": 100_000,
            "limit_tokens": 100_000,
            "gate": "task_claim",
            "actor": {"org_id": "default", "kind": "agent", "id": "agent-1"},
        });
        let token_only_run_stop = json!({
            "org_id": "default",
            "budget_name": "sub-token-cap",
            "run_id": "run-1",
            "period_key": "total",
            "committed_microusd": 0,
            "limit_microusd": null,
            "effective_limit_microusd": null,
            "committed_tokens": 100_000,
            "limit_tokens": 100_000,
            "halt_scope": "run",
            "actor": {"org_id": "default", "kind": "agent", "id": "agent-1"},
        });
        let granted = json!({
            "org_id": "default",
            "override_id": "01JF0000000000000000000001",
            "budget_name": "org-monthly",
            "scope_kind": "org",
            "scope_id": "default",
            "extra_microusd": 25_000_000,
            "approval_id": 7,
            "expires_at": "2026-12-16T00:00:00+00:00",
            "actor": {"org_id": "default", "kind": "agent", "id": "agent-1"},
        });
        let revoked = json!({
            "org_id": "default",
            "override_id": "01JF0000000000000000000001",
            "budget_name": "org-monthly",
            "scope_kind": "org",
            "scope_id": "default",
            "revoked_at": "2026-12-15T20:00:00+00:00",
            "actor": {"org_id": "default", "kind": "user", "id": "user-1"},
        });
        for (ch, row) in [
            ("agent.budget.warning", &warn),
            ("agent.budget.blocked", &token_only_blocked),
            ("agent.budget.run_stop", &token_only_run_stop),
            ("agent.budget.override_granted", &granted),
            ("agent.budget.override_revoked", &revoked),
        ] {
            for class in [HUB, ORG] {
                assert_eq!(schema_stub_class(ch, row, class), None, "{ch} ({class:?})");
            }
            assert_eq!(row_owner(ch, row, None, &AllOwned), RowOwner::Default, "{ch}");
            let mut foreign = row.clone();
            foreign["org_id"] = json!("org-b");
            assert_eq!(row_owner(ch, &foreign, None, &AllOwned), RowOwner::Foreign, "{ch}");
        }
        // Unlisted free-text key (like override reason) stubs the row.
        let mut with_reason = granted.clone();
        with_reason["reason"] = json!("free text never exports");
        assert_eq!(
            schema_stub_class("agent.budget.override_granted", &with_reason, HUB),
            Some(CLASS_UNLISTED_PAYLOAD)
        );
    }

    #[test]
    fn typed_hub_rows_export_and_everything_else_stubs() {
        assert_eq!(
            schema_stub_class("agent.token.issued", &json!({"agent":"builder-1","token_id":7}), HUB),
            None
        );
        assert_eq!(
            schema_stub_class(
                "hub.session_credential.minted",
                &json!({"credential_id":"a1b2c3d4e5f60718","item_id":1,"attempt":1,"task_id":42,
                        "run_id":"run-001","tools":["fs_read"],"superseded":[]}),
                HUB
            ),
            None
        );
        assert_eq!(
            schema_stub_class(
                "agent.mcp_server",
                &json!({"op":"revoked","name":"srv","spec_sha256":"abc","approval_id":3,
                        "orphaned_secrets":["GITHUB_DEPLOY_NAME"]}),
                HUB
            ),
            None
        );
        // Free text stubs the whole row; null free text exports.
        assert_eq!(
            schema_stub_class(
                "agent.task.created",
                &json!({"task_id":1,"title":"Rotate Bearer tokens"}),
                HUB
            ),
            Some(CLASS_FREE_TEXT_PAYLOAD)
        );
        assert_eq!(schema_stub_class("agent.task.created", &json!({"task_id":1,"title":null}), HUB), None);
        // Unknown keys and mistyped values stub as unlisted.
        assert_eq!(
            schema_stub_class("agent.token.issued", &json!({"agent":"b","token_id":7,"extra":1}), HUB),
            Some(CLASS_UNLISTED_PAYLOAD)
        );
        assert_eq!(
            schema_stub_class("agent.token.issued", &json!({"agent":"has space","token_id":7}), HUB),
            Some(CLASS_UNLISTED_PAYLOAD)
        );
        // Client payloads and unknown channels never export.
        for ch in ["sdk.note", "agent.log", "sdk.http", "something.new"] {
            assert_eq!(schema_stub_class(ch, &json!({"n":1}), HUB), Some(CLASS_UNLISTED_PAYLOAD), "{ch}");
        }
        // Hub families classified as stubs.
        assert_eq!(schema_stub_class("agent.plan.created", &json!({}), HUB), Some(CLASS_FREE_TEXT_PAYLOAD));
        // A policy diff is hub-only text.
        let rev = json!({"kind":"policy","revision":1,"document_sha256":"ab","diff":"+ rule"});
        assert_eq!(schema_stub_class("agent.config.revision", &rev, HUB), None);
        assert_eq!(schema_stub_class("agent.config.revision", &rev, ORG), Some(CLASS_FREE_TEXT_PAYLOAD));
    }

    /// Slice I7e + `#2887`: every channel exported in clear declares the
    /// ledger's stamped `actor` (else a stamped row would be withheld as
    /// unlisted), typed as exactly `{org_id, kind, id}` or the `null`
    /// redaction; the two channels that historically recorded string `"actor"`
    /// accept both stamped objects and legacy safe labels (`ActorOrLegacyLabel`)
    /// so mixed-history bundles verify offline without redacting either era.
    #[test]
    fn the_stamped_actor_is_declared_and_typed_on_every_exported_channel() {
        let actor = json!({"org_id":"default","kind":"agent","id":"0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"});
        for rule in CHANNEL_RULES {
            let Disposition::Export(fields) = rule.disposition else { continue };
            let declared = fields.iter().find(|(k, _)| *k == "actor").map(|(_, t)| *t);
            let expected =
                if matches!(rule.channel, "agent.config.revision" | "hub.session_credential.revoked") {
                    ActorOrLegacyLabel
                } else {
                    Actor
                };
            assert_eq!(declared, Some(expected), "{}", rule.channel);
        }
        let issued = |a: Value| json!({"agent":"builder-1","token_id":7,"actor":a});
        assert_eq!(schema_stub_class("agent.token.issued", &issued(actor.clone()), HUB), None);
        assert_eq!(schema_stub_class("agent.token.issued", &issued(Value::Null), ORG), None);
        for bad in [
            json!({"org_id":"default","kind":"robot","id":"x1"}),
            json!({"org_id":"default","kind":"agent"}),
            json!({"org_id":"default","kind":"agent","id":"x1","label":"builder-1"}),
            json!({"org_id":"has space","kind":"agent","id":"x1"}),
            json!("builder-1"),
        ] {
            assert_eq!(
                schema_stub_class("agent.token.issued", &issued(bad.clone()), HUB),
                Some(CLASS_UNLISTED_PAYLOAD),
                "{bad}"
            );
        }
        // Mixed-history channels accept stamped objects, legacy safe labels, and null,
        // while still rejecting malformed actor shapes and unsafe strings.
        for (ch, mk) in [
            (
                "agent.config.revision",
                (|a: Value| json!({"kind":"policy","revision":1,"document_sha256":"ab","actor":a}))
                    as fn(Value) -> Value,
            ),
            (
                "hub.session_credential.revoked",
                (|a: Value| json!({"credential_id":"cred-1","kind":"node","reason":"cancelled","actor":a}))
                    as fn(Value) -> Value,
            ),
        ] {
            assert_eq!(schema_stub_class(ch, &mk(actor.clone()), HUB), None, "{ch} stamped");
            assert_eq!(schema_stub_class(ch, &mk(json!("operator")), HUB), None, "{ch} legacy label");
            assert_eq!(schema_stub_class(ch, &mk(Value::Null), ORG), None, "{ch} null");
            for bad in [
                json!({"org_id":"default","kind":"robot","id":"x1"}),
                json!({"org_id":"default","kind":"agent","id":"x1","extra":1}),
                json!("has space"),
                json!(42),
            ] {
                assert_eq!(
                    schema_stub_class(ch, &mk(bad.clone()), HUB),
                    Some(CLASS_UNLISTED_PAYLOAD),
                    "{ch} bad={bad}"
                );
            }
        }
    }

    /// r171h nit 5 and the round-4 typing nits: strict RFC 3339 only, hub
    /// reason codes as enums, digests as hex, MCP review expiry listed.
    #[test]
    fn timestamps_are_strict_and_hub_codes_are_typed() {
        for ts in ["2026-11-20T00:00:00Z", "2026-11-20T00:00:00+00:00", "2026-11-20T00:00:00.123456789Z"] {
            assert!(super::super::is_strict_rfc3339(ts), "{ts}");
        }
        for ts in [
            "2026-11-20T00:00:00Z[Acme/Merger-Nightingale]",
            "2026-11-20T00:00:00Z[x]",
            "2026-11-20T00:00:00Z[u-ca=gregory][x-acme=nightingale]",
            "2026-11-20T00:00:00+00:00[America/New_York]",
            "2026-11-20 00:00:00Z",
            "2026-11-20T00:00:00.1234567890Z",
            "2026-11-20T00:00:00",
        ] {
            assert!(!super::super::is_strict_rfc3339(ts), "{ts}");
            assert_eq!(
                schema_stub_class("evidence.key.retired", &json!({"key_id":"k","retired_at":ts}), HUB),
                Some(CLASS_UNLISTED_PAYLOAD),
                "{ts}"
            );
        }
        let revoked = json!({"agent":"builder-1","token_ids":[1],"reason":"agent_retired","revoked_at":"2026-11-20T00:00:00+00:00"});
        assert_eq!(schema_stub_class("agent.token.revoked", &revoked, HUB), None);
        let revoked_cli = json!({"agent":"builder-1","agent_id":"aid-1","count":1});
        assert_eq!(schema_stub_class("agent.token.revoked", &revoked_cli, HUB), None);
        let revoked_cli_unbound = json!({"agent":"builder-1","agent_id":null,"count":0});
        assert_eq!(schema_stub_class("agent.token.revoked", &revoked_cli_unbound, HUB), None);
        let revoked_by_id = json!({"agent":"builder-1","agent_id":null,"token_ids":[1],"count":1,"revoked_at":"2026-11-20T00:00:00+00:00"});
        assert_eq!(schema_stub_class("agent.token.revoked", &revoked_by_id, HUB), None);
        let other = json!({"agent":"builder-1","token_ids":[1],"reason":"because","revoked_at":"2026-11-20T00:00:00+00:00"});
        assert_eq!(schema_stub_class("agent.token.revoked", &other, HUB), Some(CLASS_UNLISTED_PAYLOAD));
        let oauth = json!({"identity":"op","revoked_sessions":1,"revoked_tokens":2,"reason":"agent_retired"});
        assert_eq!(schema_stub_class("agent.oauth.sessions_revoked", &oauth, HUB), None);
        let mcp = json!({"op":"registered","name":"srv","spec_sha256":"ab","review_expires_at":"2026-12-20T00:00:00+00:00","approval_id":3});
        assert_eq!(schema_stub_class("agent.mcp_server", &mcp, HUB), None);
        let released =
            json!({"task_id":1,"deliverable_id":1,"revision_id":1,"sha256":"not-hex-AKIA","approval_id":1});
        assert_eq!(
            schema_stub_class("agent.deliverable.released", &released, HUB),
            Some(CLASS_UNLISTED_PAYLOAD)
        );
        let reaped = json!({"session_ids":["s-1","s-2"],"count":2});
        assert_eq!(schema_stub_class("agent.session.reaped", &reaped, HUB), None);
    }

    /// `#3155`: the four Step 5 egress rules (`agent.git.merged`,
    /// `agent.github.policy_authorization.{recorded,consumed}`, and
    /// `agent.task.workflow`) export only strictly typed fields, stub free-text
    /// retention/cleanup notes whole, and keep `capsule`, `review_ready`,
    /// `revoked`, and `restored` stubbed.
    #[test]
    fn step5_merge_policy_authz_and_workflow_rules_are_strictly_typed() {
        let actor = json!({"org_id":"org-b","kind":"agent","id":"0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"});
        let sha = "a".repeat(40);

        // Clean merge (`null` and `""` free-text slots) exports in clear.
        let clean_merge = json!({
            "task_id": 7,
            "branch": "task-7-fix",
            "head": sha,
            "target": "main",
            "commit_hash": "b".repeat(40),
            "cleanup_skipped": null,
            "branch_retained": "",
            "actor": actor,
        });
        assert_eq!(schema_stub_class("agent.git.merged", &clean_merge, ORG), None);
        // Non-empty cleanup/retention text stubs whole as free text.
        let dirty_merge = json!({
            "task_id": 7,
            "branch": "task-7-fix",
            "head": sha,
            "target": "main",
            "commit_hash": "b".repeat(40),
            "cleanup_skipped": "worktree had untracked files",
            "branch_retained": null,
        });
        assert_eq!(schema_stub_class("agent.git.merged", &dirty_merge, ORG), Some(CLASS_FREE_TEXT_PAYLOAD));

        // Policy authorization recorded & consumed export in clear when typed.
        let recorded = json!({
            "authorization_id": 3,
            "repo": "example/widgets",
            "pr": 42,
            "head_sha": sha,
            "task_id": 7,
            "policy_ref": "release-policy-1",
            "expires_at": "2026-12-20T00:00:00+00:00",
            "allow_in_flight": false,
            "payload_sha256": "c".repeat(64),
            "actor": actor,
        });
        assert_eq!(schema_stub_class("agent.github.policy_authorization.recorded", &recorded, ORG), None);
        let free_text_policy = json!({
            "authorization_id": 3,
            "repo": "example/widgets",
            "head_sha": sha,
            "task_id": 7,
            "policy_ref": "approved in chat by Bob",
            "expires_at": "2026-12-20T00:00:00+00:00",
            "allow_in_flight": false,
            "payload_sha256": "c".repeat(64),
        });
        assert_eq!(
            schema_stub_class("agent.github.policy_authorization.recorded", &free_text_policy, ORG),
            Some(CLASS_UNLISTED_PAYLOAD)
        );
        let consumed = json!({
            "authorization_id": 3,
            "task_id": 7,
            "head_sha": sha,
            "tool": "git_merge_task",
            "payload_sha256": "c".repeat(64),
            "actor": actor,
        });
        assert_eq!(schema_stub_class("agent.github.policy_authorization.consumed", &consumed, ORG), None);
        // Revoked and restored carry free-text reason and stay stubbed by `agent.github`.
        for ch in ["agent.github.policy_authorization.revoked", "agent.github.policy_authorization.restored"]
        {
            assert_eq!(
                schema_stub_class(ch, &json!({"authorization_id": 3, "reason": "paused"}), ORG),
                Some(CLASS_FREE_TEXT_PAYLOAD),
                "{ch}"
            );
        }

        // `agent.task.workflow`: check & verify export in clear; all 4 verdicts accepted.
        let check = json!({
            "kind": "check",
            "task_id": 7,
            "name": "tests",
            "head_sha": sha,
            "outcome": "pass",
            "grade": "attested",
            "actor": actor,
        });
        assert_eq!(schema_stub_class("agent.task.workflow", &check, ORG), None);
        for verdict in ["verified", "mismatch", "insufficient", "unverifiable"] {
            let verify = json!({
                "kind": "verify",
                "task_id": 7,
                "name": "tests",
                "head_sha": sha,
                "grade": "verified",
                "verdict": verdict,
                "actor": actor,
            });
            assert_eq!(schema_stub_class("agent.task.workflow", &verify, ORG), None, "{verdict}");
        }
        // Invalid verdict and non-check/verify workflow kinds stub whole.
        assert_eq!(
            schema_stub_class(
                "agent.task.workflow",
                &json!({"kind": "verify", "task_id": 7, "name": "tests", "head_sha": sha, "grade": "attested", "verdict": "contradicted"}),
                ORG
            ),
            Some(CLASS_UNLISTED_PAYLOAD)
        );
        for non_export in [
            json!({"kind": "capsule", "task_id": 7, "stage": "review", "fields": ["goal"], "revision": 1}),
            json!({"kind": "review_ready", "task_id": 7, "head_sha": sha, "checks": ["tests"]}),
            json!({"kind": "review_ready_suppressed", "task_id": 7, "head_sha": sha, "reason": "rate limited"}),
        ] {
            assert_eq!(
                schema_stub_class("agent.task.workflow", &non_export, ORG),
                Some(CLASS_UNLISTED_PAYLOAD),
                "{non_export}"
            );
        }
    }

    /// Who was assigned a task and who claimed it export in clear in both
    /// bundle classes; a mistyped value or an extra key stubs the row, and the
    /// delegation events that carry results or reasons stay stubbed.
    #[test]
    fn assignment_rows_export_typed_fields_only() {
        use crate::evidence_bundle::{OwnedEntity, OwnerFacts, RowOwner, row_owner};
        let actor = json!({"org_id": "default", "kind": "agent", "id": "agent-1"});
        let created = json!({
            "delegation_id": 1, "task_id": 7, "from_agent": "lead-1", "to_agent": "builder-1",
            "deadline": null, "callback": "notify", "actor": actor,
        });
        let delegation_claimed = json!({
            "delegation_id": 1, "task_id": 7, "agent": "builder-1", "claim_generation": 1, "actor": actor,
        });
        let task_claimed = json!({
            "task_id": 7, "agent": "builder-1", "lock_expires_at": "2026-12-26T12:00:00+00:00",
            "renewal": false, "replaced_expired_claim": null, "actor": actor,
        });
        let rows = [
            ("agent.delegation.created", &created),
            ("agent.delegation.claimed", &delegation_claimed),
            ("agent.task.claimed", &task_claimed),
        ];
        for (ch, row) in rows {
            for class in [HUB, ORG] {
                assert_eq!(schema_stub_class(ch, row, class), None, "{ch}");
            }
        }
        for deadline in ["2026-12-31", "2026-12-31T18:00:00+00:00"] {
            let mut row = created.clone();
            row["deadline"] = json!(deadline);
            assert_eq!(schema_stub_class("agent.delegation.created", &row, ORG), None, "{deadline}");
        }
        let mut takeover = task_claimed.clone();
        takeover["replaced_expired_claim"] = json!("builder-2");
        assert_eq!(schema_stub_class("agent.task.claimed", &takeover, ORG), None);

        for (ch, row, key, value) in [
            ("agent.delegation.created", &created, "to_agent", json!("two words")),
            ("agent.delegation.created", &created, "deadline", json!("by next week")),
            ("agent.delegation.created", &created, "callback", json!("email")),
            ("agent.delegation.created", &created, "task_spec", json!("text")),
            ("agent.delegation.claimed", &delegation_claimed, "agent", json!("two words")),
            ("agent.delegation.claimed", &delegation_claimed, "claim_generation", json!("1")),
            ("agent.task.claimed", &task_claimed, "agent", json!("two words")),
            ("agent.task.claimed", &task_claimed, "lock_expires_at", json!("soon")),
            ("agent.task.claimed", &task_claimed, "notes", json!("text")),
        ] {
            let mut bad = row.clone();
            bad[key] = value;
            assert_eq!(schema_stub_class(ch, &bad, HUB), Some(CLASS_UNLISTED_PAYLOAD), "{ch} {key}");
        }
        for ch in ["completed", "failed", "cancelled", "released", "retried"] {
            let ch = format!("agent.delegation.{ch}");
            assert_eq!(
                schema_stub_class(&ch, &json!({"delegation_id": 1, "task_id": 7}), HUB),
                Some(CLASS_FREE_TEXT_PAYLOAD),
                "{ch}"
            );
        }

        // A delegation's owner is its task's, whatever labels the row holds.
        struct Facts(Option<bool>);
        impl OwnerFacts for Facts {
            fn entity(&self, kind: OwnedEntity, id: &str) -> Option<bool> {
                assert_eq!((kind, id), (OwnedEntity::Task, "7"));
                self.0
            }
        }
        for (ch, row) in &rows[..2] {
            for (known, owner) in
                [(Some(true), RowOwner::Default), (Some(false), RowOwner::Foreign), (None, RowOwner::Unknown)]
            {
                assert_eq!(row_owner(ch, row, Some("lead-1"), &Facts(known)), owner, "{ch}");
            }
        }
    }

    #[test]
    fn computation_channels_and_watermark_export_in_clear_and_reject_invalid() {
        let ulid1 = "01J00000000000000000000001";
        let ulid2 = "01J00000000000000000000002";
        let ulid3 = "01J00000000000000000000003";
        let hex64 = "a".repeat(64);
        let prefixed = format!("sha256:{hex64}");
        let actor = json!({"org_id": "default", "kind": "agent", "id": "agent-1"});

        let executed = json!({
            "computation_id": ulid1,
            "computation_sha256": hex64,
            "semantic_model": "ua_hub",
            "semantic_model_version": prefixed,
            "runtime": "sqlite",
            "metric": "tool_call_count",
            "params_digest": prefixed,
            "compiled_sql_sha256": hex64,
            "result_commitment": prefixed,
            "as_of": "2026-12-23T00:00:00+00:00",
            "watermark": {"table": "tool_calls", "max_id_or_seq": 42},
            "source_query_id": "q_01J00000000000000000000009",
            "scope_mode": "own_calls",
            "org_id": "default",
            "actor": actor,
        });
        assert_eq!(schema_stub_class("agent.computation.executed", &executed, HUB), None);
        assert_eq!(schema_stub_class("agent.computation.executed", &executed, ORG), None);

        // `watermark: null` is accepted for mutable-state datasets.
        let mut null_wm = executed.clone();
        null_wm["watermark"] = Value::Null;
        null_wm["scope_mode"] = json!("org_only");
        assert_eq!(schema_stub_class("agent.computation.executed", &null_wm, ORG), None);

        // Bad watermark shapes or `sha256:` prefix in Hex field stub whole.
        let mut bad_wm = executed.clone();
        bad_wm["watermark"] = json!({"table": "tool_calls", "max_id": 42});
        assert_eq!(
            schema_stub_class("agent.computation.executed", &bad_wm, ORG),
            Some(CLASS_UNLISTED_PAYLOAD)
        );
        let mut bad_hex = executed.clone();
        bad_hex["computation_sha256"] = json!(prefixed);
        assert_eq!(
            schema_stub_class("agent.computation.executed", &bad_hex, ORG),
            Some(CLASS_UNLISTED_PAYLOAD)
        );
        let mut leaked_salt = executed.clone();
        leaked_salt["result_salt"] = json!("00112233445566778899aabbccddeeff");
        assert_eq!(
            schema_stub_class("agent.computation.executed", &leaked_salt, ORG),
            Some(CLASS_UNLISTED_PAYLOAD)
        );

        let verified = json!({
            "verdict_id": ulid2,
            "computation_id": ulid1,
            "receipt_ulid": ulid3,
            "receipt_entry_hash": hex64,
            "computation_sha256": hex64,
            "semantic_model": "ua_hub",
            "semantic_model_version": prefixed,
            "runtime": "sqlite",
            "attester_version": "ua-sqlite-attester/1",
            "params_digest": prefixed,
            "compiled_sql_sha256": hex64,
            "recompiled_sql_sha256": hex64,
            "result_commitment": prefixed,
            "recomputed_result_commitment": prefixed,
            "as_of": "2026-12-23T00:00:00+00:00",
            "attested_at": "2026-12-23T00:00:01+00:00",
            "org_id": "default",
            "actor": actor,
        });
        assert_eq!(schema_stub_class("agent.computation.verified", &verified, ORG), None);

        let mut failed = verified.clone();
        failed["mismatch_code"] = json!("sql_mismatch");
        failed["recomputed_result_commitment"] = Value::Null;
        assert_eq!(schema_stub_class("agent.computation.failed", &failed, ORG), None);

        let mut bad_code = failed.clone();
        bad_code["mismatch_code"] = json!("arbitrary_reason");
        assert_eq!(
            schema_stub_class("agent.computation.failed", &bad_code, ORG),
            Some(CLASS_UNLISTED_PAYLOAD)
        );

        let def_pub = json!({
            "org_id": "default",
            "semantic_model": "org_ops",
            "semantic_model_version": prefixed,
            "metric": "open_high_tasks",
            "computation_sha256": hex64,
            "runtime": "sqlite",
            "previous_version": Value::Null,
            "stale_after": "2027-03-01T00:00:00+00:00",
            "published_by_kind": "user",
            "published_by_id": ulid1,
            "published_at": "2026-12-23T00:00:00+00:00",
            "actor": actor,
        });
        assert_eq!(schema_stub_class("agent.computation.definition_published", &def_pub, ORG), None);

        let def_ret = json!({
            "org_id": "default",
            "semantic_model": "org_ops",
            "semantic_model_version": prefixed,
            "metric": "open_high_tasks",
            "computation_sha256": hex64,
            "runtime": "sqlite",
            "retired_by_kind": "user",
            "retired_by_id": ulid1,
            "retired_at": "2026-12-23T00:00:00+00:00",
            "actor": actor,
        });
        assert_eq!(schema_stub_class("agent.computation.definition_retired", &def_ret, ORG), None);
    }

    #[test]
    fn oauth_client_id_validator_accepts_dcr_and_canonical_cimd_only() {
        for good in [
            "client-1",
            "dcr_abc:123.def-4",
            "https://clients.example.com/oauth/client.json",
            "https://app.sub.example.org/v1/clients/codex_1/meta.json",
            "https://xn--bcher-kva.example/oauth/meta",
        ] {
            assert!(is_oauth_client_id(good), "expected valid oauth_client_id: {good}");
        }
        for bad in [
            "",
            "Claude Code",
            "client with spaces",
            "http://clients.example.com/oauth/client.json",
            "https://clients.example.com/",
            "https://clients.example.com",
            "https://clients.example.com:8443/oauth/client.json",
            "https://user:pass@clients.example.com/oauth/client.json",
            "https://clients.example.com/oauth/client.json?secret=1",
            "https://clients.example.com/oauth/client.json#frag",
            "https://127.0.0.1/oauth/client.json",
            "https://[::1]/oauth/client.json",
            "https://localhost/oauth/client.json",
            "https://clients.example.com/oauth/../client.json",
            "https://clients.example.com/oauth/./client.json",
            "https://clients.example.com/oauth/%2e%2e/client.json",
            "https://clients.example.com/oauth\\client.json",
            "https://Clients.Example.com/oauth/client.json",
            "https://clients.example.com./oauth/client.json",
            "https://clients.example.com/oauth/client\n.json",
            "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
        ] {
            assert!(!is_oauth_client_id(bad), "expected invalid oauth_client_id: {bad}");
        }

        let actor = json!({"org_id": "default", "kind": "agent", "id": "agent-1"});
        let hex64 = "a".repeat(64);
        for client_id in ["dcr-client-1", "https://clients.example.com/oauth/meta.json"] {
            let req_row = json!({
                "approval_id": 7,
                "tool": "task_add",
                "requested_by": "remote-agent",
                "payload_sha256": hex64,
                "oauth_grant_id": "fam-1",
                "oauth_client_id": client_id,
                "actor": actor,
            });
            let cons_row = json!({
                "approval_id": 7,
                "tool": "task_add",
                "payload_sha256": hex64,
                "oauth_grant_id": "fam-1",
                "oauth_client_id": client_id,
                "actor": actor,
            });
            let obs_row = json!({
                "policy_digest": hex64,
                "policy_binding_mode": "unregistered_drift",
                "oauth_grant_id": "fam-1",
                "oauth_client_id": client_id,
                "actor": actor,
            });
            for class in [HUB, ORG] {
                assert_eq!(schema_stub_class("agent.approval.requested", &req_row, class), None);
                assert_eq!(schema_stub_class("agent.approval.consumed", &cons_row, class), None);
                assert_eq!(schema_stub_class("agent.policy.observed", &obs_row, class), None);
            }
        }
        let bad_row = json!({
            "approval_id": 7,
            "tool": "task_add",
            "requested_by": "remote-agent",
            "payload_sha256": hex64,
            "oauth_grant_id": "fam-1",
            "oauth_client_id": "http://insecure.example.com/client.json",
            "actor": actor,
        });
        assert_eq!(
            schema_stub_class("agent.approval.requested", &bad_row, HUB),
            Some(CLASS_UNLISTED_PAYLOAD)
        );
        assert_eq!(schema_stub_class("agent.approval.refused", &bad_row, HUB), Some(CLASS_FREE_TEXT_PAYLOAD));
    }
}
