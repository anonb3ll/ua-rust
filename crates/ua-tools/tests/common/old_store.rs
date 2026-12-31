//! The schema of an "old" store for a legacy-upgrade test: every registered
//! part except the ones the test leaves out.
//!
//! The identity parts (`identity.v1.*`: I4's principal ids, the I5
//! reference ids) are registered after every family part, and the I5 parts
//! refuse a table whose `org_id` is not yet immutable. So a store built
//! without some family part must be built without the identity parts too,
//! or opening it fails before the test starts (`… org_id is not
//! immutable`). [`without`] always leaves them out, and slice M1's parts
//! too, which follow them; the upgrade under test applies them with
//! everything else. `schema_part_names.rs` requires every
//! hand-written part filter in `tests/` to do the same.
#![allow(dead_code)]

use ua_store::Part;

/// Every registered part except those `leave_out` names, and except every
/// identity part. Retired parts are among them, as the builds of that time
/// applied them.
pub fn without(leave_out: impl Fn(&str) -> bool) -> Vec<Part> {
    ua_tools::schema_parts()
        .into_iter()
        .filter(|p| !leave_out(p.name) && !is_identity(p.name))
        .map(Part::as_released)
        .collect()
}

/// An identity part (I4, I5 and later), registered after every family part,
/// or a part registered after the identity parts and the no-move guard
/// sweep (slice M1's people parts, then memory's scope parts): `organization.v1.tools.ui_sessions` refuses a
/// store whose other tables do not yet carry their guards, and the rest need
/// it or the identity store.
pub fn is_identity(name: &str) -> bool {
    name.starts_with("identity.v1.") || people_parts().contains(&name)
}

/// The parts of slice M1 that do not carry the `identity.v1.` prefix, read
/// from the constants `ua_tools::schema_parts` registers rather than written
/// out, so the skip list cannot drift from the registration.
/// `people_schema.rs` asserts that the parts [`is_identity`] skips are
/// exactly the `identity.v1.` parts and every part registered after the
/// guard sweep.
pub fn people_parts() -> Vec<&'static str> {
    let mut names: Vec<&'static str> =
        ua_tools::families::org::people_parts().iter().map(|p| p.name).collect();
    names.push(ua_tools::families::tokens::UI_SESSIONS_TENANT_PART.name);
    names.push(ua_tools::families::tokens::UI_AUTH_USERS_PART.name);
    names.push(ua_tools::families::tokens::OAUTH_GRANT_APPROVER_PART.name);
    // Scoped recall (task #2847): the backfill reads `org_memberships` and
    // `memory.author_id`, so both scope parts follow the people parts.
    names.push(ua_tools::families::memory::SCOPE_PART.name);
    names.push(ua_tools::families::memory::SCOPE_BACKFILL_PART.name);
    names.push(ua_store::org::NO_MOVE_PARTIAL_PREDICATE_PART.name);
    names.push(ua_tools::families::mcp::SCHEMA_V2_PRINCIPAL_IDS.name);
    names.push(ua_store::ledger_anchor::SCHEMA.name);
    names.push(ua_store::dispatch_halt::DISPATCH_HALT_PART.name);
    names.push(ua_tools::families::tasks::QUEUE_ORDER.name);
    names.push(ua_tools::families::memory::FEEDBACK_SCHEMA.name);
    names.push(ua_tools::families::memory::FEEDBACK_TENANT_PART.name);
    names.push(ua_tools::approvals::LEGACY_REQUESTER_SCHEMA.name);
    names.push(ua_tools::approvals::NOTICE_SCHEMA.name);
    names.push(ua_tools::families::messaging::MAILBOX_ADDRESS_SCHEMA.name);
    names.push(ua_tools::families::node_queue::REQUESTER_SCHEMA.name);
    names.push(ua_tools::families::governance::PRINCIPAL_IDS_SCHEMA.name);
    names.push(ua_tools::families::memory::EPISODES_PART.name);
    names.push(ua_tools::families::memory::LINKS_PART.name);
    names.push(ua_tools::families::memory::LINKS_TENANT_PART.name);
    names.push(ua_tools::families::workspace::outputs::SCHEMA.name);
    names.push(ua_tools::families::workspace::outputs::TENANT_PART.name);
    names.push(ua_tools::families::cost::SCHEMA.name);
    names.push(ua_tools::families::cost::TENANT_PART.name);
    names.push(ua_store::dispatch_halt::DISPATCH_RUN_HALT_PART.name);
    names.push(ua_store::dispatch_halt::DISPATCH_RUN_HALT_TENANT_PART.name);
    names.push(ua_org::ORG_APPROVAL_ROLES_PART.name);
    names.push(ua_org::ORG_KG_EXTRACTION_PART.name);
    names.push(ua_tools::families::memory::ENTITY_INDEX_PART.name);
    names.push(ua_tools::families::memory::TIER_PART.name);
    names.push(ua_store::kg::KNOWLEDGE_COLUMNS.name);
    names.push(ua_store::kg::ONTOLOGY_SCHEMA.name);
    names.push(ua_store::kg::ONTOLOGY_TENANT_PART.name);
    names.push(ua_store::kg::ALIASES_SCHEMA.name);
    names.push(ua_store::kg::ALIASES_TENANT_PART.name);
    names.push(ua_store::kg::FACTS_SCHEMA.name);
    names.push(ua_store::kg::FACTS_TENANT_PART.name);
    names.push(ua_store::kg::MERGES_SCHEMA.name);
    names.push(ua_store::kg::MERGES_TENANT_PART.name);
    names.push(ua_store::kg::INGEST_SCHEMA.name);
    names.push(ua_store::kg::INGEST_TENANT_PART.name);
    names.push(ua_tools::families::code::V2_SCHEMA.name);
    names.push(ua_tools::families::code::V2_TENANT_PART.name);
    names.push(ua_tools::families::code::V2_QUALIFIED.name);
    names.push(ua_tools::families::board::SCHEMA.name);
    names.push(ua_tools::families::board::TENANT_PART.name);
    names.push(ua_store::sessions::LINEAGE_SCHEMA.name);
    names.push(ua_store::handoff_bindings::SCHEMA.name);
    names.push(ua_store::handoff_bindings::TENANT_PART.name);
    names.push(ua_store::handoff_bindings::MERGE_EVIDENCE_SCHEMA.name);
    names.push(ua_org::schema::ORG_STEERING_PART.name);
    names.push(ua_store::steering::SCHEMA.name);
    names.push(ua_store::steering::TENANT_PART.name);
    names.push(ua_store::workflows::V4_SCHEMA.name);
    names.push(ua_store::workflows::V4_TENANT_PART.name);
    names.push(ua_store::computation::SCHEMA.name);
    names.push(ua_store::computation::TENANT_PART.name);
    names.push(ua_org::schema::ORG_STEERING_HALT_PART.name);
    names.push(ua_store::steering::DISPATCH_OUTPUT_ACTIVITY_SCHEMA.name);
    names.push(ua_store::steering::ACTIONS_SCHEMA.name);
    names.push(ua_store::steering::ACTIONS_TENANT_PART.name);
    names.push(ua_org::schema::ORG_APPROVAL_REUSABLE_PASSES_PART.name);
    names.push(ua_store::approvals::REUSABLE_PASSES_SCHEMA.name);
    names.push(ua_store::approvals::REUSABLE_PASSES_TENANT_PART.name);
    names.push(ua_store::metrics_store::METRICS_SCHEMA.name);
    names.push(ua_store::metrics_store::METRICS_TENANT_PART.name);
    names.push(ua_store::approvals::CALLER_PROVENANCE_SCHEMA.name);
    names.push(ua_store::handoff_bindings::MESSAGE_INDEX_SCHEMA.name);
    names.push(ua_store::profiles::SCHEMA.name);
    names.push(ua_store::profiles::TENANT_PART.name);
    names.push(ua_tools::families::tasks::DEPENDS_ON_GRAPH_ALL_ORGS_PART.name);
    names.push(ua_tools::families::tasks::SERVES_GOAL_GRAPH_ALL_ORGS.name);
    names.push(ua_tools::families::code::V3_SCHEMA.name);
    names.push(ua_tools::families::code::V3_TENANT_PART.name);
    names.push(ua_store::approvals::RESOLVER_INDEX_SCHEMA.name);
    names.push(ua_store::kg::CODE_SYMBOLS.name);
    names.push(ua_tools::families::code::V4_SCHEMA.name);
    names.push(ua_tools::families::code::V4_TENANT_PART.name);
    names.push(ua_tools::families::tokens::OAUTH_GRANT_LAST_USED_PART.name);
    names.push(ua_tools::families::code::V5_SCHEMA.name);
    names.push(ua_tools::families::code::V5_TENANT_PART.name);
    names.push(ua_store::approvals::RESOLVER_WINDOW_INDEX_SCHEMA.name);
    names.push(ua_store::principal_rebuild::AGENTS_REBUILD_PART.name);
    names.push(ua_tools::families::code::V6_SCHEMA.name);
    names.push(ua_tools::families::code::V6_TENANT_PART.name);
    names.push(ua_store::mcp_handles::SCHEMA.name);
    names.push(ua_store::mcp_handles::TENANT_PART.name);
    names.push(ua_store::node_rebuild::NODES_REBUILD_PART.name);
    names.push(ua_store::agent_sessions::DOING_SCHEMA.name);
    names.push(ua_store::questions::SCHEMA.name);
    names.push(ua_store::questions::TENANT_PART.name);
    names.push(ua_store::mcp_tasks::SCHEMA.name);
    names.push(ua_store::mcp_tasks::TENANT_PART.name);
    names.push(ua_tools::policy_binding::SCHEMA.name);
    names.push(ua_store::attempt_binding::SCHEMA.name);
    names.push(ua_store::org::APPROVER_PROFILE_PART.name);
    names.push(ua_store::approvals::OAUTH_GRANT_BINDING_SCHEMA.name);
    names.push(ua_tools::families::code::V7_SCHEMA.name);
    names.push(ua_store::task_review::TASK_REVIEW_PART.name);
    names.push(ua_tools::families::governance::PROPOSAL_PLANNED_RUN_PART.name);
    names.push(ua_store::plan_starts::SCHEMA.name);
    names.push(ua_store::plan_starts::TENANT_PART.name);
    names
}
