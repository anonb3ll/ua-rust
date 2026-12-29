//! `read_only` is security metadata (slice M2c): the membership gate lets an
//! auditor, and an owner of a suspended organization, run a tool only when it
//! is declared `read_only` (`ua_org::authz::membership_gate`). Nothing checks
//! the declaration at run time, so a write-capable tool wrongly declared
//! `read_only` would let an auditor write. These tests make every such
//! declaration a reviewed change:
//!
//! 1. the set of `read_only` tools is pinned below, so adding or dropping one
//!    fails here until the list is updated in the same change;
//! 2. a `read_only` tool's name holds no write verb, except the listed tools,
//!    each with its reason;
//! 3. a `read_only` tool takes no `action` argument (a manager tool routes
//!    actions, and one write action would be open to an auditor), except the
//!    listed tools, each with its reason.
//!
//! Limit: this checks declarations and names, not handlers. A handler that
//! writes behind a read-only name passes; reviewing the handler when a tool
//! joins the list is what the pin forces.

use std::collections::BTreeSet;

use ua_tools::builtin_registry;
use ua_tools::families::deferred::DEFERRED;

/// Every tool declared `read_only`. Before adding one, confirm its handler
/// writes nothing (or declares `side_effects` for the calls that do): an
/// auditor may call it.
const READ_ONLY: &[&str] = &[
    "agent_activity",
    "agent_list",
    "agent_token_list",
    "approval_pending",
    "autonomous_cycle_get",
    "autonomous_cycle_list",
    "board_grep",
    "board_read",
    "board_unfold",
    "budget_status",
    "capability_catalog",
    "check_agent_capability",
    "check_anomalies",
    "compare_migration_manifests",
    "compliance_pack_report",
    "computation_get",
    "computation_list",
    "context_pack",
    "cost_rollup",
    "crew_view",
    "dash_list",
    "dash_search",
    "dash_view",
    "delegate_list",
    "delegation_spec_build",
    "delegation_spec_check",
    "delegation_spec_template",
    "deliverable_get",
    "deliverable_list",
    "deliverable_verify",
    "dependency_list",
    "detect_dev_servers",
    "dispatch_delivery_receipt",
    "dispatch_delivery_receipts_list",
    "event_log_query",
    "event_log_verify",
    "evidence_bundle_export",
    "evidence_report",
    "format_render",
    "fs_call_graph",
    "fs_change_impact",
    "fs_contracts",
    "fs_index_status",
    "fs_list",
    "fs_list_symbols",
    "fs_query_ast",
    "fs_read",
    "fs_reference_candidates",
    // Reads the code index; it no longer builds one (task #3285).
    "fs_repo_map",
    "fs_search",
    "fs_search_symbols",
    "fs_symbol_history",
    "git_diff_staged",
    "github_credential_status",
    "git_worktree_list",
    "graph_canvas_history",
    "graph_canvas_read",
    "graph_expand",
    "graph_neighbors",
    "graph_node_get",
    "graph_shortest_path",
    "graph_traverse",
    "handoff_list",
    "handoff_receipt",
    "harness_config_status",
    "horizon2_connector_authorize",
    "horizon2_package_list",
    "horizon2_package_register",
    "horizon2_server_list",
    "horizon2_server_register",
    "horizon2_server_revoke",
    "injection_triage",
    "kg_entity_get",
    "kg_entity_timeline",
    "kg_export",
    "kg_facts",
    "kg_ontology_get",
    "kg_path",
    "kg_review_queue",
    "kg_search",
    "langgraph_checkpoints",
    "lineage",
    "managed_secret_list",
    "mcp_health_telemetry",
    "mcp_server_list",
    "memory_conflicts",
    "memory_get",
    "memory_list",
    "memory_prune_candidates",
    "memory_search",
    "message_list",
    "metric_list",
    "metric_query",
    "metrics_snapshot",
    "node_items",
    "node_list",
    "notify_delivery_status",
    "observability_manage",
    "obsidian_active_note",
    "obsidian_search",
    "obsidian_status",
    "org_member_list",
    "org_registry_read",
    "perf_summary",
    "plan_get",
    "plan_list",
    "plan_resume",
    "platform_manifest",
    "platform_object_get",
    "policy_authorization_list",
    "profile_definition_get",
    "profile_definition_list",
    "profile_status",
    "provider_account_list",
    "provider_quota_status",
    "read_image",
    "recall_maintenance",
    "routine_list",
    "run_cmd_check",
    "run_get",
    "run_list",
    "session_packet",
    "skill_review",
    "slack_parse_command",
    "system_doctor",
    "task_list",
    "tool_output_read",
    "vault_archive_plan",
    "vault_briefing_digest",
    "vault_links",
    "vault_list",
    "vault_query",
    "vault_read",
    "vault_search",
    "web_fetch",
    "web_search",
    "workflow_list",
];

/// Name tokens that say a tool changes state.
const WRITE_VERBS: &[&str] = &[
    "add",
    "append",
    "approve",
    "archive",
    "assign",
    "authorize",
    "cancel",
    "claim",
    "clear",
    "create",
    "delete",
    "deny",
    "edit",
    "enroll",
    "grant",
    "halt",
    "import",
    "issue",
    "kill",
    "mark",
    "merge",
    "move",
    "post",
    "promote",
    "prune",
    "publish",
    "put",
    "record",
    "register",
    "reject",
    "release",
    "remove",
    "rename",
    "reset",
    "resolve",
    "restore",
    "revoke",
    "rotate",
    "save",
    "send",
    "set",
    "start",
    "stop",
    "submit",
    "suspend",
    "sync",
    "update",
    "upsert",
    "write",
];

/// `read_only` tools whose names hold a write verb, and why each is still
/// read-only. Deferred tools (`families::deferred`) are exempt by
/// construction: they have no handler and refuse every call.
const VERB_EXCEPTIONS: &[(&str, &str)] = &[
    ("memory_prune_candidates", "lists candidates for a human to prune; deletes nothing"),
    ("vault_archive_plan", "plans which captures could be filed; moves nothing"),
];

/// `read_only` tools that take an `action` argument, and why every action
/// they route is a read.
const ACTION_EXCEPTIONS: &[(&str, &str)] = &[(
    "observability_manage",
    "its ported actions are reads; the Python hub's write actions (anomalies_notify, heartbeat, eval_record) \
     are routes::NOT_PORTED and refused",
)];

/// Whether `name` is registered only with a Cargo feature this build lacks
/// (`ua_tools::BUILD_FEATURES`; CI also runs `--no-default-features`). Such a
/// pinned tool is absent here and declared in the builds that have it, where
/// the pin still checks it.
fn gated_off(name: &str) -> bool {
    ua_tools::BUILD_FEATURES.iter().any(|f| !f.enabled && f.tools.contains(&name))
}

fn read_only_tools() -> BTreeSet<&'static str> {
    builtin_registry().all().filter(|d| d.read_only).map(|d| d.name).collect()
}

#[test]
fn the_read_only_tools_are_pinned() {
    let actual = read_only_tools();
    let pinned: BTreeSet<&str> = READ_ONLY.iter().copied().collect();
    assert_eq!(pinned.len(), READ_ONLY.len(), "READ_ONLY lists a tool twice");
    let added: Vec<_> = actual.difference(&pinned).collect();
    let dropped: Vec<_> = pinned.difference(&actual).copied().filter(|n| !gated_off(n)).collect();
    assert!(
        added.is_empty() && dropped.is_empty(),
        "read_only declarations changed: newly read_only {added:?}, no longer read_only (or gone) {dropped:?}. \
         An auditor may call any read_only tool: confirm a new one writes nothing, then update READ_ONLY"
    );
}

#[test]
fn no_read_only_tool_is_named_for_a_write() {
    let deferred: BTreeSet<&str> = DEFERRED.iter().map(|d| d.tool).collect();
    let excepted: BTreeSet<&str> = VERB_EXCEPTIONS.iter().map(|(t, _)| *t).collect();
    let mut found = Vec::new();
    for name in read_only_tools() {
        if deferred.contains(name) || excepted.contains(name) {
            continue;
        }
        let verbs: Vec<&str> = name.split('_').filter(|t| WRITE_VERBS.contains(t)).collect();
        if !verbs.is_empty() {
            found.push(format!("{name} ({})", verbs.join(", ")));
        }
    }
    assert!(found.is_empty(), "read_only tools named for a write: {found:?}");
    // An exception that no longer applies is removed, not kept.
    let all = read_only_tools();
    for (t, _) in VERB_EXCEPTIONS {
        assert!(all.contains(t), "VERB_EXCEPTIONS names {t}, which is not read_only");
        assert!(
            t.split('_').any(|w| WRITE_VERBS.contains(&w)),
            "VERB_EXCEPTIONS names {t}, which needs none"
        );
    }
}

#[test]
fn no_read_only_tool_routes_actions() {
    let excepted: BTreeSet<&str> = ACTION_EXCEPTIONS.iter().map(|(t, _)| *t).collect();
    let reg = builtin_registry();
    let mut found = Vec::new();
    for d in reg.all().filter(|d| d.read_only) {
        let routes = d.input_schema.pointer("/properties/action").is_some();
        if routes && !excepted.contains(d.name) {
            found.push(d.name);
        }
        if !routes && excepted.contains(d.name) {
            panic!("ACTION_EXCEPTIONS names {}, which takes no action argument", d.name);
        }
    }
    assert!(found.is_empty(), "read_only tools that route actions: {found:?}");
}

#[test]
fn a_deferred_tool_refuses_every_call() {
    // The verb exemption rests on this: a deferred tool has no handler.
    let reg = builtin_registry();
    for d in DEFERRED {
        let def = reg.get(d.tool).unwrap_or_else(|| panic!("deferred tool {} is not registered", d.tool));
        assert!(def.pre_gate.is_some(), "deferred tool {} has no refusing pre_gate", d.tool);
    }
}
