//! Until memberships exist, every caller and every ledger event is in the
//! default organization (`docs/organization.md`). The type system makes every
//! `Caller` literal and every `EventInput` name an organization; this test
//! keeps the value honest in the non-test code of **every workspace crate**
//! (it walks `crates/*/src`, so it sees all of them from here, and it reads
//! only source, so it runs the same under `--no-default-features`):
//!
//! - `EventInput::new`'s first argument, and `org_id` in an `EventInput { .. }`
//!   literal, must be either `DEFAULT_ORG` (only in the exact-count allowlists
//!   [`GLOBAL_DEFAULT_EVENT_FILES`] and [`LEGACY_DEFAULT_EVENT_FILES`]) or an
//!   explicit row-org expression pinned in [`EVENT_ORG_ALLOWED`]. An event
//!   carries the organization of the row it is about, never `caller.org_id` or
//!   an arbitrary expression. Every non-method `emit(` / `org_emit(` call is
//!   counted in the same two-way ratchet, and aliasing `EventInput`, `emit`, or
//!   `org_emit` with `as` outside tests is forbidden;
//! - `org_id` in a `Caller { .. }` literal must be `DEFAULT_ORG`; the
//!   shorthand `Caller { org_id, .. }` fails too. The one exception is the
//!   HTTP resolver ([`RESOLVER_ALLOWED`]): `caller_for` builds a caller in
//!   the organization its credential resolved to (`AuthIdentity::org_id`,
//!   a managed token's or a session credential's, which must be its
//!   agent's), and nowhere else does;
//! - nothing assigns `.org_id = ...` except from `DEFAULT_ORG`;
//! - `Caller::system_for` and `Caller::system_job` are called nowhere except
//!   the [`SYSTEM_FOR_ALLOWED`] sites: callerless per-organization work (a
//!   webhook delivery verified by an organization's own secret, a poll with
//!   its own token, a steering nudge) acts as a hub job in that
//!   organization, and nothing else does;
//! - `github_caller_for(` (that site's wrapper, a caller for any
//!   organization) is called only inside `families/github/`.
//!
//! Test code is excluded by removing each `#[cfg(test)]` item (a `mod`
//! block found by brace matching, or the single item that follows), wherever
//! it sits in the file. Comments, strings, raw strings and character literals
//! are blanked before matching, so braces and code-like text inside them do
//! not count.
//!
//! The resolver is the one other source of an organization: since the
//! agents family converted, a managed token or a session credential carries
//! its agent's organization, and `caller_for` builds its caller there. When
//! memberships land, the resolver's other credentials join it.

use crate::support;

use std::path::PathBuf;

use support::{close_brace, find_all, line_of, sources, without_tests};

/// The expression starting at `from` up to the next top-level `,` or the end.
fn expr_at(m: &str, from: usize, end: usize) -> &str {
    let mut depth = 0i32;
    for (i, c) in m[from..end].char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => return m[from..from + i].trim(),
            _ => {}
        }
    }
    m[from..end].trim()
}

/// `DEFAULT_ORG`, optionally path-qualified and converted to a `String`.
fn is_default_org(expr: &str) -> bool {
    let joined: String = expr.split_whitespace().collect();
    let mut e = joined.as_str();
    for suffix in [".into()", ".to_string()", ".to_owned()"] {
        if let Some(rest) = e.strip_suffix(suffix) {
            e = rest;
            break;
        }
    }
    let Some(path) = e.strip_suffix("DEFAULT_ORG") else { return false };
    path.is_empty()
        || path.strip_suffix("::").is_some_and(|p| {
            p.split("::").all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_alphanumeric() || c == '_'))
        })
}

/// The value of field `org_id` in a struct literal body, `Some("org_id")`
/// for the shorthand, `None` when absent.
fn org_field(body: &str) -> Option<&str> {
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in body.char_indices().chain([(body.len(), ',')]) {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                let field = body[start..i].trim();
                if let Some(v) = field.strip_prefix("org_id") {
                    let v = v.trim_start();
                    if v.is_empty() {
                        return Some("org_id");
                    }
                    if let Some(v) = v.strip_prefix(':') {
                        return Some(v.trim());
                    }
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    None
}

/// The only places `Caller::system_for` or `Caller::system_job` may be called
/// outside tests, as (path suffix, calls allowed there): the GitHub family's
/// `github_caller_for`, and the steering reactor's `reactor_caller`, each a
/// narrow-grant hub identity acting strictly for its own organization.
const SYSTEM_FOR_ALLOWED: &[(&str, usize)] =
    &[("ua-tools/src/families/github/mod.rs", 1), ("ua-tools/src/families/steering.rs", 1)];

/// The only places a `Caller { .. }` literal may set `org_id` from anything
/// but `DEFAULT_ORG`, as (path suffix, literals allowed there): the HTTP
/// resolver's `caller_for`, whose two literals take the organization the
/// credential resolved to, `id.org_id`.
const RESOLVER_ALLOWED: &[(&str, usize)] = &[("ua-server/src/auth.rs", 2)];

/// The places `EventInput::new` names the affected row's organization rather
/// than `DEFAULT_ORG`, as `(path suffix, exact org expression, calls allowed)`.
/// Every converted tenant family joins this list with its exact row-org
/// expression so a site can never accidentally pass `caller.org_id` instead of
/// the affected row's organization.
const EVENT_ORG_ALLOWED: &[(&str, &str, usize)] = &[
    ("ua-memory/src/scope.rs", "org", 1),
    // Contradiction workbench resolve (task #3055): the resolved pair's org.
    ("ua-memory/src/workbench.rs", "&org", 1),
    // Knowledge tier promotion/demotion (task #3118): the note's org.
    ("ua-memory/src/tier.rs", "&org", 1),
    // `workspace::record` and `export::deliver` (task #3101): workspace and
    // file-export events land on the caller's organization ledger.
    ("ua-tools/src/families/workspace/mod.rs", "org", 1),
    ("ua-tools/src/families/export.rs", "org", 1),
    ("ua-tools/src/families/vault/ingest.rs", "m.org", 1),
    ("ua-tools/src/families/node_queue/mod.rs", "org", 1),
    ("ua-tools/src/families/managed_secrets.rs", "org", 2),
    ("ua-tools/src/families/managed_secrets.rs", "&org", 2),
    ("ua-tools/src/families/github/credentials.rs", "&org", 2),
    ("ua-tools/src/families/harness_config/mod.rs", "org", 1),
    ("ua-tools/src/families/plans.rs", "org", 1),
    ("ua-tools/src/families/routines.rs", "&org", 5),
    ("ua-tools/src/families/dispatch/halt.rs", "org", 1),
    ("ua-tools/src/families/tasks/mod.rs", "org", 1),
    // `record_decision_routed` (task #3100): a gateway denial is written to
    // the denied caller's own organization, never the default organization.
    ("ua-tools/src/registry.rs", "&org_id", 1),
    // `agents::{emit_ulid, lifecycle_record}` (task #3431 Part B): agents-family
    // events and lifecycle observations land on the affected row's own org ledger.
    ("ua-tools/src/families/agents.rs", "org", 1),
    ("ua-tools/src/families/agents.rs", "&org", 1),
    // `ua_store::board::insert_with_event` (task #3192): `agent.board.posted`
    // carries the organization of the `board_entries` row it pairs with.
    ("ua-store/src/board.rs", "org", 1),
    // `ua_graph::code_links` (task #3286): the `agent.code.changes_*` events
    // carry the organization of the task and of the links they pair with.
    ("ua-graph/src/code_links.rs", "org", 5),
    // `code::record` (task #3354): `agent.code.indexed`, `agent.code.view_dropped`
    // and the refused-pass event carry the organization of the view's rows.
    ("ua-tools/src/families/code/mod.rs", "org", 1),
    // `ua_store::approvals` (task #3185 Slice 1): `agent.approval.pass_granted`,
    // `agent.approval.consumed`, and `agent.approval.pass_revoked` land on the
    // approval pass's own organization ledger.
    ("ua-store/src/approvals.rs", "org_id", 3),
    // `ua_store::steering::record_nudge` (task #3195): `agent.steering.nudge`
    // carries the organization of the `steering_nudges` row it pairs with.
    ("ua-store/src/steering.rs", "org_id", 1),
    // `ua_store::workflows::append_workflow_event` (task #3224): workflow run,
    // step, finish, and reconciliation events carry the run's organization.
    ("ua-store/src/workflows.rs", "org_id", 1),
    // `ua_store::mcp_tasks::transition_cancelled_with_event` (task #3412):
    // `mcp.task.cancelled` carries the cancelled MCP task row's organization.
    ("ua-store/src/mcp_tasks.rs", "&row.org_id", 1),
    // `ua_store::computation::append_computation_event` (task #3158 Slice 1):
    // attested computation receipt and verdict events carry the receipt's organization.
    ("ua-store/src/computation.rs", "org_id", 1),
    // `ua_store::metrics_store::{publish_draft, retire_published}` (task #3123 Slice 3):
    // `agent.computation.definition_published` and `agent.computation.definition_retired`
    // carry the definition's organization.
    ("ua-store/src/metrics_store.rs", "org_id", 2),
    // `ua_store::profiles::append_revision_event` (task #2743 Slice 2):
    // `agent.profile.revision` carries the profile's organization.
    ("ua-store/src/profiles.rs", "org_id", 1),
    // `ua_store::sessions::append_rotated_event` (task #3194): `agent.session.rotated`
    // carries the affected session's organization.
    ("ua-store/src/sessions.rs", "org", 1),
    // `ua_store::agent_sessions::set_status` (task #3405): `agent.session.status`
    // carries the organization of the session it changed.
    ("ua-store/src/agent_sessions.rs", "org", 1),
    // `ua_store::questions::record` (task #3406): `agent.question.*` events
    // carry the organization of the question.
    ("ua-store/src/questions.rs", "org", 1),
    // `ua_store::plan_starts::append_event` (task #3491): plan start events
    // carry the organization of the start.
    ("ua-store/src/plan_starts.rs", "org", 1),
    // `ua_store::handoff_bindings` (tasks #3103, #3221): binding, receipt
    // grant, and forge-merge events carry the organization of the row they
    // describe.
    ("ua-store/src/handoff_bindings.rs", "org", 2),
    // `ua_cost::record` (task #3077): `agent.cost.recorded` carries the
    // organization of the `cost_events` row it pairs with.
    ("ua-cost/src/record.rs", "org", 1),
    // `ua_cost::budget` (tasks #3078, #3079): `agent.budget.warning`,
    // `agent.budget.blocked`, `agent.budget.run_stop`,
    // `agent.budget.override_granted` and `agent.budget.override_revoked`
    // carry the organization of the budget evaluation / override row.
    ("ua-cost/src/budget.rs", "org", 5),
    // `ua_store::people::record` (slice M3): the caller passes the affected
    // row's organization (the membership's, the created organization's, or
    // the default organization for the hub-global `users` row).
    ("ua-store/src/people.rs", "org_id", 1),
    // `ua_org::members::recover_org_approvers` (task #3458): the target
    // organization's `agent.org.settings` event (originator `system`) lands on
    // the recovered organization's own ledger.
    ("ua-org/src/members.rs", "&org", 1),
    // `ua-store::sync_guard::enforce_in_tx` (task #3119): override event lands
    // on the replaced source's organization ledger.
    ("ua-store/src/sync_guard.rs", "org", 1),
    // `ua_store::kg::record_kg_event` (task #3145): knowledge-graph fact
    // events land on the affected organization's ledger partition.
    ("ua-store/src/kg.rs", "org_id", 1),
    // `approvals.rs` (task #3106): approval events (`requested`, `consumed`,
    // `resolved`, `refused`) are written to the approval row's organization,
    // and so are those of a plan start's approval (task #3491).
    ("ua-tools/src/approvals.rs", "org", 6),
    ("ua-tools/src/approvals.rs", "&row.org_id", 1),
    // `ua-deliverables` (task #3107): deliverable lifecycle events (`created`,
    // `revised`, `release_*`, `tampered`) are written to the deliverable's
    // organization.
    ("ua-deliverables/src/files.rs", "org", 4),
    ("ua-deliverables/src/lib.rs", "org", 2),
    // `messaging.rs` (task #3153): `agent.message.*` and `agent.mailbox.*`
    // events are written to the organization's own ledger partition.
    ("ua-tools/src/families/messaging.rs", "org", 2),
    // `github/authz.rs` and `continuity/workflow.rs` (task #3155):
    // `agent.github.policy_authorization.*` and `agent.task.workflow` events
    // are written to the organization's own ledger partition.
    ("ua-tools/src/families/github/authz.rs", "&org", 2),
    ("ua-tools/src/families/github/authz.rs", "org", 2),
    ("ua-tools/src/families/continuity/workflow.rs", "org", 1),
    ("ua-tools/src/families/continuity/workflow.rs", "&org", 4),
    // `evidence.rs` (`evidence_append`, task #3155): client `sdk.*` events
    // land on the caller's organization ledger.
    ("ua-tools/src/families/evidence.rs", "&org", 1),
    // `ua_store::org::OrgWrite::record` (task #3015): registry and settings
    // audit events are written to the affected organization's ledger.
    ("ua-store/src/org.rs", "org_id", 1),
    // Control Center sign-in, failed sign-in, passkey registration, and logout
    // events (task #2965): attributed to the affected session/membership org.
    ("ua-server/src/login.rs", "&m.org_id", 1),
    ("ua-server/src/login.rs", "org_id", 1),
    ("ua-server/src/login.rs", "&now.org_id", 1),
    ("ua-server/src/login.rs", "&sess.org_id", 1),
    // `tokens.rs` (`oauth_device_manage`, task #3353): `agent.oauth.sessions_revoked`
    // carries the organization of the revoked OAuth grant(s).
    ("ua-tools/src/families/tokens.rs", "&org", 1),
];

/// Hub-global files whose `EventInput::new(DEFAULT_ORG, ...)` sites represent
/// permanently hub-scoped state (login, OAuth, backup, evidence keys, ledger
/// markers, bootstrap, hub-only MCP/Slack/Vault/Workspace/provider
/// accounts, CLI tokens).
const GLOBAL_DEFAULT_EVENT_FILES: &[(&str, usize)] = &[
    ("ua-cli/src/main.rs", 2),
    ("ua-cli/src/ops/init.rs", 1),
    // Cross-org approver recovery audit event (`agent.governance.hub_recovery`,
    // #3458) is intentionally written to DEFAULT_ORG like `lifecycle.rs` & `nodes.rs`.
    ("ua-org/src/members.rs", 1),
    ("ua-server/src/login.rs", 3),
    ("ua-server/src/oauth/authorize.rs", 1),
    ("ua-server/src/oauth/register.rs", 2),
    ("ua-server/src/oauth/store.rs", 1),
    ("ua-server/src/oauth/token.rs", 3),
    ("ua-store/src/backup.rs", 1),
    ("ua-store/src/evidence.rs", 5),
    ("ua-store/src/ledger.rs", 1),
    ("ua-store/src/ledger_anchor.rs", 1),
    ("ua-store/src/people.rs", 1),
    ("ua-tools/src/config_revisions.rs", 1),
    // Policy files are hub-wide; `agent.policy.observed` records unregistered
    // live policy digests once at the hub level like `config_revisions.rs`.
    ("ua-tools/src/policy_binding.rs", 1),
    ("ua-tools/src/families/audit/mod.rs", 1),
    ("ua-tools/src/families/dispatch/halt.rs", 1),
    // Cross-org hub recovery audit events (`agent.governance.hub_recovery`,
    // retire + forget) are intentionally written to DEFAULT_ORG like `nodes.rs`.
    ("ua-tools/src/families/governance/lifecycle.rs", 2),
    ("ua-tools/src/families/mcp/gateway.rs", 1),
    ("ua-tools/src/families/mcp/mod.rs", 3),
    ("ua-tools/src/families/nodes.rs", 1),
    ("ua-tools/src/families/provider_accounts.rs", 1),
    ("ua-tools/src/families/slack.rs", 10),
    ("ua-tools/src/families/vault/mod.rs", 1),
];

/// Free-function and path-qualified emitter names that still hard-code
/// `DEFAULT_ORG` internally. Every non-method, non-definition call to these
/// (`emit(` or `org_emit(` whether bare after `use`, `use super::*`, or
/// path-qualified) counts against [`LEGACY_DEFAULT_EVENT_FILES`] in the same
/// exact two-way ratchet as `EventInput::new(DEFAULT_ORG, ...)` and
/// `EventInput { org_id: DEFAULT_ORG, .. }` literals.
///
/// Scope note: this scanner matches emitters by name (`EventInput`, `emit`,
/// `org_emit`). Public helpers with other names that write `DEFAULT_ORG`
/// events internally (e.g. `approvals::refused`, `ua_deliverables::create`,
/// `governance::bindings::project_repo_bind`) are out of scope at their call
/// sites and are instead pinned at their defining files in
/// [`LEGACY_DEFAULT_EVENT_FILES`].
///
/// Rename convention: when converting a file's `emit` or `org_emit` helper to
/// write the affected row's `org_id`, rename it (e.g. `emit_for_org` or
/// `append_event`) or inline `EventInput::new(row_org, ...)` so the converted
/// file leaves [`LEGACY_DEFAULT_EVENT_FILES`] cleanly without tripping this
/// name-based check.
const LEGACY_EMIT_CALLEES: &[&str] = &["emit(", "org_emit("];

/// Aliasing `EventInput`, `emit`, or `org_emit` outside tests could hide a
/// `DEFAULT_ORG` ledger write from the scanner; forbid it.
const FORBIDDEN_ALIASES: &[&str] = &["EventInput as ", "emit as ", "org_emit as "];

/// Ranges `(start, end)` of `use ...;` statements (single- or multi-line) in
/// masked source `m`.
fn use_stmt_ranges(m: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(rel) = m[pos..].find("use ") {
        let at = pos + rel;
        let word_start = m[..at].chars().next_back().is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if word_start && let Some(semi) = m[at..].find(';') {
            out.push((at, at + semi + 1));
            pos = at + semi + 1;
        } else {
            pos = at + 4;
        }
    }
    out
}

fn in_ranges(ranges: &[(usize, usize)], at: usize) -> bool {
    ranges.iter().any(|&(s, e)| at >= s && at < e)
}

/// Detect indirect references to `EventInput`, `EventInput::new`, `emit`, or
/// `org_emit` that could bypass call-site counting outside `use` statements
/// and `fn` definitions:
/// - type aliases ending in `= ...EventInput;`
/// - UFCS `<...EventInput>::`
/// - function-value references `EventInput::new` not followed by `(`
/// - bare or path-qualified `emit` / `org_emit` not followed by `(` or `!`
fn find_indirections(m: &str) -> Vec<(usize, &'static str)> {
    let uses = use_stmt_ranges(m);
    let mut out = Vec::new();

    // 1. Type alias `= EventInput;` or `= foo::EventInput;`
    for (at, _) in m.match_indices("EventInput;") {
        let before = m[..at].trim_end_matches(|c: char| c.is_alphanumeric() || c == '_' || c == ':');
        if before.trim_end().ends_with('=') && !in_ranges(&uses, at) {
            out.push((at, "= EventInput;"));
        }
    }

    // 2. UFCS `<EventInput>::` or `<foo::EventInput>::`
    for (at, _) in m.match_indices("EventInput>::") {
        let before = m[..at].trim_end_matches(|c: char| c.is_alphanumeric() || c == '_' || c == ':');
        if before.trim_end().ends_with('<') && !in_ranges(&uses, at) {
            out.push((at, "<EventInput>::"));
        }
    }

    // 3. `EventInput::new` not followed by `(` (e.g. `let mk = EventInput::new;`)
    for (at, _) in m.match_indices("EventInput::new") {
        let after = &m[at + "EventInput::new".len()..];
        let next = after.chars().next();
        if next.is_none_or(|c| c != '(' && !c.is_alphanumeric() && c != '_') && !in_ranges(&uses, at) {
            out.push((at, "EventInput::new"));
        }
    }

    // 4. `emit` / `org_emit` used as a value (not followed by `(` or `!`, not a
    //    method `.emit`, not `fn emit`, and outside `use ...;`).
    for sym in ["emit", "org_emit"] {
        for (at, _) in m.match_indices(sym) {
            if in_ranges(&uses, at) {
                continue;
            }
            if let Some(prev) = m[..at].chars().next_back()
                && (prev == '.' || prev.is_alphanumeric() || prev == '_')
            {
                continue;
            }
            let after = &m[at + sym.len()..];
            if let Some(next) = after.chars().next()
                && (next == '(' || next == '!' || next.is_alphanumeric() || next == '_')
            {
                continue;
            }
            let before = m[..at].trim_end();
            if before.strip_suffix("fn").is_some_and(|b| b.is_empty() || b.ends_with(char::is_whitespace)) {
                continue;
            }
            out.push((at, sym));
        }
    }

    out
}

/// Find every non-method, non-definition call to `callee` (e.g. `"emit("` or
/// `"org_emit("`) in `m`. Matches bare `emit(` and path-qualified
/// `foo::emit(`, skipping method calls (`.emit(`), identifiers ending in the
/// name (`can_emit(`), and definitions (`fn emit(`).
fn find_free_calls<'a>(m: &'a str, callee: &'a str) -> Vec<usize> {
    let mut out = Vec::new();
    for (at, _) in m.match_indices(callee) {
        if let Some(prev) = m[..at].chars().next_back()
            && (prev == '.' || prev.is_alphanumeric() || prev == '_')
        {
            continue;
        }
        let before = m[..at].trim_end();
        if before.strip_suffix("fn").is_some_and(|b| b.is_empty() || b.ends_with(char::is_whitespace)) {
            continue;
        }
        out.push(at);
    }
    out
}

/// Tenant-scoped files whose `DEFAULT_ORG` event sites (direct
/// `EventInput::new(DEFAULT_ORG, ...)`, `EventInput { org_id: DEFAULT_ORG, .. }`
/// struct literals, and non-method `emit(` / `org_emit(` calls) are still
/// pending migration to the affected row's organization (task #2954). This
/// list only shrinks: each family leaves it in the same PR that converts its
/// ledger writes to `EVENT_ORG_ALLOWED`, so no converted file can regress to
/// `DEFAULT_ORG` and no stale entry can linger.
const LEGACY_DEFAULT_EVENT_FILES: &[(&str, usize)] = &[
    ("ua-memory/src/lifecycle.rs", 4),
    ("ua-memory/src/note.rs", 1),
    ("ua-memory/src/save.rs", 3),
    ("ua-store/src/graph.rs", 1),
    ("ua-tools/src/families/agents.rs", 1),
    ("ua-tools/src/families/code/lint.rs", 1),
    ("ua-tools/src/families/continuity/conversation.rs", 1),
    ("ua-tools/src/families/continuity/handoff.rs", 7),
    ("ua-tools/src/families/continuity/merged.rs", 2),
    ("ua-tools/src/families/continuity/queue.rs", 4),
    ("ua-tools/src/families/dispatch/credential.rs", 3),
    ("ua-tools/src/families/dispatch/mod.rs", 1),
    ("ua-tools/src/families/evidence.rs", 1),
    ("ua-tools/src/families/export.rs", 1),
    ("ua-tools/src/families/github/mod.rs", 1),
    ("ua-tools/src/families/github/poll.rs", 1),
    ("ua-tools/src/families/github/webhook.rs", 2),
    ("ua-tools/src/families/governance/bindings.rs", 2),
    ("ua-tools/src/families/governance/claim_release.rs", 2),
    ("ua-tools/src/families/governance/holds.rs", 1),
    ("ua-tools/src/families/governance/lifecycle.rs", 1),
    ("ua-tools/src/families/governance/proposals.rs", 7),
    ("ua-tools/src/families/governance/worktrees.rs", 1),
    ("ua-tools/src/families/graph.rs", 2),
    ("ua-tools/src/families/node_queue/claim.rs", 1),
    ("ua-tools/src/families/node_queue/credentials.rs", 3),
    ("ua-tools/src/families/node_queue/mod.rs", 1),
    ("ua-tools/src/families/node_queue/relay.rs", 1),
    ("ua-tools/src/families/nodes.rs", 4),
    ("ua-tools/src/families/notify.rs", 4),
    ("ua-tools/src/families/relay/mod.rs", 10),
    ("ua-tools/src/families/sessions_lifecycle.rs", 1),
    ("ua-tools/src/families/skill_registry.rs", 6),
    ("ua-tools/src/families/skill_sources/mod.rs", 2),
    ("ua-tools/src/families/tasks/mod.rs", 1),
    ("ua-tools/src/families/tokens.rs", 2),
    ("ua-tools/src/families/wake.rs", 2),
    ("ua-tools/src/sessions.rs", 1),
];

/// The value the resolver's literals may set `org_id` to.
const RESOLVER_ORG: &str = "id.org_id.clone()";

/// The one directory whose code may call `github_caller_for`.
const GITHUB_CALLER_FOR_HOME: &str = "ua-tools/src/families/github/";

fn findings(files: &[(PathBuf, String)]) -> Vec<String> {
    findings_with_default_ratchet(files, false, false)
}

fn findings_with_default_ratchet(
    files: &[(PathBuf, String)],
    enforce_default_allowlist: bool,
    check_unvisited: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut visited_global: std::collections::BTreeSet<&'static str> = std::collections::BTreeSet::new();
    let mut visited_legacy: std::collections::BTreeSet<&'static str> = std::collections::BTreeSet::new();
    for (path, src) in files {
        let name = path.display();
        let m = without_tests(src);
        let unix_path = path.to_string_lossy().replace('\\', "/");
        let global_entry =
            GLOBAL_DEFAULT_EVENT_FILES.iter().find(|(suffix, _)| unix_path.ends_with(suffix)).copied();
        let legacy_entry =
            LEGACY_DEFAULT_EVENT_FILES.iter().find(|(suffix, _)| unix_path.ends_with(suffix)).copied();
        if let Some((suffix, _)) = global_entry {
            visited_global.insert(suffix);
        }
        if let Some((suffix, _)) = legacy_entry {
            visited_legacy.insert(suffix);
        }
        let allowed_cap = global_entry.map_or(0, |(_, g)| g) + legacy_entry.map_or(0, |(_, l)| l);
        let mut default_count = 0usize;
        let mut record_default = |at: usize, what: &str, out: &mut Vec<String>| {
            if !enforce_default_allowlist {
                return;
            }
            default_count += 1;
            if default_count > allowed_cap {
                out.push(format!(
                    "{name}:{}: {what} writes a DEFAULT_ORG event outside GLOBAL_DEFAULT_EVENT_FILES / \
                     LEGACY_DEFAULT_EVENT_FILES (allowed {allowed_cap}, saw {default_count}); tenant \
                     events must write the affected row's org_id",
                    line_of(&m, at)
                ));
            }
        };
        let mut resolver_left =
            RESOLVER_ALLOWED.iter().find(|(suffix, _)| unix_path.ends_with(suffix)).map_or(0, |(_, n)| *n);
        for ty in ["Caller", "EventInput"] {
            for at in find_all(&m, &format!("{ty} {{")) {
                let before = m[..at].trim_end_matches(|c: char| c.is_alphanumeric() || c == '_' || c == ':');
                let before = before.trim_end();
                if ["struct", "impl", "enum", "->", "for"].iter().any(|k| before.ends_with(k)) {
                    continue;
                }
                let open = at + ty.len() + 1;
                let body = &m[open + 1..close_brace(&m, open) - 1];
                if let Some(v) = org_field(body) {
                    if !is_default_org(v) {
                        if ty == "Caller" && resolver_left > 0 && v == RESOLVER_ORG {
                            resolver_left -= 1;
                            continue;
                        }
                        out.push(format!(
                            "{name}:{}: {ty} literal sets org_id to `{v}`, not DEFAULT_ORG",
                            line_of(&m, at)
                        ));
                    } else if ty == "EventInput" {
                        record_default(at, "EventInput literal", &mut out);
                    }
                }
            }
        }
        let mut event_allowed: Vec<(&str, usize)> = EVENT_ORG_ALLOWED
            .iter()
            .filter(|(suffix, _, _)| unix_path.ends_with(suffix))
            .map(|(_, expr, n)| (*expr, *n))
            .collect();
        for at in find_all(&m, "EventInput::new(") {
            let from = at + "EventInput::new(".len();
            let arg = expr_at(&m, from, m.len());
            if !is_default_org(arg) {
                if let Some((_, left)) =
                    event_allowed.iter_mut().find(|(expr, left)| *expr == arg && *left > 0)
                {
                    *left -= 1;
                    continue;
                }
                out.push(format!(
                    "{name}:{}: EventInput::new names organization `{arg}`, not DEFAULT_ORG (an event carries the \
                     organization of the affected row)",
                    line_of(&m, at)
                ));
            } else {
                record_default(at, "EventInput::new", &mut out);
            }
        }
        for alias in FORBIDDEN_ALIASES {
            for (at, _) in m.match_indices(alias) {
                if let Some(prev) = m[..at].chars().next_back()
                    && (prev.is_alphanumeric() || prev == '_')
                {
                    continue;
                }
                if enforce_default_allowlist {
                    out.push(format!(
                        "{name}:{}: aliasing `{}` outside tests bypasses org_guard",
                        line_of(&m, at),
                        alias.trim()
                    ));
                }
            }
        }
        if enforce_default_allowlist {
            for (at, what) in find_indirections(&m) {
                out.push(format!(
                    "{name}:{}: indirect reference `{what}` outside tests bypasses org_guard",
                    line_of(&m, at)
                ));
            }
        }
        for callee in LEGACY_EMIT_CALLEES {
            for at in find_free_calls(&m, callee) {
                record_default(at, callee.trim_end_matches('('), &mut out);
            }
        }
        if enforce_default_allowlist && default_count < allowed_cap {
            out.push(format!(
                "{name}: GLOBAL_DEFAULT_EVENT_FILES / LEGACY_DEFAULT_EVENT_FILES allows {allowed_cap} \
                 DEFAULT_ORG site(s) but only {default_count} remain; shrink or remove the entry"
            ));
        }
        for (at, _) in m.match_indices(".org_id =") {
            if m[at..].starts_with(".org_id ==") || m[at..].starts_with(".org_id =>") {
                continue;
            }
            let from = at + ".org_id =".len();
            let end = m[from..].find(';').map_or(m.len(), |n| from + n);
            let v = m[from..end].trim();
            if !is_default_org(v) {
                out.push(format!("{name}:{}: assigns org_id from `{v}`, not DEFAULT_ORG", line_of(&m, at)));
            }
        }
        let unix = path.to_string_lossy().replace('\\', "/");
        let mut allowed =
            SYSTEM_FOR_ALLOWED.iter().find(|(suffix, _)| unix.ends_with(suffix)).map_or(0, |(_, n)| *n);
        let defines = unix.ends_with("ua-core/src/identity.rs");
        for at in find_all(&m, "system_for(").chain(find_all(&m, "system_job(")) {
            let line_start = m[..at].rfind('\n').map_or(0, |n| n + 1);
            let line = m[line_start..].lines().next().unwrap_or("");
            if line.contains("fn system_for(") || line.contains("Self::system_for(DEFAULT_ORG)") {
                continue;
            }
            // `system_job` is `system_for` under a label; its calls count here.
            if defines && (line.contains("fn system_job(") || line.contains("..Self::system_for(org_id)")) {
                continue;
            }
            if allowed > 0 {
                allowed -= 1;
                continue;
            }
            out.push(format!(
                "{name}:{}: calls Caller::system_for or system_job outside SYSTEM_FOR_ALLOWED",
                line_of(&m, at)
            ));
        }
        if !unix.contains(GITHUB_CALLER_FOR_HOME) {
            for at in find_all(&m, "github_caller_for(") {
                // Its definition is not a call.
                if m[..at].trim_end().strip_suffix("fn").is_some_and(|b| b.ends_with(char::is_whitespace)) {
                    continue;
                }
                out.push(format!(
                    "{name}:{}: calls github_caller_for outside the GitHub family (a caller for any \
                     organization)",
                    line_of(&m, at)
                ));
            }
        }
    }
    if enforce_default_allowlist && check_unvisited {
        for &(suffix, cap) in GLOBAL_DEFAULT_EVENT_FILES {
            if cap == 0 || !visited_global.contains(suffix) {
                out.push(format!(
                    "GLOBAL_DEFAULT_EVENT_FILES entry {suffix:?} (cap {cap}) matches no file or has zero cap"
                ));
            }
        }
        for &(suffix, cap) in LEGACY_DEFAULT_EVENT_FILES {
            if cap == 0 || !visited_legacy.contains(suffix) {
                out.push(format!(
                    "LEGACY_DEFAULT_EVENT_FILES entry {suffix:?} (cap {cap}) matches no file or has zero cap"
                ));
            }
        }
    }
    out
}

fn one(src: &str) -> Vec<String> {
    findings(&[(PathBuf::from("demo.rs"), src.to_string())])
}

#[test]
fn non_test_callers_and_events_are_in_the_default_organization() {
    let files = sources();
    assert!(files.len() > 100, "found only {} source files", files.len());
    // A sanity floor for the scanner, not a quota. Families route their
    // events through an `emit` helper as often as they build an
    // `EventInput` in place, so both spellings count; an `fn emit(`
    // definition is not a call.
    let events: usize = files
        .iter()
        .map(|(_, s)| {
            let m = without_tests(s);
            let emits = find_all(&m, "emit(").count().saturating_sub(find_all(&m, "fn emit(").count());
            find_all(&m, "EventInput::new(").count() + emits
        })
        .sum();
    assert!(events > 100, "found only {events} EventInput::new and emit( calls outside tests");
    let found = findings_with_default_ratchet(&files, true, true);
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn the_guard_catches_a_caller_in_another_organization() {
    assert_eq!(one("fn f() { let c = Caller { label: x, org_id: \"org-b\".into(), kind: k }; }").len(), 1);
    // The shorthand form.
    let found = one("fn f(org_id: String) { let c = Caller { label: x, org_id, kind: k }; }");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("org_id to `org_id`"), "{found:?}");
    assert_eq!(one("fn f() { c.org_id = other; }").len(), 1);
    assert!(
        one("fn f(x: Option<&str>) { match x { Some(o) if o != c.org_id => { let _ = o; } _ => {} } }")
            .is_empty()
    );
    assert_eq!(one("fn f() { Caller::system_for(\"org-b\"); }").len(), 1);
    assert_eq!(one("fn f() { Caller::system_job(\"x\", \"org-b\"); }").len(), 1);
    // The GitHub family's one site is allowed, a second call there is not.
    let github = |src: &str| {
        findings(&[(PathBuf::from("crates/ua-tools/src/families/github/mod.rs"), src.to_string())])
    };
    assert!(github("fn f(o: &str) { Caller::system_for(o); }").is_empty());
    assert_eq!(github("fn f(o: &str) { Caller::system_for(o); Caller::system_for(o); }").len(), 1);
    assert!(github("fn f(o: &str) { Caller::system_job(\"x\", o); }").is_empty());
    assert_eq!(github("fn f(o: &str) { Caller::system_job(\"x\", o); Caller::system_for(o); }").len(), 1);
    // `github_caller_for` is callable inside the GitHub family only.
    let at = |path: &str, src: &str| findings(&[(PathBuf::from(path), src.to_string())]);
    let call = "fn f(o: &str) { let c = github_caller_for(o); }";
    assert!(at("crates/ua-tools/src/families/github/webhook.rs", call).is_empty());
    let found = at("crates/ua-tools/src/families/tasks/mod.rs", call);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("outside the GitHub family"), "{found:?}");
    assert_eq!(
        at("crates/ua-tools/src/ci.rs", "fn f() { super::github::github_caller_for(\"org-b\"); }").len(),
        1
    );
    // Its definition is not a call.
    assert!(
        at("crates/ua-tools/src/families/other.rs", "pub(crate) fn github_caller_for(o: &str) {}").is_empty()
    );
    assert!(
        one("fn f() -> Caller { Caller { label: x, org_id: ua_core::DEFAULT_ORG.into(), kind: k } }")
            .is_empty()
    );
    // The HTTP resolver's two literals take the credential's organization;
    // a third there, another value there, or the same literal elsewhere fails.
    let lit = "let c = Caller { label: x, org_id: id.org_id.clone(), kind: k };";
    let resolver = |n: usize| at("crates/ua-server/src/auth.rs", &format!("fn f() {{ {} }}", lit.repeat(n)));
    assert!(resolver(2).is_empty());
    assert_eq!(resolver(3).len(), 1);
    assert_eq!(at("crates/ua-server/src/auth.rs", "fn f() { Caller { org_id: other, kind: k }; }").len(), 1);
    assert_eq!(at("crates/ua-server/src/api.rs", &format!("fn f() {{ {lit} }}")).len(), 1);
}

#[test]
fn the_guard_catches_an_event_in_the_callers_organization() {
    for arg in ["caller.org_id", "ctx.caller.org_id.clone()", "&self.org_id", "\"org-b\"", "org"] {
        let found =
            one(&format!("fn f() {{ ledger::append(tx, EventInput::new({arg}, \"x.y\", json!({{}}))); }}"));
        assert_eq!(found.len(), 1, "{arg}: {found:?}");
        assert!(found[0].contains("affected row"), "{found:?}");
    }
    let found =
        one("fn f() { let e = EventInput { org_id: ctx.caller.org_id.clone(), channel: c, payload: p }; }");
    assert_eq!(found.len(), 1, "{found:?}");
    let found = one("fn f() { let e = EventInput { org_id, ..EventInput::new(DEFAULT_ORG, c, p) }; }");
    assert_eq!(found.len(), 1, "shorthand: {found:?}");
    for ok in ["ua_core::DEFAULT_ORG", "DEFAULT_ORG", "crate::DEFAULT_ORG", "ua_core::org::DEFAULT_ORG"] {
        assert!(one(&format!("fn f() {{ EventInput::new({ok}, \"x\", p); }}")).is_empty(), "{ok}");
    }
    assert!(
        one("fn f() { EventInput {\n org_id: ua_core::DEFAULT_ORG.into(),\n channel: c,\n }; }").is_empty()
    );
}

/// The vault ingest mark's one event may name `m.org`; a second such call
/// there, another value there, or the same call in any other file fails.
#[test]
fn the_vault_ingest_mark_is_the_one_event_in_the_callers_organization() {
    let at = |path: &str, src: &str| findings(&[(PathBuf::from(path), src.to_string())]);
    let call = "ledger::append(tx, EventInput::new(m.org, \"agent.vault.ingest_marked\", p));";
    let ingest =
        |src: String| at("crates/ua-tools/src/families/vault/ingest.rs", &format!("fn f() {{ {src} }}"));
    assert!(ingest(call.to_string()).is_empty());
    assert_eq!(ingest(call.repeat(2)).len(), 1, "a second call there");
    for other in ["ctx.caller.org_id.clone()", "&org", "\"org-b\""] {
        let found = ingest(call.replace("m.org", other));
        assert_eq!(found.len(), 1, "{other}: {found:?}");
        assert!(found[0].contains("affected row"), "{found:?}");
    }
    for path in ["crates/ua-tools/src/families/vault/mod.rs", "crates/ua-tools/src/families/slack/mod.rs"] {
        let found = at(path, &format!("fn f() {{ {call} }}"));
        assert_eq!(found.len(), 1, "{path}: {found:?}");
    }
}

#[test]
fn converted_and_unlisted_files_cannot_write_default_org_events() {
    let check_default = |path: &str, src: &str| {
        findings_with_default_ratchet(&[(PathBuf::from(path), src.to_string())], true, false)
    };
    // Converted families (managed_secrets, github/credentials) and brand-new files
    // must not regress to DEFAULT_ORG via EventInput::new, struct literal, qualified
    // or bare imported/super-glob emit/org_emit, or EventInput/emit aliasing.
    for path in [
        "crates/ua-tools/src/families/managed_secrets.rs",
        "crates/ua-tools/src/families/github/credentials.rs",
        "crates/ua-tools/src/families/plans.rs",
        "crates/ua-tools/src/families/cycles.rs",
        "crates/ua-tools/src/families/delegation.rs",
        "crates/ua-tools/src/families/brand_new_family.rs",
        "crates/ua-tools/src/families/tasks/new_sub.rs",
        "crates/ua-memory/src/new_mod.rs",
    ] {
        for (kind, snippet) in [
            ("EventInput::new", "fn f() { EventInput::new(ua_core::DEFAULT_ORG, \"x\", p); }"),
            (
                "EventInput literal",
                "fn f() { let _ = EventInput { org_id: ua_core::DEFAULT_ORG.into(), channel: c, payload: p }; }",
            ),
            ("agents::emit", "fn f() { crate::families::agents::emit(tx, org, c, p, by, None); }"),
            ("tasks::emit", "fn f() { crate::families::tasks::emit(tx, org, c, p, by); }"),
            ("plans::emit", "fn f() { crate::families::plans::emit(tx, caller, c, p); }"),
            ("node_queue::emit", "fn f() { super::node_queue::emit(tx, org, c, p, by, None); }"),
            ("bare imported emit", "use crate::families::tasks::emit; fn f() { emit(tx, org, c, p, by); }"),
            ("super::* emit", "use super::*; fn f() { emit(tx, org, c, p, by); }"),
            ("skill_registry::emit", "use super::skill_registry::emit; fn f() { emit(tx, c, p, by); }"),
            ("note::emit", "fn f() { crate::note::emit(tx, org, c, p, by); }"),
            ("delegation::org_emit", "fn f() { delegation::org_emit(tx, org, caller, c, p); }"),
        ] {
            let found = check_default(path, snippet);
            assert_eq!(found.len(), 1, "{path} ({kind}): {found:?}");
            assert!(found[0].contains("DEFAULT_ORG event outside"), "{path} ({kind}): {found:?}");
        }
        for (kind, snippet) in [
            (
                "EventInput alias",
                "use ua_store::EventInput as Ev; fn f() { Ev::new(ua_core::DEFAULT_ORG, \"x\", p); }",
            ),
            ("emit alias", "use crate::families::tasks::emit as e; fn f() { e(tx, org, c, p, by); }"),
            (
                "org_emit alias",
                "use crate::families::delegation::org_emit as oe; fn f() { oe(tx, org, caller, c, p); }",
            ),
            ("type alias EventInput", "type Ev = ua_store::EventInput; fn f() { let _ = Ev::new(x, y, z); }"),
            (
                "UFCS <EventInput>::",
                "fn f() { let _ = <ua_store::EventInput>::new(ua_core::DEFAULT_ORG, \"x\", p); }",
            ),
            ("EventInput::new value", "fn f() { let mk = EventInput::new; let _ = mk(d, \"x\", p); }"),
            ("bare emit value", "use crate::families::tasks::emit; fn f() { let _ = items.map(emit); }"),
            ("qualified emit value", "fn f() { let e = tasks::emit; e(tx, org, c, p, by); }"),
            ("org_emit value", "fn f() { let e = delegation::org_emit; e(tx, org, caller, c, p); }"),
        ] {
            let found = check_default(path, snippet);
            assert_eq!(found.len(), 1, "{path} ({kind}): {found:?}");
            assert!(found[0].contains("bypasses org_guard"), "{path} ({kind}): {found:?}");
        }
    }
    // Method calls like `self.emit(...)` are not legacy ledger emitters.
    assert!(
        check_default("crates/ua-tools/src/families/brand_new_family.rs", "fn f() { self.emit(x); }")
            .is_empty()
    );
    // Global files are also two-way exact: spare allowance cannot accumulate.
    let spare = check_default("crates/ua-tools/src/families/slack.rs", "fn f() {}");
    assert_eq!(spare.len(), 1, "{spare:?}");
    assert!(spare[0].contains("shrink or remove"), "{spare:?}");

    // Converted families may write their pinned row-org expression, not caller.org_id.
    let ok = check_default(
        "crates/ua-tools/src/families/managed_secrets.rs",
        "fn f() { EventInput::new(org, \"a\", p); EventInput::new(&org, \"b\", p); }",
    );
    assert!(ok.is_empty(), "{ok:?}");
    let bad = check_default(
        "crates/ua-tools/src/families/managed_secrets.rs",
        "fn f() { EventInput::new(caller.org_id, \"a\", p); }",
    );
    assert_eq!(bad.len(), 1, "{bad:?}");
}

#[test]
fn only_test_items_are_excluded_wherever_they_sit() {
    // A test module in the middle of a file: code after it is still checked.
    let src = "#[cfg(test)]\nmod tests { fn t() { EventInput::new(\"org-b\", c, p); } }\n\
               fn later() { EventInput::new(caller.org_id, c, p); }\n";
    let found = one(src);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("demo.rs:3:"), "{found:?}");
    // A single `#[cfg(test)]` function is excluded, and nothing beyond it.
    let src =
        "#[cfg(test)]\nfn helper() { EventInput::new(\"org-b\", c, p); }\nfn real() { c.org_id = x; }\n";
    assert_eq!(one(src).len(), 1);
}

#[test]
fn strings_comments_and_raw_strings_do_not_confuse_the_scan() {
    let src = r####"
// EventInput::new(caller.org_id, c, p) in a comment
/* Caller { org_id, } in a block comment */
fn f() {
    let s = "EventInput::new(caller.org_id, c, p) {";
    let r = r#"{ "a": "}" } EventInput::new(x"#;
    let ch = '{';
    EventInput::new(ua_core::DEFAULT_ORG, "x", p);
}
fn g<'a>(x: &'a str) { EventInput::new(x, "y", p); }
"####;
    let found = one(src);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("demo.rs:10:"), "{found:?}");
}
