# Operator authority inside an organization

Task #3110. The owner decision of 2026-12-16 extends #3102: an organization's owner holds Operator authority inside that organization. Hub-wide authority stays in the default organization.

## The rule

`ua_org::authz::holds_org_operator(c, cfg, caller, target_org)` decides operator authority over one organization's own rows:

- **Default organization.** Exactly `Authority::Operator` through `Authz::holds`, which is a verified human. This is unchanged.
- **Any other organization.** An active `org_owner` person session of that same organization, re-read from the store on every call (`caller_membership`).
  - A demoted or removed owner holds nothing on its next call. So does a suspended organization's owner.
  - `org_admin`, `team_lead`, `member` and `auditor` hold nothing. A later per-organization, owner-set setting may widen this, in the direction of #3102's `approval_roles`. That is not part of this change.
- **A caller in another organization** never holds it.

`Authz::org_ok` and every hub `Authority` stay default-organization only. Nothing here widens hub authority. A site uses the new rule only when its action touches the caller's own organization's rows and cannot reach another organization or a hub resource. Hub resources are the hub host's filesystem, nodes, credentials, provider accounts and hub policy or configuration.

In `ua-tools`, `ToolCtx::org_operator` and `ToolCtx::require_org_operator` wrap the rule for handlers. Inside a write transaction, a site calls `holds_org_operator` on the transaction instead: an in-memory store reads on the writer, so a nested read there would block.

## Classification of the operator checks

These are the 24 `&[Authority::Operator]` sites in `crates/ua-tools/src` on main 93ef40af, with line numbers at that revision. The first `claim_release` check, `[Operator, LifecycleOperator]`, follows the second, so it is listed with it.

### Org-scoped: the owner passes (changed here)

| Site | Action | Why it is org-scoped |
| --- | --- | --- |
| `families/dispatch/halt.rs:128` | `dispatch_kill_switch` `halt` and `clear`, `scope=org`, own organization | Stops or resumes only the caller's own organization's runs and node items. It is checked before the write and again on the writing transaction. |
| `families/cost.rs:238` | Naming another principal, `manual_reconcile`, and seeing every principal's spend in `cost_rollup` and `budget_status` | Reads and writes the organization's own cost rows only. |
| `families/cost.rs:238` (same helper) | `budget_override_revoke` | Revokes an override on the organization's own budget. |
| `families/deliverables/files.rs:422` | `deliverable_release_cancel` | Cancels a release approval of the organization's own deliverable. |
| `families/governance/claim_release.rs:80` (and the check above it) | `task_claim_release` | Releases a claim on the organization's own task. Lifecycle operators are unchanged. |
| `families/governance/proposals.rs:478` | `work_proposal_file` for another identity | Files into the organization's own proposal queue. |
| `families/tasks/write.rs:574` | Clearing a task's `untrusted` quarantine | The organization's own task row. It is checked on the writing transaction. |

### Hub-scoped: stays default-organization only (unchanged)

| Site | Action | Why it stays at the hub |
| --- | --- | --- |
| `families/dispatch/halt.rs:117` | Global kill switch and cross-org targeting | Reaches every organization. |
| `approvals.rs:1113` | Approving a budget override | Left as it is here, and this change does not touch that file, to avoid a conflict. #414 already lets the org owner approve a budget override in its own organization. It does so on the `org_owner` role specifically, not through `approval_roles`, which matches the rule here. |
| `families/capability.rs:306` | Seeing hub boundaries (the program allowlist) | Hub configuration. |
| `families/continuity/conversation.rs:96`, `:107` | Reading every mailbox or conversation | Every organization's mail. |
| `families/messaging.rs:513` | Reading all mail | Every organization's mail. |
| `families/dispatch/mod.rs:747` | Acting for another agent | Hub identity rule shared with governance. Widening it needs its own design. |
| `families/evidence.rs:1048` | `compliance_pack_report` | Reads bundle and trust files on the hub host's filesystem. |
| `families/governance/bindings.rs:184` | `project_repo_bind` and `project_repo_unbind` | Names the repository that hub merges and policy authorizations act on. |
| `families/harness_config/mod.rs:1293` | Publishing a harness config bundle | Configuration installed into harnesses (hub policy and configuration). |
| `families/managed_secrets.rs:839`, `:874` | Managed secrets | Credentials. |
| `families/node_queue/command.rs:424` | Adopting a node command | Nodes. |
| `families/node_queue/credentials.rs:1008` | Revoking session credentials | Credentials. |
| `families/node_queue/relay.rs:470` | A node follow-up without the production gate | Nodes. |
| `families/provider_accounts.rs:589` | Provider accounts | Provider and service credentials. |
| `families/skill_registry.rs:1261` | Adding or revoking a skill source, yanking a version | The hub fetches skill sources. This needs its own design before an owner may add sources. |
| `families/vault/mod.rs:147` | Vault operator view | The hub host's vault. |

## Not covered here

Checks that combine Operator with `LifecycleOperator` or `LocalTrustReader` are a separate family: 26 sites on main 93ef40af, many of them on nodes. Exceptions: the `task_claim_release` check, which is changed above, and the mailbox reads (`conversation.rs:107`, `messaging.rs:513`), which are listed as hub-scoped.

The rest are classified in follow-up task #3111. That task starts with `governance/lifecycle.rs:885` (`agent_pause`, `agent_resume`, `agent_terminate`, `agent_retire`), because the Control Center tells an org owner to pause its interactive agents during an emergency stop.

A suspended organization's owner holds no operator authority. Its organization-wide reads, such as the org-wide cost rollup, fall back to its own scope. That is intentional: suspension leaves an owner read-only, and organization-wide reads use operator authority here.

## Re-checking on the writing transaction

Every org-scoped write re-reads the owner's membership on the transaction that commits it: the kill switch, `budget_override_revoke`, `cost_record` when it uses operator authority, `deliverable_release_cancel`, `task_claim_release` for an owner, `work_proposal_file` for another identity, and the quarantine clear. An owner demoted or removed between the first check and the write acts no more. A failed membership read is an error, never a narrower answer.

## Tests

In `crates/ua-tools/tests/dispatch_kill_switch.rs`:

- `org_owner_toggles_its_own_org_switch_and_nothing_wider`:
  - The owner halts and clears its own organization, and the event goes on that organization's ledger.
  - The owner is refused the global switch and the default organization's switch with `operator_authorization_required`.
  - An `org_admin` is refused.
  - A demoted owner is refused, because the membership is re-read.
  - No refused call engages either switch, and the hub operator still toggles the organization from the default organization.
- `org_owner_clears_a_task_quarantine_in_its_own_org`: the owner clears the quarantine, and an `org_admin` is refused with `untrusted_clear_needs_human`.
- `suspended_org_owner_holds_no_operator_authority`: a suspended organization's owner cannot engage the switch.
- `org_owner_reads_org_wide_cost_and_releases_claims_in_its_own_org`: the owner's `cost_rollup` has org scope and an `org_admin`'s has own scope. The owner releases another agent's claim as `human_operator`, and an `org_admin` is refused.
