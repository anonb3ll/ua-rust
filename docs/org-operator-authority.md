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

## The combined checks (task #3111)

Checks that combine Operator with `LifecycleOperator` or `LocalTrustReader` are their own family: 26 sites on main 93ef40af. Three were settled in #3110: `task_claim_release` is org-scoped (above), and the mailbox reads `conversation.rs:107` and `messaging.rs:513` are hub-scoped. The other 23 are classified here (11 org-scoped, 12 hub-scoped), with line numbers at main 7f735c30. The rule is the same as for the standalone checks, and it changes nothing for `LifecycleOperator`: a lifecycle operator is still a default-organization grant, and the org owner does not become one.

A suspended organization's owner holds no operator authority. Its organization-wide reads, such as the org-wide cost rollup, fall back to its own scope. That is intentional: suspension leaves an owner read-only, and organization-wide reads use operator authority here.

### Org-scoped: the owner passes

| Site | Action | Why it is org-scoped |
| --- | --- | --- |
| `families/governance/lifecycle.rs:885` | `agent_pause`, `agent_resume` and `agent_terminate` of another agent in the owner's own organization, without `any_org` | Changes the lifecycle row of the organization's own agent, and stops that agent's own runs and node items in the same organization (the kill switch in #3110 already stops an organization's own node items). The label is read in the owner's organization only, and hub recovery (`any_org`) stays with the default organization's lifecycle operators. The Control Center's emergency stop tells an owner to pause its interactive agents. |
| `families/continuity/handoff.rs:288` | Reading another session's handoff note (`session_handoff_recover`, the resume packet) | Reads only the caller's organization's sessions and notes (`org_id = org`). |
| `families/continuity/merged.rs:542` | `queue_close_merged` with `dry_run=false` | Closes the organization's own tasks, with its own repo bindings and its own GitHub token. |
| `families/continuity/queue.rs:164` | `queue_park`, `queue_fold`, `queue_unpark` as a maintainer | The organization's own queue rows. |
| `families/continuity/workflow.rs:298` | Writing another claimant's task workflow record | The organization's own task. |
| `families/governance/holds.rs:614` | `task_hold` as a maintainer (resume or restore another's hold) | Holds on the organization's own task subtree. |
| `families/graph_store.rs:550` | `graph_edge_retract` of an edge another principal asserted | The organization's own graph. Domain-owned edges stay refused for everyone. |
| `families/runs.rs:127` | Seeing every run in `run_list` and `run_get` | The viewer is already filtered to the caller's organization. Run visibility is one of the Control Center's day-one jobs. |
| `families/skill_registry.rs:2568` | Resolving skills for another agent | The organization's own agents and pins. No source is fetched. |
| `families/wake.rs:1389` | `session_wake_decline` for another agent's session | A decline only restricts. Today any `Human` passes, but an owner's `Person` session does not. |
| `families/wake.rs:1486` | `session_wake_status` for every session | Reads the organization's own sessions. |

### Hub-scoped: stays default-organization only (unchanged)

| Site | Action | Why it stays at the hub |
| --- | --- | --- |
| `families/governance/lifecycle.rs:885` | `agent_retire`, `agent_unretire`, `agent_forget` | Retire revokes the agent's tokens and session credentials, and forget deletes its seat. #3110 keeps credential revocation at the hub (`node_queue/credentials.rs:1008`). These verbs are already lifecycle-operator only (`Verb::operator_only`), so the owner change goes through the non-operator-only verbs only. A later card may widen retire once credential rules exist per organization. |
| `families/events.rs:113` | Seeing handoff note bodies in `event_log_query` (`note_reader`) | Every organization's handoff event is appended to the default organization's ledger (`handoff.rs` `emit`), and the handoff clause of `VISIBLE_EVENT` binds `DEFAULT_ORG`. An owner holding `note_reader` would therefore see default-organization rows. Opening it needs its own change: rebind the clause to the caller's organization, scope `party` and `note_reader` per organization, and give `EventReader` a membership read. `recover_note` (`handoff.rs:288`) covers the owner's own sessions meanwhile. |
| `families/governance/worktrees.rs:287` | `cleanup_stale_worktrees` with `dry_run=false` | Removes directories on the hub host's filesystem. |
| `families/harness_config/mod.rs:1382` | Harness config status for every node | Nodes. It is a read of the organization's rows, but node administration stays at the hub with the rest of the node family. |
| `families/node_queue/acceptance.rs:743`, `:951` | Starting, evaluating or attesting device acceptance | Nodes, and attestation is a hub trust decision. |
| `families/node_queue/command.rs:370` | Reading another's supervised command | Nodes. |
| `families/node_queue/mod.rs:1494`, `:1577`, `:1882` | Controlling, reconciling and listing every node item | Nodes. |
| `families/node_queue/relay.rs:487` | A follow-up on another's node item | Nodes. |
| `families/skill_registry.rs:1234` | The registry's `operator` helper (sources, yanks) | The hub fetches skill sources (the same call as `skill_registry.rs:1261` in #3110). |
| `families/skill_registry.rs:2639` | Skill drift for another agent | Reads the workspace on the hub host. A non-default organization has no workspace yet (#3101). |

`families/nodes.rs:1233` (`node_list` full facts) checks `LifecycleOperator` alone, so it is outside both families. It stays at the hub.

### How the org-scoped sites change

Each org-scoped site keeps its `Authz::holds(.., [Operator, LifecycleOperator], ..)` check and ORs in `holds_org_operator` for the caller's own organization. Read sites call `ToolCtx::org_operator`. Write sites re-check it with `holds_org_operator` on the writing transaction, as the #3110 sites do. A failed membership read is an error, never a narrower answer.

In `lifecycle.rs`, the hub `maintainer` flag stays as it is for the operator-only verbs and for `imposed_by` under hub recovery. The owner flag is a separate value that `authorize` accepts for `Pause`, `Resume` and `Terminate` only. When the owner stops another agent, `imposed_by` records the owner, so that agent cannot resume itself: an owner's stop is lifted by an owner or the hub operator. An owner may not lift a stop made by hub recovery: such a row carries `imposed_by = system` (`any_org`, `cross_org`), and `authorize` refuses the owner with `resume_needs_operator`. Only the default organization's lifecycle operators lift it.

### Tests

The tests are named here and written with the change:

- An owner pauses, then resumes, another agent of its own organization, and the event goes on that organization's ledger. The paused agent cannot resume itself.
- An owner is refused resuming an agent that hub recovery stopped (`imposed_by = system`), and the hub's lifecycle operator can still resume it.
- An owner is refused `agent_retire` and `agent_forget` (`not_lifecycle_operator`), and is refused `any_org`. A label only another organization holds is one its own holds no agent under.
- An `org_admin`, a demoted owner and a suspended organization's owner are refused the pause.
- An owner sees every run in its own organization's `run_list`, and an `org_admin` sees only its own.
- An owner parks a task of its own organization (`queue_park`), and an `org_admin` is refused.
- An owner declines a wake for another agent's session.

## Re-checking on the writing transaction

Every org-scoped write re-reads the owner's membership on the transaction that commits it: the kill switch, `budget_override_revoke`, `cost_record` when it uses operator authority, `deliverable_release_cancel`, `task_claim_release` for an owner, `work_proposal_file` for another identity, and the quarantine clear. An owner demoted or removed between the first check and the write acts no more. A failed membership read is an error, never a narrower answer.

## Tests

In `crates/ua-tools/tests/it/dispatch_kill_switch.rs`:

- `org_owner_toggles_its_own_org_switch_and_nothing_wider`:
  - The owner halts and clears its own organization, and the event goes on that organization's ledger.
  - The owner is refused the global switch and the default organization's switch with `operator_authorization_required`.
  - An `org_admin` is refused.
  - A demoted owner is refused, because the membership is re-read.
  - No refused call engages either switch, and the hub operator still toggles the organization from the default organization.
- `org_owner_clears_a_task_quarantine_in_its_own_org`: the owner clears the quarantine, and an `org_admin` is refused with `untrusted_clear_needs_human`.
- `suspended_org_owner_holds_no_operator_authority`: a suspended organization's owner cannot engage the switch.
- `org_owner_reads_org_wide_cost_and_releases_claims_in_its_own_org`: the owner's `cost_rollup` has org scope and an `org_admin`'s has own scope. The owner releases another agent's claim as `human_operator`, and an `org_admin` is refused.
