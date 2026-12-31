# Wakes, leases and fences

Status: **contract for code on `main`, with gaps and proposals marked.** Every
statement names the function that implements it, or is marked **proposed**.
Paths are relative to `crates/ua-tools/src/families/` unless they start with
`crates/`. A test is cited as `file::name`; the file is in
`crates/ua-tools/tests/` unless a crate is given.

This is the one place that says what fires work, who owns it, how a lease is
taken, renewed, fenced and lost, and what a retry may assume. A scheduler
builds on these rules and does not define its own. The tools and their
arguments are described elsewhere:

- [dispatch](dispatch.md): harnesses, approvals, run credentials, kill switch
- [nodes](nodes.md): the node queue and idle-session wakes
- [plan starts](plan-starts.md): one start of each task, approved with a plan
- [dispatch grants](dispatch-grants.md): standing grants and the picker (design)
- [executor](executor.md): the separate-user executor (design)
- [workflow graph](workflow-graph.md): step order and failure handling
- [ingress](ingress.md#inbound-deliveries): inbound deliveries
- [cost ledger](cost-ledger.md#7-enforcement-gates-and-operator-overrides): budgets

## 1. Terms

| Term | Meaning |
|---|---|
| Wake | A signal that work may exist. It grants no authority to run anything. |
| Claim | One owner's exclusive hold on a row, taken in one write transaction. |
| Lease | The time after which a claim may be judged abandoned. Its expiry changes nothing until a sweep or the next claimant acts on it. |
| Fence | A value that changes when a new attempt takes over. A write naming an old one is refused. |
| Outcome unknown | The hub cannot prove whether the work ran, or whether it has stopped. |

All claims rely on the store's single writer: a claim, its ledger event and
the state it depends on commit together (`Db::write`, `BEGIN IMMEDIATE`).

## 2. Wake sources

| Source | Code | What it does today | Starts a run? |
|---|---|---|---|
| Routine tick | `routines.rs` `run_ticker`, `tick`, `create_fire` | Once a minute, when `routines_enabled`. Creates a task per due fire, then may run the routine's workflow. | No |
| Routine event | `routines.rs` `routine_fire` | The same, for `trigger: api` or `webhook`, once per `idempotency_key`. | No |
| Message | `wake.rs` `due_wakes`, `trigger` | Offers a wake to an idle session's node when trigger mail is unread. | No; it types one fixed line into a session |
| Inbound webhook | `github/webhook.rs`; `slack.rs` | Handles the delivery through its own tools. It fires no routine. | No |
| Task transition | none | Nothing reacts to a task becoming ready. | **Proposed** |
| Queue poll | `node_queue/claim.rs` `node_claim` | A node asks for work, waiting up to 30 s. | It starts work already approved and queued |

Only `dispatch_task`, `dispatch_resume` and `node_dispatch` (with their
relatives `node_command_start` and `node_item_restart`) admit execution, and
each passes its own approval and budget gates.

Three rules follow for a scheduler:

- **Proposed:** treat every wake as a hint. Re-read the queue inside the
  claiming transaction. Losing, repeating or reordering wakes must change
  only latency.
- **Proposed:** always run a periodic scan as well as reacting to events, so
  a lost event is recovered by the next tick.
- **Proposed:** wake on a task transition by reading committed ledger events
  after a stored cursor, not by calling the scheduler from the tool that
  changed the task.

**Open owner decision (hub #2581):** whether a session is wakeable by
default. Today it is not: `wake.rs` `candidates` needs the session's request
(`session_wake_opt_in`), a verified human's grant (`session_wake_grant`) and
no decline. This contract does not depend on the answer, and a scheduler must
not assume one.

## 3. Ownership and fences

| Claim | Owner | Taken by | Fence |
|---|---|---|---|
| Task | An agent (not one of its sessions) | `tasks/write.rs` `claim` | `ownership_generation`, +1 per new claim, unchanged by a renewal |
| Dispatch run | The run's agent and, for a local harness, one supervising process | `dispatch/tools.rs` `dispatch_task` | `(run_id, fence)`; `resume` adds 1 to `fence` and `attempt` |
| Node item | The node's agent | `node_queue/claim.rs` `claim_once` | `(item_id, attempt)`; a supervised command also has a secret `fence_token` |
| Wake offer | The session's wake node | `wake.rs` `due_wakes` | random `offer_id`, plus `seq` and `expires_at` |
| Workflow run | One executor | `workflows/engine.rs` `execute` | random `lease_token` |
| Delegation | The assignee | `delegation.rs` | `claim_generation` |
| Routine fire | The process that inserted it | `routines.rs` `create_fire` | none: `UNIQUE (routine_id, fire_key)` |
| Inbound delivery | One taking-on by one process | `crates/ua-ingress/src/inbound.rs` `record` | the claim string |

Rules:

- **The fence decides, not the clock.** `dispatch/mod.rs` `record_outcome`
  checks the state and the fence, never `lease_expires_at`. The last holder
  may report late, even after a sweep made the run `retryable`: the work may
  have landed. It is refused once a resume raised the fence (`stale_fence`),
  another run took the task (`superseded_run`), or the run is terminal.
- `dispatch_report_self` accepts a missing `fence`, and then only the run's
  state and agent protect it. **Proposed:** a scheduler and its executors
  always send it.
- A task has at most one live run (`dispatch/mod.rs` `live_run_for_task`). A
  cancelled run whose cessation is not confirmed still counts as live.
- Dispatching a task claims it for the run's agent, with the run's lease
  (`dispatch/tools.rs` `bind_task`). Renewing the run does not renew the task
  claim. **Proposed:** a scheduler decides whether a task is free from its
  live run first and its claim second, as `check_task_free` does.
- A node item is claimed at most once. No transition leads back to `queued`;
  `node_item_restart` makes a new item.
- A lost `node_claim` answer is recovered by repeating the same `claim_op`,
  which returns the same item and attempt (`node_queue/claim.rs`).

## 4. Lease lifetime and renewal

| Lease | Length | Renewed by | Who acts on expiry |
|---|---|---|---|
| Task claim | caller's `timeout_seconds`, up to 7 days | `task_claim` by the same agent | The next `task_claim`; there is no sweep |
| Local run | `dispatch_lease_seconds` (300), or `lease_seconds` at dispatch | `dispatch/executor.rs` `supervise`, every third of `dispatch_lease_seconds` | `dispatch/reaper.rs` `reap_expired_leases`: at `ua serve` start, then every `dispatch_reaper_interval_s` |
| Run with no harness | as above | nothing | the same sweep |
| Node item and its run | `timeout_s` + 300 s | `node_heartbeat` naming the item (`node_queue/claim.rs` `on_heartbeat`) | `node_queue/mod.rs` `sweep_tx`: every `node_wait_sweep_s` (60) and at each claim by that node |
| Queued item for an offline node | `node_queue_wait_s` (3600) | nothing | `sweep_tx` |
| Wake offer | 120 s | nothing | the next poll |
| Workflow run | 600 s | each checkpoint (`workflows/engine.rs` `checkpoint`) | the next resume; there is no sweep |
| Delegation | none | | nobody: it stays `in_flight` until released or cancelled |
| GitHub delivery | 15 min in flight | nothing | the next redelivery |

- Every heartbeat sets the **full** node lease again. A node that dies is
  noticed up to `timeout_s` + 300 s after its last heartbeat (65 minutes with
  the default timeout). `last_heartbeat` shows sooner that a node is offline,
  but does not end its item.
- Renewal is refused while a halt applies to the run: `supervise` stops the
  child, and `on_heartbeat` leaves the lease alone and relays a cancel.
- `lease_seconds` covers a local run only until its child starts: `launch`
  and every renewal then set `dispatch_lease_seconds`. For a run with no
  harness it is the whole lease.

## 5. Delivery guarantees

"Exactly once" holds only for rows in the hub's database. Nothing outside it
can be better than at-most-once or at-least-once.

| Action | Guarantee | Mechanism |
|---|---|---|
| State change and its ledger event | exactly once | one transaction |
| Cron or event fire creating a task | exactly once per fire key | `create_fire` |
| `message_send` with the sender's `message_id` | exactly once per sender and id | `messaging.rs` idempotency key |
| `node_dispatch` with `launch_key` | one item per caller, key and request | `node_queue/mod.rs` `replay` |
| Starting a harness, per fence | at most once | `dispatch/executor.rs` `launch`: `claimed` → `launched` commits before the spawn |
| Handing a node item to its node | at most one attempt; the answer may repeat | `claim_once`, `claim_op` |
| Run outcome, node receipt | the first one wins | `record_outcome`; `node_queue/receipt.rs` |
| Command-finished notice | sent once, retried until sent | `node_queue/command.rs` `deliver_pending` |
| Wake text typed into a session | at most once per offer | `wake.rs` `reserve_attempt` |
| Routine workflow | at most once per fire | `routines.rs` `run_fire_workflow`, `reconcile_fires` |
| Workflow step, read-only | at least once | up to 3 retries |
| Workflow step, state-changing | at most once per idempotent tool (deterministic replay); non-idempotent blocks with `step_outcome_unknown` until reconciled (L40–L43) | `workflows/engine.rs` `run_steps`, `ua_store::workflows` (`workflow_step_attempts`), `workflows/mod.rs` `workflow_step_reconcile` |
| GitHub delivery | at least once; its effects are idempotent | `Stale::Redeliver` |
| Slack command | at most once | `Stale::Duplicate` |

What the harness does (commits, pushes, API calls) is outside all of these.
**Proposed:** an executor derives external idempotency keys from
`run_id` and the action, not from the fence, so that a resumed attempt
repeats the key rather than the effect.

## 6. Retry and backoff

The hub never retries a dispatch run or a node item by itself. `retryable`
means "a resume is allowed", not "a resume will happen".

| Ended as | What a retry may assume | Way forward |
|---|---|---|
| `retryable` (`lease_expired`, `lease_expired_orphan_killed`, `hub_shutdown`, spawn failure) | The recorded process has stopped. Partial work may exist. | `dispatch_resume` |
| `cancelled`, cessation `confirmed` | The same | `dispatch_resume` |
| `cancelled`, cessation `unknown` | Nothing: it may still be running | An operator uses `dispatch_retry_cancellation` or `dispatch_confirm_cancellation` |
| `failed`, `lease_expired_outcome_unknown` | Nothing: it may still be running, or may have finished | Check first. Resume and a new dispatch are both refused until the run is [resolved](dispatch.md#runs-that-block-their-task) |
| `failed` for another reason | It ended; the effects are whatever it left | `dispatch_resume` |
| `finished`, `blocked` | Do not retry | New work, or an operator |
| Node item, outcome unknown | Nothing | `node_item_reconcile`, then `node_item_restart` |

"Stopped" is the hub's process check, except after `dispatch_report_self`,
which records what the agent says without checking. Its task takes no resume or
new dispatch while the recorded process is seen running. A run with no
harness has no process to check either: its lapsed lease becomes `retryable`.

- `dispatch_resume` keeps the run id and needs a fresh one-time approval that
  names the fence it resumes from, an unchanged harness binding, and budget
  headroom (`dispatch/tools.rs` `resume`, `RESUME_BOUND_KEYS`). It refuses a
  node-routed run: dispatch the task again.
- Fixed waits exist only where the hub retries: a failed wake after 30 s, up
  to 20 times per mail set, within the
  [wake budget](nodes.md#the-budget); command notices at each sweep.
- There is no automatic backoff for runs. **Proposed** for the scheduler:
  retry only `retryable` runs; wait 1, 2, 4 … minutes up to 60, with jitter;
  stop at 5 attempts (`dispatch_runs.attempt`) and set the task's
  `waiting_on`; never retry failure class `config` or `halt`; keep the
  next-attempt time in the database, so that a restart does not reset it.

## 7. Cancellation

`dispatch/tools.rs` `cancel_run_in` takes three steps:

1. **Intent.** Sets `termination_outcome = 'requested'` with a compare on
   state and fence, and revokes the run credential, in one transaction. From
   here no outcome report is accepted and no lease is renewed.
2. **Stop.** A local run's process group is killed, but only by its own
   supervisor's process or on proof that it is an orphan
   (`dispatch/executor.rs` `terminate`). A queued node item ends at once. A
   claimed one gets a flag, which its node reads at its next heartbeat.
3. **Outcome.** Records `cancelled` with cessation `confirmed` or `unknown`.
   A node's later receipt turns `unknown` into `confirmed`.

A crash after step 1 is finished by the reaper, or for a node-routed run by
the queue's sweep. **Proposed:** a scheduler frees a slot only when cessation
is `confirmed`.

## 8. Crash and restart recovery

| What stopped | What happens |
|---|---|
| `ua serve`, by signal | `drain_supervisors` stops each child; its run becomes `retryable`, `hub_shutdown` ([hub shutdown](dispatch.md#hub-shutdown)) |
| `ua serve`, killed | A run's lease must lapse first. Then the sweep kills a proven orphan (`retryable`), finds it gone (`retryable`), or fails it with the outcome unknown. A run is never adopted. |
| The host | As above, and the recorded process is gone. A reused pid is told apart by its start time. |
| A `ua call` or stdio process that supervised a run | The same, by the sweep of `ua serve`; without a running `ua serve`, nothing |
| The hub, with a node working | The node keeps its claim. A heartbeat before the lease lapses renews it; a receipt settles it. After a sweep has failed the item, the receipt is refused (`outcome_unknown`). |
| A node | Its item's lease lapses: `failed`, outcome unknown, until reconciled |
| Mid-workflow | The run stays `running`. Its owner resumes it once the lease lapses; steps with a `done` checkpoint are not repeated. |
| Mid-routine | Startup marks a `running` fire `interrupted` and does not repeat it. A fire never started runs if under a day old, else `not_run`. |
| Between wake check and receipt | The attempt is spent. The offer lapses and the budget decides on the next one. |

Startup order is in `crates/ua-cli/src/main.rs`: the dispatch sweep runs
before the server accepts calls; the queue sweep and routine reconciliation
start in the background. **Proposed:** a scheduler's first tick waits for the
dispatch sweep.

[executor.md section 11](executor.md#11-failure-modes-and-recovery) designs a
node that stops its own runs when it cannot renew. That is **not built**.
Today nothing in the hub forces a node to stop at lease expiry.

## 9. Budget stops

Gate placement is in
[the cost ledger, section 7](cost-ledger.md#7-enforcement-gates-and-operator-overrides).
For leases, a `block` budget means:

- **Admission** is refused (`budget_exceeded`) before any approval is parked:
  `task_claim`, `task_update` to `doing`, `dispatch_task`, `dispatch_resume`,
  `node_dispatch`.
- **Renewal of a task claim** is refused too, and the task's run is halted in
  the same transaction. The claim is not released; it lapses.
- **Running work** gets a run-scoped halt when `cost_record` crosses the cap
  (`crates/ua-store/src/dispatch_halt.rs`). Its queued items are cancelled in
  that transaction. The child stops at the next supervisor renewal, node
  heartbeat or reaper sweep, whichever is first.
- The run ends `cancelled`, reason `dispatch_halted`, class `halt`, never
  `retryable`. Other runs in the organization are not affected.

The stop is therefore not instant: a local run may spend for up to a third of
a lease more, and a node run until its next heartbeat. Spend nobody records
stops nothing. **Proposed:** the scheduler treats `budget_exceeded` and
`dispatch_halted` as "do not retry until an operator changes the budget or
the switch", not as a failed attempt.

## 10. Invariants

Each is proved by the named test, which CI runs.

| # | Invariant | Test |
|---|---|---|
| **Runs** | | |
| L1 | Only listed state transitions exist; a finished run never moves again | `dispatch::illegal_transitions_are_refused`; unit test `the_table_is_closed` in `dispatch/states.rs` |
| L2 | A task has at most one live run, and an unconfirmed cancel still holds the slot | `dispatch::dispatch_task_is_always_gated_and_records_a_stub_run`, `dispatch::cancel_confirm_and_resume_under_a_new_fence` |
| L3 | A resume raises the fence, and a report under the old one is refused | `dispatch::cancel_confirm_and_resume_under_a_new_fence` |
| L4 | A lapsed lease alone refuses no report; a newer run on the task, or an unknown outcome, does | `dispatch_leases::a_lapsed_lease_alone_does_not_refuse_the_last_fence` |
| L5 | A live supervisor keeps its lease alive, and the sweep does not take a run its process supervises | `dispatch_leases::the_supervisor_keeps_a_running_lease_alive` |
| L6 | A lapsed run becomes `retryable` only when its process is gone; otherwise its outcome is unknown and a resume is refused | `dispatch::lease_expiry_hands_a_run_back`, `dispatch::a_group_outliving_its_leader_is_not_already_gone` |
| L7 | Only a proven orphan is killed, and a reused pid is never signalled | `dispatch::the_restart_sweep_kills_a_proven_orphan`, `dispatch::a_reused_pid_is_gone_not_ours` |
| L8 | A resume needs an approval that names the fence, and an unchanged harness | `dispatch::a_resume_refuses_a_harness_changed_since_the_approval` |
| **Cancel, halt, shutdown** | | |
| L9 | A cancel beats the child's own exit report | `dispatch::cancel_stops_a_running_harness_and_resume_relaunches_it` |
| L10 | A cancel cut off after its intent is finished, never reclaimed | `dispatch::lease_expiry_hands_a_run_back`, `node_queue::an_interrupted_cancel_of_a_routed_run_is_finished_by_the_queue` |
| L11 | A cancel revokes the run credential | `dispatch_credential::a_cancel_revokes_it_as_soon_as_it_is_requested` |
| L12 | A halted run never becomes `retryable` | `dispatch_kill_switch::reaper_never_retries_halted_runs_and_halts_live_runs_under_active_switch` |
| L13 | A graceful shutdown leaves no child and a `retryable` run | `dispatch_shutdown::runs_in_flight_end_with_a_hub_shutdown_receipt_and_no_grandchild` |
| **Node queue** | | |
| L14 | A repeated claim operation returns the same item without a second attempt | `node_queue::a_claim_operation_returns_the_same_item_when_asked_again` |
| L15 | A receipt must name the current attempt, and the first one stands | `node_queue::work_is_approved_claimed_and_settled_by_its_receipt` |
| L16 | A command's receipt needs the fence token of its claim | `node_queue::a_supervised_command_needs_its_fence_and_notifies_its_owner` |
| L17 | A lapsed item has an unknown outcome: a late receipt and a restart are refused until it is reconciled | `node_queue::a_lapsed_lease_fails_the_item_and_its_outcome_needs_reconciling`, `node_queue::a_lapsed_item_is_reconciled_then_restartable` |
| L18 | A routed run is moved only by its item, not by the dispatch reaper | `node_queue::a_dispatch_run_routed_to_a_node_follows_its_item` |
| L19 | Cancelling claimed work is unconfirmed until the node's receipt | `node_queue::cancelling_a_routed_run_waits_for_the_node_to_confirm` |
| L20 | A launch key queues one item | `node_queue::a_launch_key_returns_the_item_it_queued` |
| **Tasks and delegations** | | |
| L21 | One agent holds a task until its lease lapses; then another may take it | `tasks::claims_conflicts_and_expiry` |
| L22 | A new claim raises the task's generation; a renewal or refused claim does not | `dispatch_leases::a_task_claim_generation_counts_owners_not_renewals` |
| L23 | A delegation has one claimant, and an old generation cannot settle it | `delegation::concurrent_delegate_claim_has_one_winner`, `delegation::claim_generation_fences_every_transition` |
| **Wakes** | | |
| L24 | No wake without a request and a human grant; a decline sticks | `wake::consent_takes_a_request_and_a_human_grant_and_a_decline_sticks` |
| L25 | One offer allows one attempt, and its receipt is idempotent | `wake::an_offer_is_checked_once_and_its_receipt_is_idempotent` |
| L26 | Revoking consent voids an outstanding offer | `wake::revoking_consent_invalidates_the_outstanding_offer` |
| **Routines, workflows, deliveries** | | |
| L27 | A repeated tick or event key fires nothing twice | `workflows::cron_tick_is_deterministic_and_idempotent`, `workflows::api_routines_fire_once_per_key_and_run_their_workflow_as_owner` |
| L28 | A fire interrupted mid-workflow is not repeated at startup | `workflows::routine_fires_left_by_a_stopped_hub_are_reconciled_at_startup` |
| L29 | A workflow run has one executor until its lease lapses | `dispatch_leases::a_workflow_run_has_one_executor_until_its_lease_lapses` |
| L30 | An executor that lost its lease records nothing and starts no further step | `dispatch_leases::a_workflow_executor_that_lost_its_lease_records_nothing` |
| L31 | A resume does not repeat a completed step, and only read-only steps retry by themselves | `workflows::resume_continues_after_a_failed_step_without_replaying`, `workflows::only_read_only_steps_are_retried` |
| L32 | A GitHub delivery cut off by a crash is handled when redelivered; a Slack one never runs again | `github::a_delivery_taken_on_before_a_crash_is_processed_when_redelivered`; `slack::a_delivery_admitted_and_never_finished_never_runs_through_the_routes` (`crates/ua-server/tests`) |
| **Budgets** | | |
| L33 | Dispatch past a `block` budget is refused before an approval is parked | `cost_ledger::dispatch_task_and_node_dispatch_hard_stop_refuse_and_warn_admits` |
| L34 | A run past its budget is halted and its queued items cancelled; sibling runs go on | `cost_ledger::run_halt_cancels_queued_items_and_blocks_claim_without_blocking_sibling_runs` |
| L35 | A task claim past its budget cannot be renewed, and its run is halted | `cost_ledger::task_claim_lease_renewal_refused_and_halts_active_run_past_block_cap` |
| **One live process per task** | | |
| L36 | An unknown outcome, routed runs included, blocks a new dispatch until it is resolved | `dispatch::an_unknown_outcome_blocks_a_new_dispatch_until_an_operator_resolves_it`, `node_queue::a_lapsed_routed_run_blocks_its_task_until_it_is_resolved` |
| L37 | A supervisor whose run is over, or at a newer fence, stops its child | `dispatch::a_run_that_reported_itself_over_has_its_process_stopped`, `dispatch::a_supervisor_that_lost_its_run_stops_the_child` |
| L38 | A lease renewed during a sweep wins | `dispatch::a_lease_renewed_during_the_sweep_wins` |
| L39 | A fire whose start was not recorded runs once, at the next start | `workflows::a_fire_whose_start_was_not_recorded_runs_once_at_the_next_start` |
| **Workflow state-changing steps (G4)** | | |
| L40 | A non-idempotent state-changing workflow step interrupted by crash or lease loss, or settled `indeterminate`, blocks resume with `step_outcome_unknown` and never auto-replays | `dispatch_leases::g4_state_changing_step_never_runs_twice_after_lease_loss`, `dispatch_leases::l40_non_idempotent_crash_or_indeterminate_blocks_resume_until_reconciled` |
| L41 | `workflow_step_reconcile` (`done`/`failed`/`not_run`) enforces owner/operator authority, refuses live leases and foreign orgs, enforces terminal-failure precedence, and unblocks resume | `dispatch_leases::l41_workflow_step_reconcile_outcomes_authority_and_terminal_precedence`, `dispatch_leases::c3c_slice2_natural_l41_and_l42_terminal_precedence` |
| L42 | An idempotent state-changing workflow tool (`task_add`, `task_update`, `delegate`, `memory_save`) auto-replays with one effect under its deterministic key, falls back to `step_outcome_unknown` on `args_digest` mismatch, and respects terminal-failure precedence | `dispatch_leases::l42_idempotent_tools_replay_deterministically_and_respect_digest_and_terminal_precedence`, `dispatch_leases::c3c_slice2_natural_l41_and_l42_terminal_precedence` |
| L43 | A lease-losing workflow executor preserves L30 (zero checkpoints) while leaving the unsettled `started` attempt visible in `workflow_step_attempts`, isolated per organization | `dispatch_leases::l43_lease_loss_leaves_open_started_attempt_and_two_org_isolation` |

## 11. Known gaps

No open known gaps remain. Gap **G4** (state-changing workflow step
at-least-once across crash or lease loss) was closed by C3c + G4 Slice 1
(`#513`, `#3208`) via write-ahead `workflow_step_attempts`, deterministic
idempotency-key replay, and `workflow_step_reconcile`, and graduated to
section 10 invariants **L40–L43** (see
[workflow-graph.md](workflow-graph.md#5c-state-changing-step-crash-and-lease-expiry-safety-g4-3208)).

Limits that are not defects, but that a scheduler must know: a run with no
harness has no renewal call; a delegation has no lease; a task claim belongs
to an agent, so two sessions of one agent both hold it; a heartbeat names an
item but not its attempt, which is safe only while an item has one attempt.

## 12. What the scheduler adds

All **proposed**. It needs no new kind of lease:

1. One `ua serve` per database runs the scheduler loop, as it already runs
   the reaper.
2. Each tick reads eligible tasks, then claims and inserts the run in one
   transaction, as [the picker](dispatch-grants.md#the-picker) describes. The
   losing side of a race sees `already_claimed` and moves on.
3. A run it starts is an ordinary dispatch run: sections 3 to 9 apply
   unchanged.
4. It never dispatches a task whose latest run has an unknown outcome or
   unconfirmed cessation, as `dispatch_task` also refuses.
5. It keeps its own state (next-attempt times, the event cursor) in the
   database and can lose its memory at any point.
6. A cloud executor is a node: it claims, heartbeats and sends receipts
   through the queue, and stops its own work when it cannot renew.
