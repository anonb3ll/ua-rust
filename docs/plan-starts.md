# Plan starts

A work proposal ("plan") says what an agent wants done, item by item, and an
item's `planned_run` says who would do it and where
([policy.md](policy.md#work-proposals-and-project-bindings)). Approving a plan
creates its tasks and starts nothing.

With `plan_start_approval_enabled = true` a hub owner may, in the same
decision, also approve **one start** of each approved item. The agent that
filed the plan (its **lead**) then starts those tasks itself, each once, and
nothing else. Off by default.

This is not a standing grant ([dispatch-grants.md](dispatch-grants.md)). Every
start is an ordinary one-shot `dispatch_task` approval over the exact run,
written with the lead as requester and the owner as resolver, plus one row
that says who may spend it and until when.

## Approving

1. `coordination_manage(action="work_proposal_start_preview")` with
   `proposal_id`, the `decisions` and optional `valid_hours` answers exactly
   what would run: for each item the agent, node, backend, folder, time limit
   and the whole prompt (with `{task_id}` and `{run_id}` where the ids will
   go), and `preview_sha256` over all of it. It writes nothing.
2. `work_proposal_decide` with `starts: {expected_preview_sha256,
   valid_hours}` resolves everything again in its own transaction and refuses
   (`plan_start_preview_changed`) when any part differs. Nothing is decided
   then. Without `starts` it behaves as it always did.

In the Control Center Plans page (`/ui/app/plans/{id}`), cookie-authenticated
`GET /api/session` reports `plan_start_approval_enabled`. The **Approve and
start** controls are hidden when it is off; **Stop starts** remains available
for any active or spent starts even when the switch is later turned off.

Who may do this: a verified hub owner, in the default organization, from their
own live Control Center session, called directly, under an enforced profile
that allows `approval_resolve`. Not an agent, a token, an OAuth sign-in or a
nested call (`plan_start_owner_session_required`,
`plan_start_profile_denied`). The session is checked again inside the
transaction.

The lead is the verified agent that filed the plan as itself, by id. A plan
filed by a person has no lead (`plan_needs_agent_lead`), and a lead is never
approved to start itself (`plan_lead_is_worker`). One decision approves at
most 10 starts. A start is valid 8 hours by default, 24 at most, and never
longer than `approval_pass_ttl_hours`. Every result comes back to the owner
for review (`review_on_finish`).

### The folder is not a limit

The folder in a preview is where the run starts. The hub does not confine the
run to it: the worker runs with the rights of the account its node runs under,
and what it may read, change or execute elsewhere is decided by the backend's
own sandbox and permission settings on that computer. Some backends can leave
their sandbox without asking a person, and a run in a git worktree may be able
to reach the git data its repository shares with other worktrees.

Approve a start only if you would accept that agent, on that computer, working
from that prompt. To limit a run to its folder, confine it on the node, for
example with a separate account or an operating-system sandbox.

## Starting

The lead gets one message from `hub-plans` naming the plan and the tasks it
may start. The message grants nothing.

`work_proposal_get` lists the plan's `starts`; each unspent one carries
`start_args`. The lead calls `dispatch_task` with exactly those arguments, as
itself: a dispatch run's credential or an OAuth sign-in is refused
(`plan_start_credential`).

- A wrong, missing or extra argument, a `prompt` included, is refused
  (`plan_start_binding_changed`). The start stays usable.
- While the worker already has a run, another run uses the folder, or two runs
  of the plan are live, the call is refused (`plan_start_worker_busy`,
  `plan_start_folder_busy`, `plan_start_limit`) and may be tried again.
- Neither case ever creates a new approval request.

Kill switch, holds, budgets, limits, policy rules and the claim gate apply as
to any other `dispatch_task`.

## What ends a start

The hub checks these when the lead starts the task, in its regular sweep until
then, and again when the node claims the queued run. A check that finds one of
them ends the start for good and expires its unused approval:

- its time is up, the owner stopped it, or its approval was revoked;
- the switch was turned off;
- the policy file changed;
- the owner is no longer a hub owner; the lead or the worker was renamed,
  retired, terminated or enrolled again;
- the task's title, contract, folder or next owner changed; it was closed,
  cancelled, blocked, parked, sent to review, or started by anyone else.
  Another agent that claims the task becomes its next owner, so that ends the
  start too; a claim by the worker does not;
- the node was retired, forgotten or moved to another agent, or its code,
  backends, harnesses or folders changed. Registering again with the same
  facts is not a change.

Some changes are noted the moment they happen, so the start ends even when they
are undone before the next check: the task left `open` and `doing` or was
parked, and the node was retired, forgotten, moved to another agent or
registered with different code, backends or harnesses. Any other change that is
undone before a check sees it leaves the start as it was.

A lead that calls `dispatch_task` for a start that has ended, or ends in that
call, is refused with `plan_start_ended` and the reason. A lead that is itself
an operator gets that answer once, when its call ends the start; after that its
call is an ordinary `dispatch_task` that asks for its own approval. A wrong
argument is reported first, as `plan_start_binding_changed`.

A run that was queued but not yet claimed is checked when its node asks for
work, not by the sweep: until then it stays queued, also when its start no
longer holds. The claim then cancels it, names the reason on the item, and
records the end of the start. Work a node has already begun is not stopped by
any of this.

A queued run can also be cancelled directly: by `dispatch_cancel`, a halt, a
hold, a budget limit, an agent stop or a session that rotates. That ends its
start as `run_cancelled` in the same step (`wait_expired` when the run waited
too long). A `stopped` start therefore never began, even when it names a run,
and the plan page offers **Start this task** again while the task is open. A
start whose node had already claimed the work stays `spent`.

`work_proposal_starts_stop` (`proposal_id`, `reason`; the people who may
decide the plan) revokes every unspent start and cancels queued runs. It names
the runs a node is already working on; `dispatch_cancel` stops those. It works
while the switch is off and never waits for the organization's limits.

## Records

`plan_starts` (`governance.v7.plan_starts`) holds one row per start. What it
binds never changes, rows are never deleted, and a state only moves forward:
`active` to `spent`, `stopped`, `expired` or `void`, and `spent` to `stopped`.
The ledger carries `agent.approval.requested` (with `via: "plan_start"`) and
`agent.approval.resolved` for the approval, and
`agent.work_proposal.start_approved`, `start_spent`, `start_ended` and
`starts_stopped` for the start: ids, digests and states, no text. `start_ended`
is written once for every start that ends, used or not, with the reason.
