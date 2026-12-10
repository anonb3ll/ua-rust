# Parity with the Python hub

> **Status.** In force: the measure of parity (the three levels below), the
> review steps, and every disposition marked "Approved". Proposed: every other
> disposition and the open questions, which take effect only when the
> maintainer approves them.

ua-rust is the next version of the Python unified-agent hub, not a copy of it.
This page says what "parity" means for that work, what is deliberately left
behind, and how each family of capabilities is checked before and after it is
brought over.

The shape all work builds toward is in
[design-principles.md](design-principles.md).

## What parity means

There are three things a port could preserve. They are treated differently.

| Level | What it is | Rule |
|---|---|---|
| Contract | Tool names, argument shapes, HTTP routes and event shapes that an existing client, the SDK or the importer depends on | Kept. A change is deliberate, tested, and written down under the family's "Differences from the Python hub" |
| Capability | What a person or an agent can get done: hand out work, hold it, approve it, recover a session, prove what happened | Reached or exceeded. This is the measure of parity |
| Implementation | How the Python hub does it: its modules, tables, config switches, helper paths and the order things happen to run in | Not preserved. It is evidence of what the capability is, nothing more |

A count of tool names that exist in one registry and not the other is a useful
inventory. It is not the goal. A family is at parity when its capability
statement holds here, the contract its clients use still answers, and the
differences are recorded.

## Principles

1. **One mechanism per concern.** When the Python hub grew two ways of doing
   one thing, ua-rust gets one. The second is merged, not ported. Examples
   already found in this repository:
   - *Who has authority.* "Is this a human" was defined four times and
     "is this an operator" was decided five different ways. They now go through
     one module (`ua-org`'s `authz`), and a test counts the remaining ad-hoc
     checks so the number can only go down.
   - *Inbound deliveries and outbound calls.* The GitHub, Slack, Zulip, relay,
     webhook and gateway paths carry six duplicate-delivery mechanisms, six
     HTTP clients and three private-address guards between them. The target is
     one inbound-delivery table and one guarded HTTP client in a crate of
     their own.
   - *Gates.* An action reached through a consolidated `*_manage` tool is held
     to the same profile, policy and approval rules as the standalone tool.
     There is one table that says which is which.
2. **Do not port accidental complexity.** A behaviour that exists because of
   how the Python code happened to be built is not a requirement. A switch
   that exists to work around another part of the Python hub is not ported
   with it. If the reason for a behaviour cannot be stated as something a user
   or an agent needs, it is left behind and listed as a difference.
3. **Security and evidence only get stronger.** A port may refuse something
   the Python hub allowed. It may not allow something the Python hub refused,
   and it may not record less. Authority comes from identity, never from a
   session profile; a profile is a set of permissions.
4. **Keep the contract honest.** A route or tool that is not built answers
   `501` and says so. Nothing is stubbed to look present.
5. **New families get their own crate.** `ua-tools` is not the place for a
   new family; storage goes through `ua-store`.
6. **Ratchets instead of rewrites.** Where the existing code falls short of a
   principle, a test records the current count and refuses an increase. The
   count comes down slice by slice.
7. **Stored data moves through the importer.** The storage schema is new. What
   an operator had in the Python hub arrives through `ua import python-hub`,
   which refuses rather than guesses, and a family is not done until its
   tables are mapped or explicitly excluded.

## Non-goals

These are decisions, not gaps. A proposal that needs one of them changed has to
say so and be approved as a change to this page.

- **Not bug-for-bug compatible.** Timing, error wording beyond the documented
  error codes, incidental ordering and undocumented side effects are not
  reproduced.
- **Not every tool.** A tool is not ported when another tool already does its
  job, when it served the Python codebase itself (its linter, its deployment
  and release scripts), or when its only callers were inside the Python hub.
- **No second path to the same effect.** Fast paths, fallbacks and legacy
  spellings that duplicate a main path are merged into it.
- **No authority from profiles.** The Python hub lets some profiles act as an
  operator or read everyone's mail. Here those rights come from who the caller
  is.
- **No model calls made by the hub.** Summaries, reviews and adjudication are
  written by agents under their own budgets and validated by the hub.
- **Not the Python schema, and not the Python configuration one for one.**
  Tables and config keys are designed for this codebase. The importer and the
  docs carry the mapping.
- **Not the Python user interface.** The control centre is server-rendered and
  new. It needs to let an operator do the same jobs, not look the same.
- **No second storage backend for now.** SQLite is the store. Repository
  traits come before any alternative.
- **Retired integrations stay retired.** Something the Python hub had already
  switched off by default is not revived by the port.
- **No unreviewed automatic changes.** Where the Python hub applied a change
  on its own (to memory, to configuration, to a queue), the port proposes and
  a person or a gated tool applies.

## How a family is reviewed

Every family goes through the same steps, and the result is written in that
family's page under "Differences from the Python hub".

**Before the port**

1. *Capability statement.* One paragraph: what a person or an agent can do
   with this family, written from the Python hub's behaviour, not its code.
2. *Contract inventory.* The tool names, arguments, routes and events a
   client can observe, and which of them the SDK, the conformance suite or the
   importer rely on.
3. *Overlap check.* For each part, does ua-rust already have the mechanism:
   identity and authority, approvals, policy, the ledger, inbound-delivery
   handling, outbound HTTP, secrets, scheduling, leases? If yes, the family
   uses it. If two candidates exist, they are merged first.
4. *Non-goal check.* Each item is read against the list above.
5. *Disposition.* Every item in the inventory gets one of:

   | Disposition | Meaning | Needs |
   |---|---|---|
   | Keep | Same contract, same behaviour | A conformance or contract test |
   | Merge | Served by an existing mechanism or tool | The mapping, and a test that the old spelling still answers if clients use it |
   | Redesign | Same capability, different shape | The reason, the new shape, and tests for the capability |
   | Drop | Not brought over | The non-goal or the reason, and what a user does instead |
   | Defer | Wanted, not now | What it waits for; the route or tool answers `501` |

**During review of the pull request**

6. The independent reviewer checks the disposition table against the
   non-goals as well as the code: was anything ported that a principle says to
   merge, and was anything dropped that removes a capability?
7. A Drop or a Redesign that changes what a person can do, and anything that
   touches authority, approvals or the ledger, is read by the maintainer
   before it lands.

**After the port**

8. The family's page has its "Differences from the Python hub" section, the
   README's lists are updated, the importer maps or excludes the family's
   tables, and no ratchet count went up.

## Families still to bring over

Taken from the README's "Not yet ported" list. A disposition is a proposal
unless the last column says it is approved.

| Family | Disposition | Note | State |
|---|---|---|---|
| Queue-health and node-session routes the SDK calls | Keep | Both `/api/queue-health` and `/api/action/node-session` are in | Done |
| Hook inbox routes (`hub-inbox` hook, every harness) | Keep | `POST /api/inbox/session`, `GET /api/inbox/summary` and `POST /api/inbox/session/owed` keep the Python request and response shapes; hub bearer tokens only | Done |
| Session-handoff failover | Keep | Completes a family that is otherwise in | Proposed |
| Native-session resume and adopt | Redesign | On the node work queue and its fences, not a separate path | Proposed |
| Discovered native sessions | Defer | Waits for the redesign above | Proposed |
| GitHub writes (labels, held pull requests, the app installation flow) | Merge | Into the relay's approved-write path; one gate for every outbound write | Approved |
| Slack interactions, bot-token posting and live chat | Redesign | Outbound through the relay's gates; inbound through the one delivery table | Proposed |
| Role workflows | Redesign | On organization roles once memberships exist, not on profiles | Approved |
| Provenance graph and evidence export | Redesign | Derived from the ledger, with the manifest's hash checks | Proposed |
| Billing and usage ledgers | Redesign | Scoped by organization; waits for the organization keys | Proposed |
| Tenancy | In progress | The organization foundation is in; tables gain `org_id` slice by slice | Under way |
| Cloud executors | Defer | Waits for the dispatch contract and budgets | Proposed |
| Work products | Redesign | As generic deliverables reviewed through task stages, not a port of the Python work-product tools; commit deliverables and revisions are in ([deliverables](deliverables.md)) | Approved |

## Overlaps to merge inside ua-rust

The port itself has copied some duplication. These are tracked the same way.

| Overlap | State |
|---|---|
| Ad-hoc authority checks (human, operator, profile) | One module exists; a ratchet counts what is left |
| Six duplicate-delivery mechanisms, six HTTP clients, three address guards | Planned: one crate for inbound deliveries and guarded outbound calls |
| Raw SQL in tool families, no repository layer | Planned: repository traits in `ua-store`; a ratchet on raw SQL outside it |
| Most of the code living in `ua-tools` | New families go in their own crates; existing ones move out by family |
| Tables without an organization key | A frozen list that may only shrink |

## Tools kept for now

The "not every tool" non-goal does not yet apply to these. The maintainer has
decided to keep them until each has had its own review:

- `horizon2_*` (connector, package and server registration)
- `bug_worker_manage`
- `red_team_qa`
- `synthetic_workflow`

They are not candidates for Drop. Until one is reviewed as a family, its
disposition is Keep or Defer, never Drop.

## Messaging availability and delivery

Differences from the Python hub in `message_send`, `message_list`, and
`message_inbox`:

- **Split availability signals.** `availability` separates `registry_state`
  (`active`, `paused`, `terminated`, `retired`, `unknown`) from heartbeat /
  session `liveness` (`live_session`, `online`, `idle`, `stale`, `offline`,
  `no_heartbeat`, `unknown`), plus `live_session` and `last_seen`.
- **Availability vocabulary.** Active agents with no heartbeat history or of
  kind `cloud` report `availability: "reachable_by_mailbox"` with no
  `delivery_warning`. Stopped agents (`paused`, `terminated`, `retired`) report
  `availability: "unavailable"` with a `delivery_warning`, while durable
  label mail is still accepted (`accepted: true`, unlike the Python hub's
  addressing refusal).
- **Self-explaining delivery object.** `message_send`, `message_list`, and
  `message_inbox` return `delivery` with `mode: "mailbox_pull"`,
  `visible_to_recipient: true` as soon as `state` is `"admitted"`, and a
  state-specific `summary` across `admitted -> read -> acked/answered`.
  `delivery.appended` remains `"no"` (keeping the Python hub's `"yes"`/`"no"`
  wire contract) because this hub does not push-append messages into sessions.

## Consolidated-tool actions (task #2925)

The Python hub's `observability_manage` and `coordination_manage` take some
actions that ua-rust did not have. Each now has a disposition, and each answers
a caller correctly: a ported action runs, an alias runs the tool it names, and
every other one is refused with reason code `action_not_ported` and a message
that names the action, says it is not ported, and names the replacement (or
"no replacement; see docs/parity.md"). The refusals are one table,
`routes::NOT_PORTED`; the "unknown action" message still lists only the
actions that run. This answers the open question below for these actions only,
and only until it is decided.

**Evidence.** The Python hub records no action-level telemetry (its gateway
event log names only the tool), so there is no shadow traffic to count. A
static search for callers stands in for it: the operator's agent
configuration repository, the Python hub's `scripts/`, `packages/` and
`deploy/`, and the installed Claude Code and Hermes skills, excluding tests and
the Python definitions themselves. "Docs only"
means the action is named in documentation and nowhere a client calls it.

A Drop or a Redesign that changes what a person can do is read by the
maintainer before it lands (step 7 above). The maintainer approved every row
below on 2026-12-10 (task #2925, landed in PR #271).

### `observability_manage`

| Action | Disposition | Callers found | Replacement |
|---|---|---|---|
| `heartbeat` | Redesign | Docs only | `agent_heartbeat` (the same arguments), or `session_start`, which doubles as a heartbeat. The write stays out of a read-only tool |
| `anomalies_notify` | Redesign | None | `observability_manage` action `anomalies`, then `notify`: reading and notifying stay two tools with their own gates |
| `runs_in_flight` | Redesign | Docs only | `run_list` (each row's status and lease say whether it is live), or `task_list` with status `doing` |
| `run_history` | Redesign | None (Python scripts call the module, not the action) | `run_list` filtered by `task_id`, `agent` or `kind`, and `run_get` |
| `run_coverage` | Drop | Docs only | None |
| `cost_rollup` | Defer | Docs only | Waits for the billing and usage ledgers (a Redesign, above). A cycle's spend is in `autonomous_cycle_manage` action `get` |
| `budget_status` | Redesign | Docs only | `autonomous_cycle_manage` action `get`: a cycle's budgets and usage |
| `tool_allowance` | Drop | Docs only | None. A rate-limited call is refused with the policy's reason |
| `scorecard` | Drop | Docs only | None. `observability_manage` action `performance` gives per-caller call and error counts |
| `eval_suites` | Drop | Docs only | None |
| `eval_record` | Drop | Docs only | None |

### `coordination_manage`

| Action | Disposition | Callers found | Replacement |
|---|---|---|---|
| `handoff_ground` | Keep | One: the Hermes `unified-agent-hub` skill tells agents to ground a handoff with it | Ported; see below |
| `dependency_list`, `dependency_add`, `dependency_remove` | Merge | None | The standalone tools of the same names, run on `params` and gated under those names |
| `handoff_list`, `lineage` | Merge | None | The standalone tools of the same names, as above |
| `handoff` | Merge | None | A full governed call of the `handoff` tool, so `delegate`'s profile entry, policy rules and approval gate apply |
| `approval_ledger_poll` | Redesign | A Hermes reference doc and the Python docs only | The GitHub poller under `ua serve` (`github_poll_interval_s`); `approval_pending` lists open approvals |
| `approval_ledger_rerequest` | Drop | A Hermes reference doc and the Python docs only | `approval_pending` to find the approval. The Python hub's Approval Ledger connector is not ported |
| `team_up`, `team_list`, `team_seat`, `team_spec_commit` | Defer | Docs only | Waits for the team work in task #2682. The `agent_roster` setting and `agent_list` cover the roster |
| `team_snapshot`, `team_snapshots`, `team_restore_preview`, `team_restore` | Defer | Docs only | Waits for task #2682, as above |
| `panel_open`, `panel_list`, `panel_get`, `panel_answer`, `panel_reveal`, `panel_decide`, `panel_cancel` | Drop | None | None |
| `friction_report`, `friction_rollup`, `friction_accept`, `friction_claim_fixed`, `friction_recheck` | Drop | None | None |

### Differences in `handoff_ground`

It keeps the Python report: `verdict` (`verified`, `mismatch` or
`insufficient`), `reasons`, `high_risk` and `high_risk_met`, `authorization`,
`authorization_checked` (always false) and `authorization_reference`, and per
claim `tier`, `checked`, `reference` and `verdict`. The rules are the same: a
resolver checks the reference, never the sender's `claim`; a high-risk
`next_action` needs a verified T0 or T1 claim; a handoff that says an approval
was given is never `verified`; at most 15 resolver calls. What differs:

- **Records nothing.** It writes no `agent.message.grounding` event, so the
  mismatch rate is not measured here. Adding it is a follow-up if that number
  is wanted. Its one write: with `session_id`, reading the message is that
  session's heartbeat (as in `message_list`), so that call runs in a write
  transaction.
- **A person's message is T0 only when it was sent verified.** A cited
  message sent under a person's label is T0 only when the payload's
  `sender_verified` is true; an unverified caller may send under any label, so
  its message is T2 and does not meet the high-risk rule. The Python hub gave
  T0 to any message whose sender label was a person's.
- **An unrecognised `expect` is `insufficient`.** For a PR, `expect` must be
  a state (`open`, `merged`, `closed`) or a head SHA; for a CI run, a
  conclusion (`success`, `failure`, `cancelled`, `skipped`, `neutral`,
  `timed_out`), and an empty one means `success`. Anything else ("approved",
  "passing") is `insufficient` with a detail naming it. Message, commit and
  doc claims check existence only, so any `expect` on them is `insufficient`.
  The Python hub skipped the comparison and verified the claim on the
  reference's existence.
- **`high_risk_met` is false when any claim is a `mismatch`.** The Python hub
  set it from the strongest verified claim alone, so a report whose overall
  verdict was `mismatch` could still say the high-risk rule was met.
- **`next_action` is read for an approval claim.** "merge PR 12, operator
  approved" is `authorization: "not_checked"`. The Python hub read only
  `why`, `done` and the evidence items. A plan that only mentions an approval
  ("get it approved") reads as a claim too, which only lowers the verdict.
- **A 404 is `insufficient`.** GitHub answers 404 both for a PR or run that
  does not exist and for a private repository the token cannot see, so it is
  not evidence of absence. A 422 for a SHA GitHub cannot resolve stays
  `mismatch`, as in the Python hub, which treated both as missing.
- **GitHub through the hub's client.** Commits, PRs and CI runs are read with
  the organization's own token and only for a repository bound to one of its
  projects (`project_repo_bind`). With no binding or no token the claim is
  `insufficient`, never a guess. The Python hub ran `gh` for any repository.
- **No local checkout.** A commit claim without a repository is
  `insufficient`; the Python hub looked in local checkouts.
- **Notes need read access.** A `doc` claim is checked only when the caller's
  profile may call `vault_read` (a vault path) or `memory_get`
  (`memory:<id>`); otherwise it is `insufficient`. Only the profile is
  checked: policy rules and `approval_tools` that would gate those tools are
  not, so a note a policy rule would refuse can still be confirmed to exist.
- **Tasks are an existence check within the organization.** A `task` claim
  reads any task in the caller's organization with no profile check, so it
  says whether a task id exists there and its status, whatever the caller's
  profile.

## Open question for the maintainer

Should a dropped tool keep answering for one release with a clear refusal that
names its replacement, or simply not exist? This is not decided yet.
