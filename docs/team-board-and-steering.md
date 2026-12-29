# Team Gist Board, Generation Rotation, and Event-Driven Steering (Design)

> **Status.** Design for epic #3191 (four ordered slices: #3192, #3193, #3194,
> #3195). Slices 1 (#3192, Mission Gist Board), 2 (#3193, Token-Count Budgets,
> Mission Rollups, and Pi/ACP Usage Parsers), 3 (#3194, Atomic Worker
> Generation Rotation), and 4 v1 (#3195, Nudge-Only Event-Driven Steering
> Reactor) are implemented. Cancel/halt steering rules (`silence_watchdog`,
> `duplicate_claim_guard` halt) are deferred to a later slice with their own
> owner approval.

## 1. Purpose

`ua-rust` already provides governed tool execution, tenant isolation, a
hash-chained audit ledger, long-term memory (`ua-memory`), a cost ledger with
budget hard-stops (`ua-cost`, [cost-ledger.md](cost-ledger.md)), task workflow
continuity ([continuity.md](continuity.md)), and remote node execution
([nodes.md](nodes.md)).

When several agents collaborate on one repository or epic across heterogeneous
harnesses, four coordination gaps remain (drawn from the multi-agent patterns
explored by decentralized harnesses such as Agensh v1.5 and DeLM-style shared
context, adapted natively to `ua-rust`'s single-hub security model):

1. **High-signal, low-token team working memory (Slice 1, #3192):** Long-term
   memory (`ua-memory`) stores durable notes, while `task_workflow` holds one
   claimant's resume capsule. Parallel workers also need a compact, typed,
   mission-scoped **gist board** (`FACT`, `OBSERVED`, `FAIL`, `CLAIM`,
   `PATCH_SUMMARY`, `SUGGESTION`, `ONBOARD`, `RETIRE`) with strict character
   caps, write-time evidence validation, code-anchor deduplication, expiring
   claims, boolean grep, and on-demand detail unfold (`G<n>`).
2. **Proactive token-count budgets and mission rollups (Slice 2, #3193):**
   `ua-cost` (S1–S4) enforces dollar (`cost_microusd`) limits and tracks tokens
   separately, but subscription-billed harnesses carry `0` micro-USD cost.
   Adding optional `limit_tokens` ceilings, mission/subtree rollups, and
   Pi/ACP structured usage parsers lets operators bound multi-agent runs
   regardless of billing model.
3. **Atomic worker generation rotation (Slice 3, #3194):** Long sessions
   degrade from context bloat. Composing existing `session_handoff_seal`,
   per-run session credentials (`uas_...`), and node/harness dispatch into one
   atomic `session_rotate` boundary lets a worker retire cleanly, revoke its
   credential, and wake generation `N+1` with only the compressed board and
   workflow capsule.
4. **Built-in, non-executing event steering (Slice 4, #3195):** Rather than
   allowing arbitrary script execution in skills (forbidden by
   [skills.md](skills.md)), `ua-server` can run opt-in, compiled Rust steering
   handlers subscribed to `event_log` and timers (`silence_watchdog`,
   `idle_watchdog`, `publish_nudge`, `duplicate_claim_guard`).

## 2. Alignment with Design Principles

Every slice preserves [design-principles.md](design-principles.md):

- **One call path (#1):** All board reads/writes, budget updates, rotations,
  and steering actions execute through `Registry::call`.
- **Authority from identity (#2):** Every board entry and rotation attributes
  to the verified principal `(principal_kind, principal_id)` and records
  `actor: {org_id, kind, id}` on the ledger; never keys SQL lookups on mutable
  agent labels (`crates/ua-store/tests/it/label_key_guard.rs`).
- **One mechanism per concern (#3):** Slice 1 reuses `ua-store`, `event_log`,
  and `session_packet`. Slice 2 extends `ua-cost` and `dispatch_run_halts`.
  Slice 3 composes `session_handoff_seal`, `session_credentials`, and
  `dispatch`/`node_queue`. Slice 4 reacts to `event_log` through existing
  cancellation and wake routes. No Gitea, Mattermost, or secondary database is
  introduced.
- **Provable history (#4):** Every board write appends an `agent.board.posted`
  ledger row in the same `BEGIN IMMEDIATE` transaction, exporting only
  structured metadata (no free text) in clear evidence bundles.
- **Tenant-aware from the start (#5):** Every new table carries
  `org_id NOT NULL REFERENCES orgs(id)`, has generated organization triggers
  and no-move guards (`ua_store::org::tenant_part`), and ships with two-org
  isolation tests.
- **Fail closed (#6) & no arbitrary execution:** Deterministic write-time
  validation rejects placeholder evidence without running external commands.
  Steering rules are compiled Rust handlers, off by default per organization.
- **SQL boundary (#7):** All SQL lives in `ua-store` (`crates/ua-store/tests/it/sql_guard.rs`).

---

## 3. Slice 1: Mission Gist Board (#3192)

### 3.1 Schema (`board.v1` + `organization.v1.board`)

One append-only tenant table `board_entries` in `ua_store::board` (plus
`organization.v1.board` via `ua_store::org::tenant_part`):

```sql
CREATE TABLE IF NOT EXISTS board_entries (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL REFERENCES orgs(id),
    board_id        TEXT NOT NULL,
    entry_seq       INTEGER NOT NULL CHECK (entry_seq >= 1),
    task_id         INTEGER,
    principal_kind  TEXT NOT NULL CHECK (principal_kind IN ('agent','node','user','system')),
    principal_id    TEXT NOT NULL,
    agent_label     TEXT NOT NULL,
    entry_type      TEXT NOT NULL CHECK (entry_type IN (
        'FACT','OBSERVED','FAIL','CLAIM','PATCH_SUMMARY','SUGGESTION','ONBOARD','RETIRE'
    )),
    content         TEXT NOT NULL,
    detail          TEXT,
    work_label      TEXT,
    expires_at      TEXT,
    created_at      TEXT NOT NULL,
    ledger_ulid     TEXT NOT NULL,
    UNIQUE (org_id, board_id, entry_seq)
);
```

Append-only `BEFORE UPDATE` and `BEFORE DELETE` triggers preserve full audit
history for grep and unfold (`G<entry_seq>`). All live-view semantics
(claim expiry, patch replacement, failure invalidation, and code-anchor
folding) are computed deterministically over the board's recent window (up to
2,000 entries per board).

**Board naming and task binding:**

- `board_id` is an explicit identifier matching `^[A-Za-z0-9._:-]{1,128}$`
  (for example `task:42` or `mission:alpha`).
- When `task_id` is supplied without `board_id`, `board_id` defaults to
  `task:<task_id>`. When both are supplied, `board_id` must equal
  `task:<task_id>` (mismatched pairs are refused so task-bound entries cannot
  land on an unrelated board).
- When `task_id` is supplied, the hub verifies the task exists in the caller's
  organization before writing or reading; a foreign task answers identically
  to a missing task (`not_found`).

### 3.2 Entry Types, Caps, and Deterministic Verification

| Type | Max `content` chars | Semantics |
|---|---:|---|
| `FACT` | 100 | Verified durable invariant or codebase fact. |
| `OBSERVED` | 100 | Runtime or build observation. |
| `FAIL` | 100 | Observed failure; when carrying `work_label`, invalidates that principal's latest `PATCH_SUMMARY` for the same `work_label` and increments its local failure count. |
| `CLAIM` | 100 | Active work claim; carries `expires_at` (default TTL 3,600 s, bounded to `1..=86_400` s). Expired claims disappear from live `board_read` snapshots while remaining searchable via `board_grep`. |
| `PATCH_SUMMARY` | 300 | Candidate change summary; **must** contain an `evidence=` pipe-separated field (`change=... | evidence=...`) with concrete verification wording. |
| `SUGGESTION` | 300 | Proposed improvement for an area owned by another worker; **must** contain a non-placeholder `evidence=` field. |
| `ONBOARD` | 100 | Lifecycle marker emitted when a worker joins a board (retained even when text repeats). |
| `RETIRE` | 100 | Lifecycle marker emitted when a worker retires from a board (retained even when text repeats). |

**Deterministic validation rules:**

- Reject empty content, placeholder-only strings (`(none)`, `none`, `-`, `—`),
  or content exceeding the type's Unicode character cap.
- Optional `detail` (arbitrary fuller trace/diff context unfolded via `G<n>`)
  is capped at **64 KiB** (65,536 bytes).
- For `PATCH_SUMMARY` and `SUGGESTION`, extract the pipe-delimited `evidence=`
  field and fail closed if missing, empty, or matching placeholder phrases
  (`tbd`, `pending`, `not verified`, `unverified`, `should work`,
  `should pass`, `looks right`, `looks correct`, `seems to work`,
  `to be verified`, `will verify`, `n/a`).
- Verification is strictly deterministic text checking; the hub never executes
  commands named in `evidence=`.
- Secret hygiene: `board_id` and `work_label` refuse credential-shaped inputs;
  `content` and `detail` are scrubbed with `ua_core::redact::redact_secrets`
  before storage (and defensively on read/packet projection), and the top-level
  `board_read` response (covering `rendered`) as well as every agent-authored
  board entry returned by `board_read`, `board_grep`, `board_unfold`, and
  `session_packet` carries the `mark_untrusted` trust envelope.

### 3.3 Live View Projection, Folding, and Unfold

`board_read` computes a bounded, prompt-ready snapshot over the board's recent
entries (up to 2,000 rows):

1. **Claim expiry:** Filter out `CLAIM` rows whose `expires_at <= now`.
2. **Patch lifecycle:** For each `(principal_kind, principal_id, work_label)`,
   keep the latest `PATCH_SUMMARY` in the live view, stamp
   `verified_checkpoint: true` when `evidence=` contains concrete pass wording
   without weak qualifiers, and mark `invalidated_by_fail: true` (with
   `local_failures`) if a subsequent `FAIL` from the same principal and
   `work_label` followed it.
3. **Conservative deduplication (`(xN)`):** Fold duplicate `FACT`, `OBSERVED`,
   `FAIL`, and `SUGGESTION` entries when either:
   - `(entry_type, whitespace-normalized content)` matches exactly, or
   - Both entries share a strong **code anchor**: `(file + symbol)`,
     `(file + line)`, `(file + test)`, or `(error_type + file|line|test)`.
     A bare test name alone is never treated as an anchor.
   `CLAIM`, `PATCH_SUMMARY`, `ONBOARD`, and `RETIRE` entries are never folded
   across principals.
4. **Unfold handles (`G<n>`):** Every row with non-null `detail` carries
   `handle: "G<entry_seq>"`. Agents call `board_unfold(board_id, handle)` (or
   `entry_seq`) to fetch the stored detail on demand without bloating every
   turn's snapshot.

### 3.4 Boolean Grep (`board_grep`)

`board_grep` searches full append-only board history (including expired claims
and superseded patch summaries) within `org_id` + `board_id`:

- Supports `&` (AND, higher precedence), `|` (OR), parentheses `(...)` up to
  nesting depth 32, and backslash escapes (`\&`, `\|`, `\(`, `\)`, `\\`).
  When `include_detail` is `true`, each leaf term matches against either
  `content` or `detail`, so `a & b` matches across both fields.
- Streams rows newest-first from the indexed static query on
  `(org_id, board_id, entry_seq)` in `ua_store::board` (capped at 5,000 scanned
  rows per call, returning `scanned` and `truncated`) and evaluates the parsed
  boolean AST case-insensitively without assembling dynamic SQL (keeping
  `sql_guard` clean).
- Optional `types` filter accepts a flat separator list (`FAIL|FACT`,
  `OBSERVED,CLAIM`), rejecting parentheses or unknown types.

### 3.5 Governed Tools and `session_packet` Integration

Four tools registered in `ua-tools` (`families/board`):

| Tool | Profiles | Behavior |
|---|---|---|
| `board_post` | `developer`, `lead`, `coordinator`, `operator` (denied to `reviewer`, `research`, `public`, `acp-session`) | Validate, insert into `board_entries`, append `agent.board.posted` in the same `BEGIN IMMEDIATE` transaction. |
| `board_read` | Above + `reviewer`, `research` | Return live snapshot (`active_claims`, `patches`, `suggestions`, `findings`, `lifecycle`, compact `rendered` markdown, counts). |
| `board_grep` | Above + `reviewer`, `research` | Parameterized boolean search over full board history in the caller's org. |
| `board_unfold` | Above + `reviewer`, `research` | Return full `detail` for `G<n>` / `entry_seq` in the caller's org. |

**`session_packet` projection:** When `session_packet` builds a resume packet
for `task_id`, it checks for a board at `task:<task_id>` in the caller's org.
If entries exist, `packet["board"]` includes a compact summary (active claims,
latest patch statuses, and most recent folded findings, capped and trimmed by
`bound_packet` inside the existing 16 KiB packet budget). When no entries exist,
`packet["board"]` is `null` so existing callers see no bloat.

### 3.6 Ledger & Evidence Bundle Export

`agent.board.posted` carries strictly structured metadata—never `content` or
`detail`—so it exports cleanly in clear evidence bundles:

- `org_id` (`Label`), `board_id` (`Id`), `entry_id` (`Ulid`),
  `entry_seq` (`Int`), `entry_type` (`Enum`), `task_id` (`Int`, optional),
  `has_detail` (`Bool`), `actor` (`Actor`).

---

## 4. Slice 2: Token-Count Budgets & Mission Rollups on `ua-cost` (#3193)

`ua-cost` ([cost-ledger.md](cost-ledger.md)) already provides append-only
`cost_events`, `policy.yaml` `budgets:`, `budget_status`, operator overrides,
`dispatch_run_halts`, and Claude/Codex/Antigravity usage parsers. Slice 2
implements three targeted extensions without adding a new metering daemon:

1. **Optional `limit_tokens` on `budgets:` rules:** Each budget rule in
   `policy.yaml` may specify `limit_usd`, `limit_tokens`, or both (fail-closed
   if neither is set; `run_reserve_usd` requires `limit_usd`). `limit_tokens`
   evaluates `input_tokens + output_tokens` across all billing classes
   (including `subscription` and `local` runs carrying `0` micro-USD) —
   `cache_read_tokens`, `cache_write_tokens`, and `reasoning_tokens` are stored
   as breakdown columns already accounted for in `input_tokens` / `output_tokens`
   (normalized at parse time when a harness reports them outside `input`/`output`)
   so they are never double-counted — reusing the exact same deduplicated
   `agent.budget.warning`, `agent.budget.blocked`, `agent.budget.run_stop`, and
   `dispatch_run_halts` enforcement across `task_claim`,
   `task_update(status="doing")`, `dispatch_task`, `dispatch_resume`,
   `node_dispatch`, and `cost_record`. Token-blocked refusals return
   `override_tool: null` and direct operators to raise `limit_tokens` in
   `policy.yaml` (since `budget_override_request` grants USD headroom only).
2. **Mission/subtree rollups and budgets:** `cost_rollup` (and `GET /api/costs`)
   and `budget_status` accept `task_id` plus `include_descendants: true` to
   aggregate across a root task and all of its `parent_id` descendants in the
   caller's organization (`ua_store::cost_events::task_subtree_ids`). `scope: task`
   budget rules may also set `include_descendants: true` so every child task in
   a mission resolves to its organization-local mission root and shares one
   deduplicated budget ceiling.
3. **Pi and ACP usage parsers:** `ua-cost::usage` (`HarnessKind::Pi`,
   `HarnessKind::Acp`, `parse_pi_jsonl`, `parse_acp_jsonl`, `StreamUsageParser`,
   and `ParsedUsage::from_receipt_json`) ingests Pi (`--mode json`) event
   streams (`session`, `message_end`, `turn_end`, `agent_end` without double
   counting) and ACP JSON-RPC 2.0 / relay usage events (`session/update`
   `usage_update` and `session/prompt` `result.usage` / USD `cost`), failing
   closed on non-USD currencies or aborted/cancelled turns.

---

## 5. Slice 3: Atomic Worker Generation Rotation (#3194)

Compose existing continuity, mission board, lineage, and credential primitives
into a single governed `coordination_manage(action="session_rotate")` transition
backed by schema part `sessions.v2.lineage` (`ua_store::sessions`):

1. **Schema (`sessions.v2.lineage`):** Additive `parent_session_id TEXT
   REFERENCES agent_sessions(id)` and `generation INTEGER NOT NULL DEFAULT 1
   CHECK (generation >= 1)` columns on `agent_sessions`, an org-scoped
   `idx_agent_sessions_parent` index, self-parenting refusal triggers
   (`agent_sessions_parent_not_self_insert` / `_update`), and cross-organization
   parent refusal triggers (`agent_sessions_org_parent_session` / `_update`).
2. **Preconditions and authorization:**
   - Caller must be a full verified agent owning the active session (matched by
     immutable `agent_id` when present) or hold organization `Operator` /
     `LifecycleOperator` authority, in the session's own organization (foreign
     sessions answer `not_found`).
   - `Profile::Research` is refused by the registry's profile action gate
     (`action_denied`, as `session_rotate` is not in `RESEARCH_ALLOWED_ACTIONS`),
     and `uas_...` session credentials are refused in v1
     (`session_tool_unscoped` / `session_credential_forbidden`) so
     `SessionGrant` is never widened.
   - Any explicitly named `item_id` or `run_id` is verified to exist in the
     caller's organization and match the rotating session's agent and task, and
     rotation acts only on that named target. When neither is named on a
     task-bound session, live `node_dispatch` and `dispatch_runs` rows for the
     organization, task, and agent are resolved directly: a single unambiguous
     target is acted on, while multiple live targets are refused with the
     conflicting ids listed.
3. **Atomic commit (`BEGIN IMMEDIATE`):**
   - Append a `RETIRE` gist to the task/mission board (when `board_id` is given
     or `task:<task_id>` already has entries).
   - Seal a session handoff note (either sealing an existing draft `note_id` on
     that session or creating and sealing a new handoff note anchored to the
     task's `task_workflow.head_sha` and latest `deliverable_revisions` row,
     discarding/superseding prior pending notes through the existing
     `agent.lifecycle.handoff` path).
   - Close generation `N` (`status = 'completed'`, `exit_status = 'rotated'`)
     and insert generation `N + 1` (`status = 'starting'`,
     `parent_session_id = gen_n`, `generation = N + 1`) while preserving task
     claim ownership (`tasks.claimed_by` / `claimed_by_id`, `status = 'doing'`).
   - For a bound `node_dispatch` item: a `queued` item transitions straight to
     `cancelled` (`cancel_requested = 1`, `completed_at = now`, dropping open
     follow-ups), while a `claimed` item sets `cancel_requested = 1` and stays
     `claimed` so the node's next heartbeat receives the cancel signal and stops
     generation `N` (while `mint_tx` refuses any re-mint); all active
     generation-`N` `kind = 'node'` credentials are revoked immediately with
     `revoke_reason = "session_rotated"`.
   - For a bound live `dispatch_runs` row: record cancellation intent
     (`termination_outcome = 'requested'`) through `dispatch::transition` and
     `record_transition`, raise a run-scoped halt in `dispatch_run_halts`
     (`reason = "session_rotated"`), and revoke all active generation-`N`
     `kind = 'dispatch'` credentials immediately (`revoke_reason = "session_rotated"`),
     blocking `mint_for_run` re-minting without prematurely claiming cessation.
   - Append `agent.session.rotated` to the organization's ledger partition with
     strictly structured ids, generation integers, counts, and hex digests
     (clear export allow-list in `ua-store::evidence_bundle::export_schema`,
     zero free text or credentials).
4. **Post-commit and generation `N + 1` resume:**
   - For any live dispatch run recorded as `requested`, stop the process via
     `dispatch::executor::terminate` (or `node_queue::cancel_for_run` for a
     node-routed run), classify the stop result through
     `dispatch::classify_termination`, and finalize through
     `dispatch::finalize_cancellation_with_class` (recording the receipt,
     settling `tasks.current_run_id`, and keeping the task's live slot held if
     cessation is `unknown`). Best-effort error handling logs only `run_id` and
     outcome/error without credentials and never reverts the committed rotation.
   - `session_rotate` never mints, stores, logs, or returns a plaintext
     `uas_...` token; generation `N + 1`'s runner mints its fresh credential
     through the existing `node_session_credential` or `mint_for_run` paths.
   - Because `SessionGrant::narrow` forbids `session_id` on `session_packet`
     for `uas_...` credentials, `session_packet` (when `session_id` is omitted
     on a rotated task) walks rotated lineage newest-first by rotation time and
     returns the first sealed handoff note the caller is authorized to read
     under `recover_note` (preserving each agent's own handoff after task
     handoffs, hiding inaccessible notes from other same-org agents, omitting
     the `rotation` section for unrotated tasks, and staying inside
     `PACKET_BYTE_LIMIT`).

---

## 6. Slice 4: Built-In Event-Driven Steering Reactor (#3195)

Preserve [skills.md](skills.md)'s no-arbitrary-code-execution trust rule by
implementing steering rules as compiled Rust handlers in `ua-server`
(`ua_server::steering`) backed by SQLite state in `ua-store`
(`ua_store::steering`), rather than user-supplied scripts.

### 6.1 v1 Scope (Nudge-Only)

Slice 4 v1 ships strictly nudge-only steering with zero new tool names and no
`profiles.json` changes:

- **Opt-in per organization (`organization.v2.steering`):** All rules are off
  by default on `orgs` (`steering_idle_watchdog = false`,
  `steering_idle_window_secs = 900`, `steering_publish_nudge = false`,
  `steering_max_nudges_per_claim = 3`). Mutations go through existing
  `org_settings_update` (`org_owner`-only, always human-approval-gated,
  appending `agent.org.settings`).
- **Handlers shipped in v1:**
  - `idle_watchdog`: sends a `message_send(act="request", expects_reply=true)`
    nudge via `Registry::call` to a claimed `doing` worker whose task has had
    no `tasks.claimed_at` / `tasks.updated_at` / `task_workflow.updated_at` /
    non-system `board_entries` activity within `steering_idle_window_secs`.
    Trigger mail flows naturally through `wake.rs`'s existing idle-session wake
    gates (opt-in, human grant, decline, floor, hourly cap, breaker).
  - `publish_nudge`: sends a `message_send(act="inform", expects_reply=false)`
    notice via `Registry::call` when a task-bound session ends (`completed`,
    `failed`, or `abandoned`, excluding `exit_status = 'rotated'`) without a
    `task_workflow` update or non-system mission board entry during that
    session.
- **Deferred (not in v1):** `silence_watchdog` and `duplicate_claim_guard`
  halt/cancel paths are explicitly excluded from v1 and require a separate
  owner decision (using #3194's stop-confirmation sequence). v1 never calls
  `node_item_cancel` or `dispatch_cancel`.
- **Org-bound system caller & narrow grant:** Each enabled organization runs
  under `ua_tools::families::steering::reactor_caller(org_id)`
  (`ActorKind::System`, `label = "steering-reactor"`), restricted inside
  `Registry::admit` by `steering::grant_refusal` to only `message_send`
  (`request`/`inform`, no role addressing or sender spoofing) and `board_post`
  (`OBSERVED`). It cannot read or touch another organization, cancel work, or
  widen its own settings.
- **Restart deduplication, per-claim cap, and no self-trigger:**
  - `steering_nudges` (`steering.v1` + `organization.v1.steering`) persists
    `UNIQUE (org_id, rule, subject, window_start)` in SQLite so replaying the
    same window across a hub restart never sends a second nudge.
  - Per-worker-per-claim cap (`steering_max_nudges_per_claim`, `1..=20`,
    default `3`) counts nudges per `(org_id, rule, worker_key, claim_key)`
    keyed on `(task_id, ownership_generation, claimed_at)` so an idle worker
    stays quiet after the cap until the claim changes.
  - Every recorded nudge appends `agent.steering.nudge` (clear export schema
    in `ua-store::evidence_bundle::export_schema`, zero free text) carrying
    `steering_reactor: true` and `reactor_marker: "steering_reactor"`;
    `steering::is_reactor_event` ignores all reactor-authored events so the
    reactor never self-triggers.

---

## 7. Acceptance & Factory Scenario Alignment

Each slice must satisfy two-organization isolation (`org-a` vs. `org-b` cannot
read, grep, unfold, or observe existence/counts of another org's board, budgets,
rotations, or steering actions) and pass all repository guards (`sql_guard`,
`label_key_guard`, `org_guard`, `schema_part_names`, `vocab-check.sh`,
`docs-hygiene-check.sh`, `changelog-gate.sh`).

Future `factory_scenario.rs` checks (tracked alongside
[software-factory-status.md](software-factory-status.md)):

- `team.board-shared-across-harnesses`: two verified harnesses share `CLAIM`,
  `FACT`, and `PATCH_SUMMARY` gists on `task:<id>` and retrieve them via
  `session_packet` and `board_unfold`.
- `team.board-isolated-by-org`: a second-organization caller receives empty
  reads/greps and `not_found` on unfold for the first org's board.
- `team.rotation-revokes-prior-credential` (Slice 3): after `session_rotate`,
  generation 1's `uas_...` token is refused while generation 2 reads the sealed
  handoff and board snapshot.
