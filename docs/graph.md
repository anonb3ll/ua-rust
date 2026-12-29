# Graph store

Status: **C0 (this document), C1 (the store, its governed tools and the
benchmark harness), C2 (core consumer cutovers through `#2717` Slice S1), and
C3 are implemented on `main`**. Scope: track C, slice C0 (#2717). This document
was the review gate for the shared graph store before code landed; it stays the
design of record, and a change to a landed shape goes through a ruling here
before it goes into code.
Its companions are [organization.md](organization.md), [memory.md](memory.md),
[deliverables.md](deliverables.md), and [evidence-export.md](evidence-export.md).
The knowledge layer built on this store (entities, facts, ontology,
extraction and graph retrieval) is designed in
[knowledge-graph.md](knowledge-graph.md).

C2 progress: slice 1 (domain-only node and edge-weight updates), C2a
(`task_dependencies` on `depends_on` edges, all organizations via
`tasks.v3.depends_on_graph` + `tasks.v4.depends_on_graph_all_orgs`), C2b
(`task_goal_links` on `serves_goal` edges, all organizations via
`goals.v3.serves_goal_graph` + `goals.v4.serves_goal_graph_all_orgs`,
[C2 slice b](#c2-slice-b-task_goal_links--serves_goal)), C2c (`memory_note`
live visibility join on `memory.scope.v1`), vault `links_to` indexing
(`vault_note` / `links_to` projection + `vault_query` over mirrored links with
disk-walk fallback; task #3146 Slice 1), the knowledge layer (`kg.v1`–`kg.v4`
and K5 Slice 2 `memory_entity` -> `refers_to` projection; #3142/#3147), and
C3 (`docs/workflow-graph.md`, C3a–C3d workflow graph runner) have landed on
`main`, closing `#2717`. Under `#3257`, `ua kg bench` extraction (S3) and
derived `GET /api/platform/provenance-graph` (S2, zero-schema read model over
`evidence_report`, where `scope_hash` is query-identifying only without org and
`canonical_hash` covers sorted graph content per Python parity) have landed;
lineage mirrors, `live_edge_counters`, and `team_specs` topology remain tracked
there.

## Why one graph store

Today relationships in ua-rust live in separate, domain-private tables and
ad-hoc code paths:

- `task_dependencies` (`crates/ua-tools/src/families/core_schema.rs`) holds the
  task prerequisite DAG and runs its own recursive CTE cycle check in
  `crates/ua-tools/src/families/tasks/graph.rs`.
- `task_goal_links` and `goals.parent_goal_id`
  (`crates/ua-tools/src/families/tasks/mod.rs`, `tasks/goals.rs`) hold the goal
  why-chain and the single goal each task serves. (C2 slice b and `#2717`
  Slice S1 moved all organizations' links onto `serves_goal` edges and froze
  `task_goal_links`; see
  [C2 slice b](#c2-slice-b-task_goal_links--serves_goal).)
- `graph_canvas_scenes` and `graph_canvas_revisions`
  (`crates/ua-tools/src/families/graph.rs`) store Excalidraw scenes and parse
  them into task and dependency **suggestions** only; it is not an edge store.
- `vault_query` (`crates/ua-tools/src/families/vault/query.rs`) reads every
  markdown note under the vault path from disk on every query, extracts
  `[[wikilinks]]`, and runs Personalized PageRank in memory.
- `memory_entities` and `memory_links` landed in `ua-memory` under
  `memory.links.v1` (#3055) for Memory v2's entity/link store and are
  projected into `ua-graph` (`memory_entity` nodes + `refers_to` edges) by
  K5 Slice 2 (`crates/ua-graph/src/projection.rs`, #3147); see amended
  [Ruling 1](#architectural-rulings-with-memorymd-resolved-in-c0) below.
- Landed and follow-up consumers: the dependency-driven workflow runner
  (track C3, [workflow-graph.md](workflow-graph.md)) has landed; team-spec
  topology edges ([organization.md](organization.md), blocked on
  `organization.v3`) and derived provenance graph / operational lineage
  mirrors ([evidence-export.md](evidence-export.md), track G3) are tracked
  under `#3257`.

Adding another bespoke edge table per subsystem would duplicate tenant fencing,
visibility enforcement, traversal bounds, and provenance rules. This design
specifies **one shared graph store** — a new workspace crate (`ua-graph`) backed
by `GraphRepo` on SQLite — that carries typed, tenant-scoped, provenance-bearing
edges with temporal validity and hard traversal bounds.

**Slice boundary.** C0 is this document. C1 builds the store, schema,
governed tools, and benchmark floor without rewriting any existing consumer.
Consumer migrations happen one subsystem at a time in C2.

## Data model

### Canonical node identity

Every node lives in `graph_nodes`, scoped to one organization (`org_id`), with:

- an immutable surrogate primary key `id` (ULID) used by all `graph_edges`
  endpoints, and
- a unique domain key `(org_id, kind, external_id)` where `external_id` is the
  domain object's immutable identifier (never a mutable display label).

Using a surrogate `id` plus `(org_id, kind, external_id)` keeps edge joins
uniform across integer IDs (`tasks`), ULIDs (`plans`, `workflow_runs`), content
hashes (`skill_versions`, `deliverable_revisions`), and normalized entity keys,
while letting display labels change (for example an agent rename or a vault note
move) without rewriting edges.

**`display_label` rule:** `graph_nodes.display_label` is display-only metadata
— it is **never an identity**, **never a join key**, and **never written to the
default ledger for another organization** (redacted to `null` under
`ORG-EVENT-DEFAULT`, matching `external_id` and `meta_json`).

### Node kinds

`graph_nodes.kind` is a closed, versioned set enforced by a SQLite `CHECK`
constraint and a Rust enum in `ua-graph`:

| Kind | `external_id` format | Sub-org visibility | Notes |
| --- | --- | --- | --- |
| `agent` | Immutable agent ID (see [Identity transition](#provenance-and-temporal-validity)) | `org` | Never keyed by mutable agent label. |
| `person` | Immutable user ID (`users.id`) | `org` | Never keyed by mutable human label. |
| `skill` | Content-addressed skill version ID or `(name, version)` key | `org` | Feeds skill assignment and execution lineage. |
| `memory_note` | `memory.id` | `private` / `team` / `org` | Authoritative visibility lives in `memory` ([memory.md](memory.md) §3, `memory.scope.v1` / `#2847`, which holds `private` and `org` today; `team` waits for `memory.scope.v2`); `graph_nodes` visibility columns act as a pre-filter only (see [the ruling](#ruling--memory_note-visibility-is-read-from-memory-2026-11-30)). |
| `memory_entity` | `<entity_kind>:<normalized_value>` | Derived from referencing notes | `entity_kind` in `task`, `branch`, `project`, `service`, `agent`, `wikilink` ([memory.md](memory.md) §4). |
| `task` | Decimal `tasks.id` | `org` (extensible) | Tasks stay org-local ([organization.md](organization.md), Decision 3). |
| `goal` | Decimal `goals.id` | `org` | Supports `serves_goal` and `goal_parent` why-chains. |
| `plan` | `plans.id` | `org` | Planning record; steps addressed on `plans` unless promoted. |
| `run` | `<run_kind>:<id>` (`dispatch`, `workflow`, `session`, `node`, `tool_call`) | `org` (or seat-observed) | Unifies execution attempts across dispatch, workflows, sessions, and nodes. |
| `deliverable` | `<deliverable_id>` or `<deliverable_id>:rev:<rev_no>` | `org` | Immutable artifact or revision ([deliverables.md](deliverables.md)). |
| `vault_note` | Normalized vault-relative path (or stable note ID once vault ingest lands) | `org` (default org while vault is default-only) | Markdown notes linked by `[[wikilinks]]`. |
| `approval` | Decimal `approvals.id` | `org` | Extension point for compliance provenance (track G3). |
| `policy_revision` | Policy revision ID / digest | `org` | Extension point for compliance provenance (track G3). |

### Typed edge kinds

`graph_edges.kind` is also a closed, versioned set. Arbitrary caller-chosen edge
strings are refused so typos cannot split traversals and structural invariants
remain enforceable.

| Edge kind | Source → Target | Direction | Cardinality | Invariants | Lifecycle class | Authoritative writer |
| --- | --- | --- | --- | --- | --- | --- |
| `depends_on` | `task → task` | Directed (dependent waits on prerequisite) | M:N | Acyclic, no self-loop | Topical | `tasks` (`dependency_add` / `dependency_remove`) |
| `subtask_of` | `task → task` | Directed (child → parent) | N:1 | Acyclic tree, no self-loop | Topical | `tasks` (projection of `tasks.parent_id`) |
| `serves_goal` | `task → goal` | Directed (task serves goal) | N:1 | At most one live edge per task | Topical | `tasks` (`goal_manage`) |
| `goal_parent` | `goal → goal` | Directed (child → parent) | N:1 | Acyclic, max depth 8, no self-loop | Topical | `tasks` (projection of `goals.parent_goal_id`) |
| `plan_tracks` | `plan → task` | Directed | M:N | — | Topical | `plans` or governed `graph_edge_assert` |
| `delegated_to` | `task → agent` | Directed | M:N | One active primary per delegation | Lineage / topical | `delegation` |
| `executes` | `run → task \| plan` | Directed | N:1 | One live target per run | Lineage | `dispatch` / `workflows` / `sessions` |
| `executed_by` | `run → agent \| person` | Directed | N:1 | One actor per run | Lineage | `dispatch` / `workflows` / `sessions` |
| `produces` | `run \| task → deliverable` | Directed | M:N | — (deliverable uniqueness stays in `ua-deliverables`) | Lineage | `deliverables` |
| `uses_skill` | `agent \| run → skill` | Directed | M:N | — | Lineage / topical | `skill_registry` / `dispatch` |
| `reviewed_by` | `deliverable → agent \| person` | Directed | M:N | Self-review refused by domain layer | Lineage | `continuity` / review gate |
| `approved_by` | `deliverable \| run → person` | Directed | M:N | Verified human; cites `approval` / event seq | Lineage | `approvals` / `policy_authorizations` |
| `governed_by` | `approval \| run → policy_revision` | Directed | N:1 | Immutable policy binding | Lineage | `approvals` / `policy` |
| `delegates_to` | `agent → agent` | Directed | M:N | Acyclic within team, no self-loop | Topical | `ua-org` (`team_specs` projection) |
| `reviews` | `agent → agent` | Directed | M:N | No self-loop | Topical | `ua-org` (`team_specs` projection) |
| `escalates_to` | `agent → agent \| person` | Directed | M:N | Acyclic, no self-loop | Topical | `ua-org` (`team_specs` projection) |
| `can_observe` | `agent → agent` | Directed | M:N | No self-loop | Topical | `ua-org` (`team_specs` projection) |
| `mentions` | `memory_note \| vault_note → memory_entity` | Directed | M:N | Max 64 live entities per `memory_note`; domain-owned only (never generic) | Topical | `ua-memory` / vault ingest |
| `links_to` | `vault_note → vault_note` | Directed (`[[wikilink]]`; walked undirected in PPR) | M:N | No self-loop | Topical | `vault` ingest / governed tool |
| `promoted_from` | `vault_note ↔ memory_note` | Directed (derived → source) | M:N | No self-loop | Lineage | `vault` (`promote` / `ingest`) |
| `supersedes` | `memory_note → memory_note` | Directed (newer → older) | M:N | No self-loop | Lineage | `ua-memory` (`memory.superseded_by`) |
| `contradicts` | `memory_note → memory_note` | Directed as asserted; queried bidirectionally | M:N | No self-loop; supports `state = 'proposed'` | Topical | `ua-memory` / contradiction workbench |
| `evidence` | `memory_note → memory_note \| task \| run \| deliverable` | Directed | M:N | No self-loop; domain-owned only (never generic) | Lineage | `ua-memory` (`memory.evidence`) |
| `extends` | `memory_note → memory_note` | Directed | M:N | No self-loop | Topical | `ua-memory` or governed `graph_edge_assert` |
| `derives` | `memory_note → memory_note` | Directed (source → summary, per [memory.md](memory.md) §4) | M:N | No self-loop | Lineage | `ua-memory` (`memory_consolidate_commit`) |

Before every insert (both generic and domain-owned), `ua-graph` validates that
`(src_node.kind, dst_node.kind)` satisfies the allowed `Source → Target` pair in
the table above for `edge.kind`, refusing mismatches (for example `depends_on`
between `goal` nodes) with `invalid_argument` (`invalid_endpoint_kind`).

Cardinality constraints marked `N:1` are enforced in SQLite by a partial unique
index over live rows (`WHERE valid_to IS NULL`). Acyclicity constraints
(`depends_on`, `subtask_of`, `goal_parent`, `delegates_to`, `escalates_to`) are
enforced inside the write transaction before insert by a **hard-bounded
reachability check** within `org_id` over live edges of the same kind:

- **Hard write-time cycle-check bounds (per-kind parameterized):**
  `CycleCheckPolicy` parameterizes `(max_nodes, max_edges, deadline_ms)`
  independently per acyclic edge kind (`depends_on`, `subtask_of`,
  `goal_parent`, `delegates_to`, `escalates_to`); every kind defaults to
  `CYCLE_CHECK_MAX_NODES = 1,000` visited nodes and `CYCLE_CHECK_MAX_EDGES = 5,000`
  visited edges as the primary deterministic work bounds, plus a generous
  `CYCLE_CHECK_DEADLINE_MS = 2,000` ms SQLite progress-handler wall-clock backstop.
- **Distinct reason codes (fail-closed):**
  - If the check detects a real path from `dst_id` back to `src_id`, the write
    is refused with `invalid_argument` and reason code `cycle_detected`
    (preserving C2 parity with `dependency_add`).
  - If the check hits any of the three bounds before exhausting reachable nodes,
    the write is refused with `invalid_argument` and a distinct reason code
    `cycle_check_bound_exceeded` (never guessed or allowed unverified, while
    letting callers distinguish a scale/load bound hit from a real cycle).
- **Mirror and direct-write behavior on bound hit:** because a domain mirror
  runs in the **same write transaction** as its authoritative table write
  (`subtask_of`, `goal_parent`, `delegates_to`, `escalates_to`), a
  `cycle_check_bound_exceeded` refusal aborts and rolls back the entire write
  transaction rather than letting the authoritative table and `graph_edges`
  diverge. Note that **retrying helps only for the 2,000 ms wall-clock backstop**;
  the `1,000`-node and `5,000`-edge caps are deterministic. (Bounded trees such
  as `goals.parent_goal_id`, capped at depth 8, visit at most 8 edges and cannot
  trigger the node or edge caps.) For `depends_on`, which C2 writes directly to
  `graph_edges` rather than mirroring, this adds `cycle_check_bound_exceeded` as
  an explicit contract change (see the migration map below). Because the check
  is bounded inside the write transaction, every insert stays strictly
  sub-linear in total graph size and prevents quadratic blowup on pathological
  chains.

### Knowledge-layer kinds (`graph.v4.knowledge_columns`)

The knowledge layer ([knowledge-graph.md](knowledge-graph.md), slice K1)
rebuilds both tables once to extend the closed lists. Node kinds add
`entity` (carries `class_id`, an ontology class; may carry `merged_into`),
`episode` and `community`. Edge kinds add `fact` (carries `predicate_id` and
may carry `world_from`, `world_to` and `confidence`), `refers_to`, `same_as`,
`derived_from` and `member_of`; `state = 'proposed'` is allowed for `fact` and
`same_as` as well as `contradicts`. The Rust kind enums, the endpoint matrix
and the writers for these kinds arrive with the slices that use them (K8 adds
`Community` / `MemberOf` to the enums with the `ua-graph::communities` writer
and the org-visible `kg_communities` reads). The
rebuild keeps every row, id, index and trigger, and checks
`PRAGMA foreign_key_check` before it commits.

Entity nodes (K2a) are written only by `ua-graph`'s `entity` module, never by
the generic node tools: `external_id` is `<Class>:<ULID>`, and names live in
`graph_node_aliases` (`kg.v2.aliases`; `label`, `alias` or `key`, retired
rather than deleted, keys unique among an organization's live keys and only
on organization-visible entities).

Facts (K3) are written only by `ua-graph`'s `facts` module, never by the
generic edge tools. An entity-valued fact is a `graph_edges(kind = 'fact')`
row whose `assertion_scope` carries the predicate id; a literal-valued fact
lives in `kg_literals`, and evidence in `graph_edge_sources` (`kg.v3.facts`,
with the `organization.v1.kg_facts` tenant triggers). Both tables are closed
once, never edited or deleted; sources are closed when their episode is
replaced. Invalidation closes the old row's record time and inserts a
replacement row; a same/older-start contradiction between entity facts writes
a proposed `contradicts` edge between the two object entities (a literal
carries a `meta_json.contradicts_facts` note instead). Ledger channels
`agent.kg.fact_asserted`, `agent.kg.fact_accepted` and
`agent.kg.fact_invalidated` land on the affected organization's ledger and,
outside the default organization, carry ids and counts only.

`refers_to` edges (K5 Slice 2, #3147) are domain-owned (`memory_entity → entity`
only; never generic-assertable). `ua-graph`'s `projection` module projects
distinct live `(kind, value)` keys backed by at least one live, `org`-visible
memory note into `memory_entity` nodes (`external_id = <kind>:<value>`,
`visibility = 'org'`, `source_kind = 'mirror'`) and reconciles
`auto:mention_projection` `refers_to` edges to canonical, `org`-visible
`entity` nodes; private-only mention keys are never projected. When a backing
note narrows to `private`, loses a mention, is superseded/deleted, or expires
with no other live `org`-visible backing note, projection retracts its
`auto:mention_projection` `refers_to` edges (`valid_to = now`) and archives
the unbacked `memory_entity` node via `graph_node_update` (unarchiving it if
later re-backed by a live `org`-visible note). A note change examines only
that note's own previous and current keys, in a transaction of its own before
new keys are projected, so a graph quota refusal cannot undo the prune. Both
steps run after the note commits and log a failure at `warn` without failing
the save. `recall_maintenance` sweeps the whole organization (up to 4,096
nodes a call) for keys whose notes expired or whose prune failed.

### Code symbols (`graph.v5.code_symbols`, slice CG4)

**Status: built (task #3286).** It answers "why is this code the way it is?"
for the code graph ([code-intelligence.md](code-intelligence.md), "Code
graph"). The writer is `ua_graph::code_links`; the recorder and the read are
`families/code_links` in `ua-tools`.

**What is stored.** One node kind and one edge kind:

| Kind | Shape | Rules |
| --- | --- | --- |
| `code_symbol` (node) | `external_id` = `cs1:<sha256>` of the canonical JSON array `[repo, path, qualified_name]` | `visibility = 'org'`. `repo` is the normalized `owner/name` of a `project_repo_bindings` row, never a workspace path. An empty `qualified_name` means the whole file. The hash keeps long paths inside the 256-character limit; the three parts, the language and the symbol kind are in `meta_json`. `display_label` is the qualified name, or the path for a file. |
| `changes` (edge) | `task → code_symbol` | Directed, M:N, lineage, domain-owned by `continuity` (never generic). `assertion_scope = 'commit:<merge sha>'`, so two merges of one task are two edges and a replay is a no-op. |

A node exists only when a `changes` edge points at it. Calls and references
between symbols stay in the code index and are never graph rows.

**What is not stored, and where the answer comes from instead.**

- **Runs, approvals, goals, deliverables.** They already hang off the task. A
  second edge from each to every symbol would repeat what one more hop reads.
- **Memory notes.** Ruling 1 below keeps `memory_entities` as the home of note
  mentions. A note that names a symbol gets a `memory_entities` row of kind
  `code` (the column is open text, so no schema change). The read joins it
  through the memory visibility predicate. No `memory_note` edge is written.
  Values are lower-cased and carry no repository, so a match is a `candidate`
  unless the note also names the path.
- **Vault notes.** Read from disk for each question, by the same rule for code
  names in backticks, for at most two seconds. Only a caller that may use
  `vault_search` gets them, in the default organization, and within `Wiki/` for
  a profile confined to it. Nothing about them is stored.
- **Facts.** Reached through the task or note that a fact cites as evidence.
  A symbol is not an ontology entity.

**Where changes come from.** Only from a merge the hub has matched to a task by
the explicit-link rules of close-on-merge
(`families/continuity/merged.rs`), in that organization, for a bound
repository. Only the link rules apply, not the conditions for closing: a task that
is already done still gets its links. An agent cannot assert that a task changed
a symbol.

1. The changed files come from the merge commit against its first parent, read
   from a local repository that holds both commits, else from the forge with
   the organization's own token. `meta_json.evidence` is `git` or `forge`.
2. Symbols come from parsing the file **at the merge commit** and its parent,
   never from the current index, which may be older or newer than the merge.
   A changed line belongs to its innermost declaration. `meta_json.change` is
   `added`, `modified` or `removed`.
3. A file that cannot be parsed, or whose content is not available, is linked
   as a whole file. The answer says so.
4. Reading and parsing happen outside the write transaction. A failure never
   blocks or undoes closing the task; it is recorded and can be retried.

A matched merge is first queued, in a transaction of its own before the task is
closed, and recorded in the background. `commit_unavailable`, `forge_error`
and `write_failed` are tried up to three times, on later merges and polls. A
merge that fails never holds up the ones behind it, nor one organization's
merges another's. Every other reason
(`merge_too_large`, `graph_quota`, `repo_unbound`, `no_parent`) waits for
`coordination_manage(action="code_links_retry")`.

A local repository is used only when it is the organization's workspace root, or
a directory in it named `<name>` or `<owner>/<name>`, and keeps its objects
inside that root without alternates. Only plumbing commands run, without replace
refs or lazy fetches. A forge read parses at most 60 files of one merge and
links the rest whole. A pull request landed by rebase, or by
fast-forward, is several commits. When the forge can list them, the merge is
compared from before the first, not from the last commit's parent. The walk
stops at a commit that is not the pull request's: neither the same commit nor a
copy with its author, author time and message, written within ten minutes of the
last. Without a token only the last commit is known. While the forge fails, the
first two attempts wait and the third reads the last commit alone. Merges
recorded before this rule are not read again.

**Moves and renames.** Identity is repository, path and name, so a moved symbol
is a new node: the merge that moved it links the old one as `removed` and the
new one as `added`. The read reports a same-commit pair with the same name as a
possible earlier location. It does not merge the histories.

**Provenance and time.** `asserted_by = 'system'`, `source_kind = 'mirror'`,
`source_ref = 'event:<seq>'` of the enclosing `agent.code.changes_recorded`
event. The system writer is allowed in every organization, so this needs no
new principal rule. `valid_from` is the time of recording, as for every mirror;
the commit's own time is `meta_json.committed_at` and orders "last changed". A
backfill therefore never rewrites an earlier `as_of` answer. An edge is closed
only by the mirror-close carve-out: its task was deleted, or an operator
withdrew a wrong task match. A later change to the same symbol adds an edge and
closes nothing.

**A withdrawn match stays withdrawn.** `code_links_withdraw` closes the links of
one task and commit and appends `agent.code.changes_withdrawn`. The writer looks
for that event, or for closed links, before it writes, so neither the same merge
arriving again nor an operator's retry restores them. Nothing undoes a
withdrawal.

**One ledger event per merge (a deviation to accept).** The rule above appends
one event for each node and each edge. A median merge would then append more
than 50 events that say one thing. The batch writer appends one
`agent.code.changes_recorded` event with the task id, commit, counts and a
SHA-256 over the sorted edge ids, in the same transaction as the rows. Outside
the default organization it carries ids and counts only: no path, name,
repository or label. Three smaller events carry the state around it, with ids
and a reason: `agent.code.changes_queued` once per task and merge,
`agent.code.changes_skipped` for each attempt that wrote nothing, and
`agent.code.changes_withdrawn`. A merge's state is read from these events; there
is no second table.

**Bounds.** Measured on the last 200 merges of this repository: 27 changed
symbols at the median, 148 at the 95th percentile, 240 at most (approximate,
from diff hunks).

| Bound | Value | When exceeded |
| --- | --- | --- |
| Symbols per merge | 250 | The whole merge is recorded as file links, `granularity: "file"` |
| Files per merge | 500 | Nothing is linked; recorded as skipped (`merge_too_large`) |
| Bytes parsed per file | The code index's file limit | That file is linked as a whole |
| Live `changes` edges per task | Half of `graph_max_live_edges_per_node` | The whole merge is skipped (`graph_quota`), so a dependency, goal link or source can still be added to the task |
| Tasks, notes and facts per answer | 20 each | Cut, with the total and `truncated` stated |
| Facts counted, and rows read to find them | 500 and 5,000 | The total is a lower bound and `truncated` is set, also when only facts the caller cannot see lie past the row bound |

At about 43 symbols a merge, 1,000 merges add about 43,000 edges, 2% of the
default organization edge cap. The existing node, edge and per-node caps apply;
a merge that would pass one is skipped whole (`graph_quota`), never half
written.

**Traversal.** `changes` is left out of a traversal unless the caller names it
in `edge_kinds`. Otherwise a much-edited symbol would connect unrelated tasks
and change existing `graph_neighbors`, `graph_traverse`, `graph_shortest_path`,
`graph_expand`, `kg_search` and memory results. Tests hold those results identical before and after code
links are written.

**Read.** One read-only tool, `fs_symbol_history`, takes a symbol, a path or
both and returns the tasks that changed it, newest first, each with its commit,
goal, runs and approvals, then the notes and facts, each with a citation. Runs,
approvals, notes and facts appear only for a caller whose own tools could read
them; `not_permitted` names the ones left out. Visibility is applied before
ranking, counts and limits. "No recorded change" is reported with the date recording
began and is never shown as "never changed". The context pack's `code_history`
calls the same function for up to three names that the task title or the query
holds in backticks, and stays inside the pack's token budget.

**Tenancy.** Organization triggers and the endpoint fence apply as for every
graph row. Two organizations that bind the same repository get separate nodes,
and neither can learn of the other's.

**Evidence export.** The export covers the ledger, so it carries the one event
and its hash. It gains no path, symbol name or graph row. Exporting those is a
separate decision.

**Doctor.** `system_doctor` gains one `code_links` row for the caller's own
organization: merges recorded, merges skipped by reason, the share linked as
whole files, and the time of the last recording.

**Schema part.** Both `kind` lists are `CHECK` constraints, so
`graph.v5.code_symbols` rebuilds both tables once with the
`graph.v4.knowledge_columns` procedure: standalone, one transaction, every row,
id, index and trigger kept, `foreign_key_check` before commit. It must not enter
a build that is pinned for a cutover. The C1 benchmark floor is re-run on its
pull request.

**Alternatives refused.**

- *A `code_changes` table of its own.* It avoids the rebuild, but it is the
  separate edge table this design exists to prevent, and traversal could not
  cross it.
- *Deriving the answer from git on each read.* No stored rows, but the hub
  would run git or call the forge on every question, and could not answer when
  the repository is not on its machine.
- *Letting agents declare what they changed.* Cheap, and unverifiable. It can be
  added later as a separate, lower evidence tier.

**Acceptance tests.** A replayed merge writes nothing. A private note about a
symbol changes neither the rows nor the counts another reader sees. A withdrawn
match stays withdrawn. Two
organizations on one repository see only their own tasks. A merge above each
bound takes the stated path. A moved function keeps both histories. Every
existing traversal result is unchanged.

## Provenance and temporal validity

### Node and edge provenance

Every row in both `graph_nodes` and `graph_edges` carries mandatory, immutable
provenance columns (protected by the `graph_nodes_identity_immutable` and
`graph_edges_provenance_immutable` triggers):

| Column | Tables | Type | Meaning |
| --- | --- | --- | --- |
| `asserted_by` | `graph_nodes`, `graph_edges` | `TEXT NOT NULL` | **Principal ID** of the actor that created the node or asserted the edge (stable agent ID, node ID, or user ID — never a note ID or overloaded scope). `'system'` is used only for hub-internal deterministic projections (schema backfills, mirrors). |
| `asserted_by_kind` | `graph_nodes`, `graph_edges` | `TEXT NOT NULL` | One of `'agent'`, `'person'`, `'node'`, `'system'`. |
| `asserted_at` | `graph_edges` (`created_at` on `graph_nodes`) | `TEXT NOT NULL` | RFC 3339 UTC timestamp (`+00:00`) when the hub recorded the row. |
| `source_kind` | `graph_nodes`, `graph_edges` | `TEXT NOT NULL` | One of `'tool'`, `'event'`, `'mirror'`, `'import'`. |
| `source_ref` | `graph_nodes`, `graph_edges` | `TEXT NOT NULL` | Concrete source identifier: `event:<seq>` (preferred when recorded in the same write transaction), `tool:<tool_name>:<call_id>`, `mirror:<table>:<pk>`, or `import:<source_hash>`. |
| `assertion_scope` | `graph_edges` | `TEXT NOT NULL DEFAULT ''` | Optional scope distinguishing independent assertions of the same `(src_id, dst_id, kind)` — for example `note:<note_id>` when multiple memory notes independently assert the same topical link so the edge stays live until every asserting note retires ([memory.md](memory.md) §4). Empty string `''` for structural edges. |

**Identity transition (ruling 2, pre-#2790):** `asserted_by` means **only** the
asserting principal (note-level assertion scope always lives in
`assertion_scope`). Immutable agent and node IDs land under hub #2790 (gated on
the #2794 identity contract). C1 ships with an opaque, validated `PrincipalId`
wrapper without blocking on #2790, under two strict rules:

1. **Default organization (`org_id = 'default'`) before #2790:** `asserted_by`
   stores a **provisional** value (the verified caller label, marked explicitly
   in the `graph.v1` DDL below) that **#2790's migration backfills** to stable
   principal IDs. Later readers must not treat pre-#2790 `'default'` values as
   permanent identities until that backfill completes.
2. **Non-default organizations (`org_id != 'default'`) before I7e:** originally
   in C1, any non-`'system'` `asserted_by` write (`asserted_by_kind` in
   `'agent'`, `'person'`, `'node'`) for an organization other than `'default'`
   was refused (`principal_id_required`) while immutable principal IDs were
   pending under `#2790`, so mutable labels never entered multi-org rows.
   Deterministic hub-internal `'system'` projections (`asserted_by = 'system'`,
   `asserted_by_kind = 'system'`, `source_kind` in `'mirror'`, `'import'`,
   including the C1 benchmark's org-B fixture seeded inside the bench harness)
   are permitted because `'system'` is a fixed hub constant, not a mutable
   caller label. This rule is enforced at **both** layers: in `ua-tools`
   (`families/graph_store.rs`) before opening a write transaction, and as a
   defense-in-depth invariant inside `GraphRepo` in `ua-store` on every insert.

   **As moved to ids (slice I7e of [identity-migration.md](identity-migration.md),
   extended to people by `#3125` and to task dependencies / goal links by
   `#2717` Slice S1):** outside `'default'` the fence now takes immutable
   principal ids. `graph_edge_assert`, `graph_edge_retract`, `dependency_add`,
   `dependency_remove`, and `goal_manage` (`link`/`unlink`) record the caller's
   verified principal id (`Caller::principal`, set only by the credential
   resolver: an agent's `AgentId`, a node's `NodeId`, or a person's `UserId`
   for an active organization member) with `asserted_by_kind` `'agent'`,
   `'node'`, or `'person'`, never a mutable label. A caller without an active
   verified principal id (a legacy credential, an anonymous caller, a
   suspended/removed member, or a forgotten agent) is refused
   `principal_id_required` (re-checked inside the write transaction on both
   writes and retractions via `holds_principal_id` /
   `require_active_retractor`). `ua-graph` accepts a non-system writer there
   only when its value has the id shape of its kind, and `ua-store`
   (`holds_principal_id`) accepts the row only when an open `principal_names`
   interval of the row's organization holds that id under `'agent'`/`'node'`,
   or an active `users` + `orgs` + `org_memberships` row holds that `UserId`
   under `'person'`, so a label, a forgotten/inactive principal's id, and
   another organization's id are refused. The default organization keeps the
   provisional label of rule 1.

**Ledger linkage.** Every node creation, node update, edge assertion, edge
weight update, and edge retraction appends an `agent.graph.node_created`,
`agent.graph.node_updated`, `agent.graph.edge_asserted`,
`agent.graph.edge_updated`, or `agent.graph.edge_retracted` event to
`event_log` in the same write transaction, and creations/assertions record
`source_kind = 'event'`, `source_ref = 'event:<seq>'` (or
`source_kind = 'mirror'` with the enclosing domain event's `seq` for mirrored
domain writes). `agent.graph.node_updated` and `agent.graph.edge_updated`
carry `changed_fields` plus safe old/new transitions only (for non-default
organizations: originator `'system'`, zero `display_label`, `meta_json`,
`owner_id`, `team_id`, or principal labels).

### Validity and `as_of` reads

Every edge carries a half-open validity interval `[valid_from, valid_to)` in
normalized RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS+00:00`, matching
`ua_core::time::now()`):

- `valid_from TEXT NOT NULL`: set by the hub to `asserted_at` on every normal
  write (`source_kind` in `'tool'`, `'event'`, `'mirror'`); callers cannot
  supply a backdated `valid_from` to rewrite `as_of` history. Only
  `source_kind = 'import'` may supply a historical `valid_from <= asserted_at`.
- `valid_to TEXT`: `NULL` while the edge is currently valid. Retracting,
  expiring, or retiring an edge sets `valid_to` (once) rather than deleting the
  row, so historical traversals remain reproducible. **Write-time validation in
  `ua-graph` requires `valid_to <= now`** (no future-dated `valid_to` on insert
  or update). Because no live edge can carry a future `valid_to`, the partial
  unique indexes (`WHERE valid_to IS NULL`, including
  `idx_graph_edges_single_out_live` for `N:1` edges) stay in exact agreement
  with current reads (`valid_to IS NULL OR :now < valid_to`).
- `CHECK (valid_to IS NULL OR valid_to >= valid_from)` rejects inverted
  intervals.
- All timestamps are validated and normalized to fixed-width UTC on write so
  SQLite's lexicographical comparison equals chronological order.

**Read predicates:**

- **Current read (`as_of` omitted, evaluated at `now`):**
  ```sql
  state = 'active'
    AND valid_from <= :now
    AND (valid_to IS NULL OR :now < valid_to)
  ```
- **Historical read (`as_of = T`):**
  ```sql
  state = 'active'
    AND valid_from <= :as_of
    AND (valid_to IS NULL OR :as_of < valid_to)
  ```

The same predicate applies to every hop of a traversal (`neighbors`, `k_hop`,
`shortest_path`, `seed_expand`). A proposed contradiction (`state = 'proposed'`)
is excluded from all standard traversals unless a caller explicitly requests
proposed edges (for example the contradiction workbench).

**Lineage vs topical edges and the mirror-close carve-out (ruling 3).**
Following [memory.md](memory.md) §4, topical retirement (superseding,
invalidating, or narrowing an asserting note) sets `valid_to` only on
**topical** edges (`extends`, `mentions`, accepted `contradicts`, `links_to`,
etc.). **Lineage** edges (`supersedes`, `derives`, `evidence`, `produces`,
`executes`, `executed_by`, `approved_by`, `governed_by`, `reviewed_by`,
`promoted_from`) are never closed by topical retirement, keeping audit and
provenance traces walkable.

**Mirror-close carve-out:** an authoritative domain column change that
invalidates a mirrored edge (for example `memory_restore` clearing
`memory.superseded_by`) is **not** topical retirement — it closes the mirrored
edge (`source_kind = 'mirror'`, or the enclosing domain event `seq`) by
stamping `valid_to = now` (never `DELETE`), keeping the mirror synchronized
with its authoritative table while preserving `as_of` history. If the
authoritative column is later re-set, re-mirroring inserts a **new** edge row
with a new ULID, `valid_from`, and provenance; the partial unique index
(`WHERE valid_to IS NULL`) permits historical rows while guaranteeing at most
one currently live row per `(org_id, src_id, dst_id, kind, assertion_scope)`.

## Tenant isolation (`org_id` scoping)

`graph_nodes` and `graph_edges` are **born tenant-scoped**, following the same
pattern as `ua-deliverables` (`crates/ua-deliverables/src/schema.rs`) and
[organization.md](organization.md):

1. **Columns from birth.** Both tables declare `org_id TEXT NOT NULL` (with no
   silent default on writes) in `graph.v1`.
2. **Generated organization triggers.** `organization.v1.graph` invokes
   `ua_store::org::tenant_part("organization.v1.graph", &["graph_nodes", "graph_edges"])`,
   installing:
   - `graph_nodes_org_exists` and `graph_nodes_org_immutable`,
   - `graph_edges_org_exists` and `graph_edges_org_immutable`.
3. **Cross-org endpoint fence.** `graph_edges` declares composite foreign keys
   `FOREIGN KEY (org_id, src_id) REFERENCES graph_nodes(org_id, id)` and
   `FOREIGN KEY (org_id, dst_id) REFERENCES graph_nodes(org_id, id)`, backed by
   explicit `BEFORE INSERT` and `BEFORE UPDATE` triggers that abort if either
   endpoint is absent or carries a different `org_id`. No cross-org edge can
   exist in storage even if `PRAGMA foreign_keys` is disabled.
4. **Mandatory `WHERE` fence.** Every query — point lookups, adjacency scans,
   every BFS frontier expansion, bidirectional shortest-path steps, PPR
   subgraph extraction, and write-time cycle checks — binds `org_id = :org_id`
   from `Caller.org_id` (never from tool arguments). Every index is led by
   `org_id`.
5. **Classification and insert guard.** Both tables are added to `TENANT` in
   `crates/ua-tools/tests/it/org_classification.rs` in the same PR that introduces
   `graph.v1` (never to `TENANT_MISSING_ORG_ID`), so the CI insert guard
   verifies every non-test `INSERT` names `org_id`.
6. **Organization-level ledger redaction.** Until memberships and
   per-organization ledger visibility rules switch over, `ORG-EVENT-DEFAULT`
   sites for non-default organizations write only neutral IDs and edge/node
   kinds (never display labels, `external_id` text, or `meta_json`) with
   originator `'system'`, matching [organization.md](organization.md).

## Query shapes and hard bounds

Every query runs on the SQLite reader pool (`read_async`), accepts `org_id` from
the verified caller, an optional `as_of` timestamp, optional `edge_kinds` /
`node_kinds` allowlists, and a caller visibility scope. Every query enforces a
hard per-call wall-clock deadline (`deadline_ms`, default `500`, max `2_000`)
and returns explicit truncation metadata (`truncated: bool`,
`truncation_reason: Option<String>`).

### 1. `neighbors` (1-hop adjacency)

Returns immediate incident edges and adjacent nodes for one seed node.

- **Inputs:** `node_id` (or `(kind, external_id)`), `direction` (`out` | `in` |
  `both`, default `both`), `edge_kinds?`, `node_kinds?`, `as_of?`, `limit`,
  `cursor?`.
- **Caps:** `limit` default `50`, hard max `200`.
- **Ordering:** deterministic `(weight DESC, asserted_at DESC, edge_id ASC)`.
- **Output:** `{ node, neighbors: [{ node, edge, direction }], truncated, next_cursor }`.

### 2. `k_hop` (bounded BFS expansion)

Expands outward from one or more seed nodes up to `max_hops`. Implemented as
level-by-level BFS in Rust over indexed `GraphRepo` adjacency reads (never an
unbounded SQLite `WITH RECURSIVE`), maintaining a `visited` node set so cycles
never loop.

- **Inputs:** `seed_ids` (1–20), `max_hops`, `direction` (`out` | `in` |
  `both`), `edge_kinds?`, `node_kinds?`, `as_of?`, `max_nodes`, `max_edges`,
  `max_degree_per_node`, `skip_hubs_over?`.
- **Hard caps (clamped or refused if exceeded):**

| Bound | Default | Hard max | Behavior when exceeded |
| --- | ---: | ---: | --- |
| `seed_ids.len()` | — | 20 | Refuse `invalid_argument` |
| `max_hops` | 2 | 4 | Refuse `invalid_argument` |
| `max_degree_per_node` | 50 | 200 | Truncate node's frontier; set `truncated = true` |
| `max_visited_edges` (scan budget) | 2,000 | 10,000 | Stop expansion; `truncation_reason = "scan_budget"` |
| `max_nodes` returned | 100 | 500 | Stop expansion; `truncation_reason = "node_cap"` |
| `max_edges` returned | 250 | 1,000 | Stop expansion; `truncation_reason = "edge_cap"` |

- **`skip_hubs_over`:** Optional degree threshold (counted strictly over
  caller-eligible edges). Nodes whose eligible degree exceeds it are skipped as
  expansion pivots (used by the memory entity leg's hub cutoff of 25).
- **Output:** `{ nodes, edges, hops_completed, visited_edges, truncated, truncation_reason }`.

### 3. `shortest_path` (bounded bidirectional BFS)

Finds a shortest path between `from_id` and `to_id` over eligible edges at
`as_of`. Implemented as bidirectional BFS alternating the smaller frontier.

- **Inputs:** `from_id`, `to_id`, `direction` (`out` | `in` | `both`, default
  `out`), `edge_kinds?`, `node_kinds?`, `as_of?`, `max_depth`.
- **Hard caps:**
  - `max_depth`: default `4`, hard max `6` (refuse > 6 with `invalid_argument`).
  - `max_expanded_nodes`: hard max `5,000`.
  - `max_expanded_edges`: hard max `10,000`.
- **Tie breaking:** deterministic by `edge_id ASC`.
- **Output:** `{ found, hops, node_ids, edge_ids, truncated, truncation_reason }`.
  If either endpoint is missing, outside `org_id`, or outside the caller's
  visibility scope, returns `not_found` identically to a nonexistent ID.

### 4. `seed_expand` (Personalized PageRank)

Generalizes `vault_query`'s lexical-seed + Personalized PageRank walk
(`crates/ua-tools/src/families/vault/query.rs`: Haveliwala 2002 power iteration,
`DAMPING = 0.85`, `MAX_ITERS = 30`, `EPS = 1e-6`, undirected edge union,
dangling mass redistributed to the teleport vector, `max_results` capped at 50)
to operate over `graph_edges`.

- **Inputs:**
  - `seeds`: 1–50 `(node_id, weight)` pairs with positive finite weights
    (normalized into the teleport distribution `t`).
  - `edge_kinds?`, `node_kinds?`, `as_of?`.
  - `walk_direction`: `undirected` (default, matching `vault_query`) or `out`.
  - `damping`: default `0.85`, clamped to `0.10..=0.95`.
  - `max_iters`: default `30`, hard max `50`.
  - `eps`: default `1e-6`, clamped to `1e-9..=1e-2`.
  - `max_results`: default `10`, hard max `50`.
  - `skip_hubs_over?`: optional eligible-degree hub filter.
- **Bounded subgraph extraction (for large graphs):**
  - `vault_query` today loads the entire vault into memory because vaults hold
    hundreds to low thousands of notes. Over a 100k-edge org graph, loading the
    entire org per query would violate latency and memory bounds.
  - Therefore `seed_expand` checks whether the filtered eligible slice fits
    within `PPR_EXACT_NODE_CAP = 5,000` nodes and `PPR_EXACT_EDGE_CAP = 25,000`
    edges:
    - **Fits:** run exact power iteration on the full eligible slice (matching
      `vault_query`'s math bit-for-bit, including dangling-mass redistribution
      to `teleport` and weighted edge shares proportional to `edge.weight`).
    - **Exceeds:** extract a bounded 2-hop ego subgraph around `seeds` capped at
      `5,000` nodes, `25,000` edges, and `max_degree_per_node = 200` (highest
      `weight` edges first, ties by `edge_id ASC`), then run power iteration on
      that ego subgraph.
- **Output:** `{ results: [{ node_id, kind, external_id, display_label, pagerank, pagerank_norm, links_out, links_in }], graph: { nodes, edges, seeds, iterations, exact, truncated } }`.
  Caller-specific blending (`0.5 * lexical_norm + 0.5 * pagerank_norm` in
  `vault_query`, or RRF leg fusion in `ua-memory`) stays in the caller.

## SQLite schema, indexes, and backend mapping

### Crate placement and schema parts

- **Crate:** `crates/ua-graph`, depending only on `ua-core` and `ua-store`
  (matching `ua-deliverables`, enforced by a
  `crates/ua-graph/tests/it/dependencies.rs` guard test; note that `ua-memory` also
  depends on `ua-org`). All `ua_org::authz` checks (including
  operator/lifecycle-operator checks for `graph_edge_retract`) run in
  `ua-tools` (`crates/ua-tools/src/families/graph_store.rs`) before calling
  `ua-graph`.
- **Tool registration:** `crates/ua-tools/src/families/graph_store.rs` (keeping
  `crates/ua-tools/src/families/graph.rs` untouched for the planning canvas).
- **No new crate dependencies.** Everything needed (`rusqlite`, `ulid`, `jiff`,
  `serde`, `serde_json`) is already in workspace `Cargo.toml`; `docs/stack.md`
  requires no new entry.
- **Schema parts** (applied after `organization.v1.store`):
  1. `graph.v1` (`SchemaPart` in `ua-graph`) — creates `graph_nodes`,
     `graph_edges`, indexes, endpoint fence triggers, and immutability triggers.
  2. `organization.v1.graph` (`Procedure` via
     `ua_store::org::tenant_part("organization.v1.graph", &["graph_nodes", "graph_edges"])`)
     — installs `*_org_exists` and `*_org_immutable`.
  3. `graph.v2.counters` (`SchemaPart` in `ua-graph`) — creates
     `graph_org_counts(org_id, node_count, edge_count)`, backfills existing org
     totals, and installs `AFTER INSERT` triggers (`graph_nodes_count_ai`,
     `graph_edges_count_ai`) so per-org node and edge quota checks run in O(1)
     inside the write transaction.
  4. `organization.v1.graph_counters` (`Procedure` via
     `ua_store::org::tenant_part("organization.v1.graph_counters", &["graph_org_counts"])`)
     — installs `graph_org_counts_org_exists` and
     `graph_org_counts_org_immutable`.
  5. `graph.v3.counters_no_delete` (`SchemaPart` in `ua-graph`) — installs
     `graph_org_counts_no_delete` (`BEFORE DELETE ON graph_org_counts`) so
     counter rows cannot be deleted to reset quota accounting.

### DDL (`graph.v1`)

```sql
CREATE TABLE IF NOT EXISTS graph_nodes (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN (
                         'agent','person','skill','memory_note','memory_entity',
                         'task','goal','plan','run','deliverable','vault_note',
                         'approval','policy_revision'
                     )),
    external_id      TEXT NOT NULL CHECK (length(external_id) BETWEEN 1 AND 256),
    -- Display-only metadata: never an identity, never a join key, and never
    -- written to the default ledger for non-default organizations.
    display_label    TEXT CHECK (display_label IS NULL OR length(display_label) <= 256),
    visibility       TEXT NOT NULL DEFAULT 'org'
                     CHECK (visibility IN ('private','team','org')),
    team_id          TEXT,
    owner_type       TEXT CHECK (owner_type IS NULL OR owner_type IN ('human','agent','org')),
    owner_id         TEXT,
    -- Immutable node provenance (symmetric with graph_edges).
    -- PROVISIONAL PRE-#2790: for org_id = 'default', asserted_by carries the
    -- verified caller label until #2790 lands and backfills stable principal
    -- IDs. Non-default org asserted_by writes are refused until #2790 lands.
    asserted_by      TEXT NOT NULL CHECK (length(asserted_by) BETWEEN 1 AND 128),
    asserted_by_kind TEXT NOT NULL CHECK (asserted_by_kind IN ('agent','person','node','system')),
    source_kind      TEXT NOT NULL CHECK (source_kind IN ('tool','event','mirror','import')),
    source_ref       TEXT NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 256),
    meta_json        TEXT NOT NULL DEFAULT '{}'
                     CHECK (json_valid(meta_json) AND length(meta_json) <= 8192),
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    archived_at      TEXT,
    UNIQUE (org_id, kind, external_id),
    UNIQUE (org_id, id),
    CHECK (visibility != 'team' OR team_id IS NOT NULL),
    CHECK (visibility != 'private' OR (owner_type IS NOT NULL AND owner_id IS NOT NULL)),
    CHECK ((asserted_by = 'system') = (asserted_by_kind = 'system'))
);

CREATE INDEX IF NOT EXISTS idx_graph_nodes_org_kind_vis
    ON graph_nodes (org_id, kind, visibility, team_id, owner_id)
    WHERE archived_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_graph_nodes_source
    ON graph_nodes (org_id, source_kind, source_ref);

CREATE TRIGGER IF NOT EXISTS graph_nodes_identity_immutable
BEFORE UPDATE OF id, kind, external_id, asserted_by, asserted_by_kind,
                 source_kind, source_ref, created_at ON graph_nodes
BEGIN
    SELECT RAISE(ABORT, 'graph node identity and provenance are immutable');
END;

CREATE TRIGGER IF NOT EXISTS graph_nodes_no_delete
BEFORE DELETE ON graph_nodes
BEGIN
    SELECT RAISE(ABORT, 'graph nodes are archived, never deleted');
END;

CREATE TABLE IF NOT EXISTS graph_edges (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL,
    src_id           TEXT NOT NULL,
    dst_id           TEXT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN (
                         'depends_on','subtask_of','serves_goal','goal_parent',
                         'plan_tracks','delegated_to','executes','executed_by',
                         'produces','uses_skill','reviewed_by','approved_by',
                         'governed_by','delegates_to','reviews','escalates_to',
                         'can_observe','mentions','links_to','promoted_from',
                         'supersedes','contradicts','evidence','extends','derives'
                     )),
    assertion_scope  TEXT NOT NULL DEFAULT '' CHECK (length(assertion_scope) <= 128),
    state            TEXT NOT NULL DEFAULT 'active'
                     CHECK (state IN ('active','proposed')),
    weight           REAL NOT NULL DEFAULT 1.0 CHECK (weight > 0.0 AND weight <= 1000.0),
    -- PROVISIONAL PRE-#2790: principal ID only (note scope lives in
    -- assertion_scope). For org_id = 'default', asserted_by carries the
    -- verified caller label until #2790 lands and backfills stable principal
    -- IDs. Non-default org asserted_by writes are refused until #2790 lands.
    asserted_by      TEXT NOT NULL CHECK (length(asserted_by) BETWEEN 1 AND 128),
    asserted_by_kind TEXT NOT NULL CHECK (asserted_by_kind IN ('agent','person','node','system')),
    asserted_at      TEXT NOT NULL,
    source_kind      TEXT NOT NULL CHECK (source_kind IN ('tool','event','mirror','import')),
    source_ref       TEXT NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 256),
    valid_from       TEXT NOT NULL,
    valid_to         TEXT,
    meta_json        TEXT NOT NULL DEFAULT '{}'
                     CHECK (json_valid(meta_json) AND length(meta_json) <= 4096),
    CHECK (src_id != dst_id),
    CHECK (state = 'active' OR kind = 'contradicts'),
    CHECK (valid_to IS NULL OR valid_to >= valid_from),
    CHECK ((asserted_by = 'system') = (asserted_by_kind = 'system')),
    FOREIGN KEY (org_id, src_id) REFERENCES graph_nodes(org_id, id),
    FOREIGN KEY (org_id, dst_id) REFERENCES graph_nodes(org_id, id)
);

-- At most one currently live edge per (org, src, dst, kind, assertion_scope).
CREATE UNIQUE INDEX IF NOT EXISTS idx_graph_edges_live_unique
    ON graph_edges (org_id, src_id, dst_id, kind, assertion_scope)
    WHERE valid_to IS NULL;

-- N:1 cardinality enforcement for single-parent / single-target live edges.
CREATE UNIQUE INDEX IF NOT EXISTS idx_graph_edges_single_out_live
    ON graph_edges (org_id, src_id, kind)
    WHERE valid_to IS NULL
      AND kind IN ('serves_goal','subtask_of','goal_parent','executes','executed_by','governed_by');

-- Hot adjacency indexes (covering dst/src, weight, validity, state).
CREATE INDEX IF NOT EXISTS idx_graph_edges_out
    ON graph_edges (org_id, src_id, kind, state, valid_to, valid_from, dst_id, weight);
CREATE INDEX IF NOT EXISTS idx_graph_edges_in
    ON graph_edges (org_id, dst_id, kind, state, valid_to, valid_from, src_id, weight);

-- Kind-scoped scans, provenance reconciliation, and actor audits.
CREATE INDEX IF NOT EXISTS idx_graph_edges_org_kind_live
    ON graph_edges (org_id, kind, state, valid_to, asserted_at);
CREATE INDEX IF NOT EXISTS idx_graph_edges_source
    ON graph_edges (org_id, source_kind, source_ref);
CREATE INDEX IF NOT EXISTS idx_graph_edges_asserted_by
    ON graph_edges (org_id, asserted_by, asserted_at);

-- Defense-in-depth cross-org endpoint fence (holds even with foreign_keys OFF).
CREATE TRIGGER IF NOT EXISTS graph_edges_org_endpoints_insert
BEFORE INSERT ON graph_edges
WHEN NOT EXISTS (SELECT 1 FROM graph_nodes WHERE id = NEW.src_id AND org_id = NEW.org_id)
  OR NOT EXISTS (SELECT 1 FROM graph_nodes WHERE id = NEW.dst_id AND org_id = NEW.org_id)
BEGIN
    SELECT RAISE(ABORT, 'graph edge endpoints must exist in the edge organization');
END;

CREATE TRIGGER IF NOT EXISTS graph_edges_org_endpoints_update
BEFORE UPDATE ON graph_edges
WHEN NOT EXISTS (SELECT 1 FROM graph_nodes WHERE id = NEW.src_id AND org_id = NEW.org_id)
  OR NOT EXISTS (SELECT 1 FROM graph_nodes WHERE id = NEW.dst_id AND org_id = NEW.org_id)
BEGIN
    SELECT RAISE(ABORT, 'graph edge endpoints must exist in the edge organization');
END;

CREATE TRIGGER IF NOT EXISTS graph_edges_provenance_immutable
BEFORE UPDATE OF id, src_id, dst_id, kind, assertion_scope,
                 asserted_by, asserted_by_kind, asserted_at,
                 source_kind, source_ref, valid_from ON graph_edges
BEGIN
    SELECT RAISE(ABORT, 'graph edge endpoints and provenance are immutable');
END;

CREATE TRIGGER IF NOT EXISTS graph_edges_valid_to_once
BEFORE UPDATE OF valid_to ON graph_edges
WHEN OLD.valid_to IS NOT NULL AND NEW.valid_to IS NOT OLD.valid_to
BEGIN
    SELECT RAISE(ABORT, 'a closed graph edge cannot be reopened; assert a new edge');
END;

CREATE TRIGGER IF NOT EXISTS graph_edges_state_no_revert
BEFORE UPDATE OF state ON graph_edges
WHEN OLD.state = 'active' AND NEW.state != 'active'
BEGIN
    SELECT RAISE(ABORT, 'an active graph edge cannot revert to proposed');
END;

CREATE TRIGGER IF NOT EXISTS graph_edges_no_delete
BEFORE DELETE ON graph_edges
BEGIN
    SELECT RAISE(ABORT, 'graph edges are closed with valid_to, never deleted');
END;
```

### Repository trait and second-backend mapping

Following the `OrgRepo` ([organization.md](organization.md)) and `MemoryRepo`
([memory.md](memory.md)) precedent, the synchronous `GraphRepo` trait and its
SQLite implementation live in `ua-store` exposing plain Rust domain types (zero
`rusqlite` types in the public signature) and **bounded adjacency primitives
only**, so writes run inside the hub's existing write transaction and commit
atomically with `ledger::append`, while `ua-store` stays free of tool logic.
Traversal algorithms (`k_hop`, bidirectional `shortest_path`, `seed_expand`
PPR) and domain validation live in `ua-graph` and call `GraphRepo` for
bounded, org- and visibility-filtered adjacency reads.

*(Note on crate boundaries: `crates/ua-memory/tests/it/boundary.rs` guards which
crates may depend on `ua-memory` — today exclusively `ua-tools` — not
`ua-memory`'s own dependencies. Placing `GraphRepo` in `ua-store` follows the
repo-in-`ua-store` precedent so `ua-memory`, `ua-org`, and `ua-graph` all share
the same storage primitives without circular crate dependencies.)*

Mapping to a second backend (PostgreSQL, roadmap Phase 3):

| SQLite construct | PostgreSQL mapping | Notes |
| --- | --- | --- |
| `TEXT` timestamps (fixed-width RFC 3339 UTC) | `TIMESTAMPTZ` (or `TEXT` if wire-parity preferred) | Half-open `[valid_from, valid_to)` translates directly; optional `tstzrange` later. |
| `meta_json TEXT CHECK (json_valid(...))` | `JSONB` | Same byte-length cap validated in `ua-graph` before insert. |
| Wide covering B-tree (`idx_graph_edges_out/in`) | `CREATE INDEX ... ON graph_edges (org_id, src_id, kind, state, valid_to, valid_from) INCLUDE (dst_id, weight)` | Index-only adjacency scans with smaller key size. |
| Partial unique indexes (`WHERE valid_to IS NULL`) | Identical PostgreSQL syntax | Same concurrency guarantees under `READ COMMITTED` / `SERIALIZABLE`. |
| Composite FK + `BEFORE INSERT` org triggers | Identical composite FK + optional PostgreSQL Row-Level Security (`RLS`) | Explicit `WHERE org_id = $1` remains mandatory; RLS is defense-in-depth only. |
| `GraphRepo` synchronous methods on `WriteTx` | Transaction-scoped handle on `sqlx` / `tokio-postgres` (or async trait migration across all repos together) | No graph-specific database (Neo4j, Cypher) is required; relational adjacency tables keep transactional parity with the ledger. |

## Migration map for existing edge tables

**Rule for C1:** C1 introduces `ua-graph`, `graph.v1`, `organization.v1.graph`,
and the governed graph tools, and **rewrites zero existing consumers**. Existing
tables, tool contracts, and tests remain untouched until C2.

| Existing surface | Location | Current role | C1 | C2+ disposition |
| --- | --- | --- | --- | --- |
| `task_dependencies` | `crates/ua-tools/src/families/core_schema.rs:46`, `tasks/graph.rs` | Explicit task prerequisite DAG (`dependency_add`, `dependency_list`, `dependency_remove`), `task_list(frontier=true)`, and `continuity` queue readiness. | Unchanged | **Moved across all organizations in C2a (`tasks.v3.depends_on_graph`, default org) and `#2717` Slice S1 (`tasks.v4.depends_on_graph_all_orgs`, remaining orgs)** to `graph_edges(kind = 'depends_on')`, written directly (not mirrored) behind `dependency_*`. All rows of `task_dependencies` are kept **frozen read-only** (not dropped) with all-organization write-blocking triggers (`task_dependencies_frozen_insert`, `task_dependencies_frozen_update`, `task_dependencies_frozen_delete`, permitting `ON DELETE CASCADE` when a parent task is deleted). Existing rows are copied into `graph_edges` with task nodes ensured through `graph_node_ensure` and `source_kind = 'import'` (lifting the wall-clock backstop during migration/import while keeping deterministic node/edge caps); copied and skipped counts (with row IDs and reasons, no organization names) are recorded in `schema_procedures` and surfaced by `system_doctor` (`database.depends_on_migration` and `database.depends_on_all_orgs_migration` for default-org readers). `dependency_remove` closes live edges with `valid_to = now` (never deletes), re-checks active principal membership inside the write transaction (`require_active_retractor`), and enforces creator-only retraction against `asserted_by` (honouring `meta_json.legacy_created_by` on migrated rows). `dependency_id` allocation honors `task_dependencies`, `graph_edges`, and `sqlite_sequence` hub-wide so deleted legacy ids are never reused. **Explicit contract change (now all organizations):** JSON shapes and `cycle_detected` stay identical, while non-default writes and retractions require an active verified immutable principal id (`principal_id_required`; new non-default rows record that principal id in `created_by`), and every organization enforces graph caps (`graph_max_nodes_per_org`, `graph_max_edges_per_org`, `graph_max_live_edges_per_node`) plus the write-time cycle-check bound (`1,000` reachable nodes / `5,000` reachable edges / `2,000 ms` backstop → `invalid_argument` / `cycle_check_bound_exceeded`). |
| `task_goal_links` | `crates/ua-tools/src/families/tasks/mod.rs:93`, `tasks/goals.rs`, `tasks/goal_links.rs` | Single goal a task serves (`goal_manage` `link`/`unlink`/`ancestry`). | Unchanged | **Moved across all organizations in C2 slice b (`goals.v3.serves_goal_graph`, default org) and `#2717` Slice S1 (`goals.v4.serves_goal_graph_all_orgs`, remaining orgs)** to `graph_edges(kind = 'serves_goal')`, written directly (not mirrored), keeping N:1 uniqueness via `idx_graph_edges_single_out_live` and the `goal_manage` contract. Both procedure parts copy legacy rows as imports and freeze `task_goal_links` across all organizations (`task_goal_links_frozen`, `task_goal_links_frozen_update`), surfacing migration summaries in `system_doctor` (`database.serves_goal_migration` and `database.serves_goal_all_orgs_migration`). **Explicit contract change (now all organizations):** replies and errors stay identical, non-default `link`/`unlink` require an active verified immutable principal id (`principal_id_required`, re-checked inside the write tx), and linking in every organization honours `graph_max_live_edges_per_node` (default `5,000`, counted on the goal node), so a goal with 5,000 live tasks refuses another link (`node_edge_limit_exceeded`) where the old table had no limit; the upgrade copy ignores every cap, so a goal already over 5,000 linked tasks after the upgrade refuses new links until some are unlinked (`graph_max_nodes_per_org` / `graph_max_edges_per_org` apply too, with closed edges counting toward the latter; see the known limit under [Bounded traversal against DoS](#bounded-traversal-against-dos)). See [C2 slice b](#c2-slice-b-task_goal_links--serves_goal). |
| `goals.parent_goal_id` | `crates/ua-tools/src/families/tasks/mod.rs:84` | Why-chain tree column (max depth 8). | Unchanged | **Stays** authoritative on `goals`; optional read-only mirror to `goal_parent` in C2 if cross-domain traversals need it. |
| `graph_canvas_scenes`, `graph_canvas_revisions` | `crates/ua-tools/src/families/graph.rs` | Excalidraw scene blob store + deterministic parser emitting `task_suggestions` and `dependency_suggestions` (**proposals only**). | Unchanged | **Stays as-is.** Canvas scenes are visual documents, never an authoritative edge store. Post-C2 UI/tools may render a `ua-graph` subgraph onto a board, while human-approved proposals still create real edges through domain tools. |
| `memory_entities`, `memory_links` | `crates/ua-memory/src/schema.rs` (`memory.links.v1`), `crates/ua-graph/src/projection.rs` | Authoritative Memory v2 entity/link store (`#3055`), projected into `ua-graph` (`memory_entity` nodes + `refers_to` edges) by K5 Slice 2 (`#3147`). | Unchanged | **Permanently accepted split (CTO D2 ruling on `#2717`, 2026-12-24):** `memory.links.v1` stays as Memory v2's entity/link store and bridges into `ua-graph` through K5 Slice 2 `projection.rs`, avoiding high-churn storage migration with no new user capability. |
| `vault_query` (`[[wikilink]]` PPR) | `crates/ua-tools/src/families/vault/query.rs` | On-the-fly disk walk + undirected Personalized PageRank over markdown files. | Unchanged | **Stays disk-authoritative in C1.** In C2+ (with track B9 content-hash vault ingest), `vault_query` reads its links from the indexed `links_to` rows the vault sync mirrored (`assertion_scope = 'vault:wikilink'`) and ranks them with its own walk, keeping the disk walk as fallback for unindexed vaults. |
| Relational FKs (`tasks.parent_id`, `deliverables.task_id`, `delegations.task_id`, `task_hold_members`, `plan_steps.plan_id`) | Their owning families | Core relational invariants enforced by owning tables. | Unchanged | **Stay authoritative** on their owning tables; projected into `graph_edges` (`subtask_of`, `produces`, `delegated_to`) in the same write transaction only where cross-domain traversal or G3 provenance needs them. For acyclic mirrors (`subtask_of`), a `cycle_check_bound_exceeded` refusal rolls back the enclosing transaction (retryable only on the 2,000 ms wall-clock backstop; node/edge caps are deterministic). |
| Team-spec topology (`delegates_to`, `reviews`, `escalates_to`, `can_observe`) | [organization.md](organization.md) (`team_specs`) | Enforced seat interaction rules inside append-only canonical JSON specs. | Unchanged | **Authoritative in `team_specs`**; projected into `graph_edges` on spec commit in C2+ in the same write transaction for graph queries and visualization, never editable directly via `graph_edge_assert`. For acyclic mirrors (`delegates_to`, `escalates_to`), a `cycle_check_bound_exceeded` refusal rolls back the spec commit (retryable only on the 2,000 ms wall-clock backstop; node/edge caps are deterministic). |

### C2 slice b: `task_goal_links` → `serves_goal`

Landed (default organization in C2 slice b, extended to all organizations in
`#2717` Slice S1). The decisions, as built
(`crates/ua-tools/src/families/tasks/goal_links.rs`):

- **All organizations (`#2717` Slice S1).** Every organization's link is a live
  `serves_goal` edge from the task's `task` node to the goal's `goal` node
  (`external_id` the decimal id, `visibility = 'org'`, no `display_label`).
  `goal_manage` `link` ensures both nodes with `graph_node_ensure` and
  asserts the edge with `assert_edge` in the action's write transaction, as a
  domain write: in the default organization `asserted_by` is the acting label
  (provisional, pre-#2790) with `asserted_by_kind` `person` for a verified
  human and `agent` otherwise (refusing labels `PrincipalId` rejects, such as
  `system`); outside the default organization `link` and `unlink` require an
  active verified immutable principal id (`AgentId`, `NodeId`, or active member
  `UserId`, refusing label-only or deactivated callers with
  `principal_id_required` inside the write transaction), with
  `source_kind = 'event'` and `source_ref = 'tool:goal_manage'`.
- **Contract parity.** Replies and errors are unchanged (aside from refusing
  labels that `PrincipalId` rejects in the default organization, requiring an
  active verified immutable principal id outside it, and applying the graph
  caps below across all organizations). A link to the goal
  the task already serves is a no-op; a link to another goal is still
  refused (`goal_task is single-valued`), so moving a task is `unlink` then
  `link`: the first closes the old edge, the second asserts a new one, and
  `idx_graph_edges_single_out_live` keeps at most one live edge per task.
  (Replacing the edge inside one `link` call would change the contract and
  is left to an explicit decision.) `ancestry` follows the live edge, then
  `goals.parent_goal_id` as before. `task_update`'s check that a moved task's
  goal is in its new project reads the same edge.
- **Close, never delete.** `unlink` retracts the edge (`valid_to = now`);
  deleting a task closes its live edge, as the old table's `ON DELETE CASCADE`
  removed the row. History stays readable as of any earlier time.
- **Events.** `goal_manage` still appends `agent.goal.linked` and
  `agent.goal.unlinked` with the same payloads. The graph primitives add
  their own `agent.graph.node_created` (each node once),
  `agent.graph.edge_asserted` and `agent.graph.edge_retracted`, in the same
  transaction; they are different channels, so no `agent.goal.*` count
  moves. A refused link writes nothing.
- **Limits (explicit contract change, all organizations).** Linking honours
  `graph_max_nodes_per_org`, `graph_max_edges_per_org` and
  `graph_max_live_edges_per_node`. The last is a contract change at scale: a
  goal with 5,000 live tasks (the default cap) refuses another link
  (`node_edge_limit_exceeded`). The upgrade copy applies no cap, so a goal
  already over the cap refuses new links until tasks are unlinked.
  `graph_org_counts.edge_count` counts closed edges too, so link/unlink churn
  counts toward `graph_max_edges_per_org` permanently (the known limit under
  [Bounded traversal against DoS](#bounded-traversal-against-dos)).
- **Migration.** `goals.v3.serves_goal_graph` (default organization) and
  `goals.v4.serves_goal_graph_all_orgs` (all remaining organizations) copy each
  `task_goal_links` row whose task and goal belong to the same organization and
  whose task has no live edge, through `MigrationGraph` (`graph_node_ensure`
  and `assert_edge`, no ledger event, no caps, `CycleCheckPolicy::for_import()`),
  onto a `system` import edge (`source_kind = 'import'`,
  `source_ref = 'import:task_goal_links:<task_id>'`, `valid_from` the row's
  `linked_at` when it is a timestamp no later than now, else the import time
  with the raw value in `meta_json.legacy_linked_at`; `meta_json.linked_by`).
  Neither part deletes a row; each records a summary (total, copied, skipped by
  reason `missing_task` / `missing_goal` / `already_linked`, and neutral
  skipped task ids without organization names) in its audit SQL
  (`schema_procedures`), and `system_doctor` reports them as
  `database.serves_goal_migration` and
  `database.serves_goal_all_orgs_migration` (and in the `database` detail when
  rows were skipped) to default-organization readers.
- **Old table.** `goals.v3.serves_goal_graph` originally installed
  `task_goal_links_default_frozen` and `task_goal_links_default_frozen_update`
  for the default organization; `goals.v4.serves_goal_graph_all_orgs` replaces
  them with unconditional all-organization triggers (`task_goal_links_frozen`
  on insert and `task_goal_links_frozen_update` on update). Neither part
  deletes a row, but the rows are not a permanent archive: `unlink` removes the
  task's legacy row along with closing its edge, and deleting the task cascades
  it (the closed edge keeps the history). A skipped row is served to no one
  when its task or goal belongs to a different organization, and is hidden
  behind the task's live edge when it had one; reads fall back to the old table
  only for a task with no live edge (none on a database that applied the parts
  in order). `ua import python-hub` writes legacy links the same way
  (`source_ref = 'import:<source hash>'`) instead of rows, and refuses up
  front a target where a task it would link already has a live edge.
- **No node updates.** Nothing in C2 slice b calls `graph_node_update`, so
  C2b adds no entry to `DOMAIN_UPDATE_CALL_ALLOWLIST` (later consumers
  `crates/ua-graph/src/projection.rs` and
  `crates/ua-tools/src/families/vault/graph_index.rs` are allowlisted for
  their own domain projections).

## Alignment with `memory.md` step 5

[memory.md](memory.md) §4 and §5 specify the entity/link store and the graph
retrieval leg in Memory v2's build order. `ua-graph` lines up with §5 as
follows:

- **Exact §5 traversal semantics and caps:** The memory graph leg runs as a
  caller-scoped expansion from up to **5 seed notes** returned by the content
  legs, reading at most **16 entities per seed** (`MAX_SEED_ENTITIES`), fanout
  **10 per seed**, scan budget **100** (`fanout × 10`), returning at most **20**
  notes, and skipping any `memory_entity` whose **caller-eligible** degree
  exceeds **25** (hub cutoff). It walks both:
  1. 1-hop live, accepted (`state = 'active'`, `valid_to IS NULL` / active at
     `as_of`) note-to-note edges (`supersedes`, `contradicts`, `evidence`,
     `extends`, `derives`) in either direction, and
  2. 2-hop co-entity neighbors (`memory_note --mentions--> memory_entity <--mentions-- memory_note`).
- **Eligibility before every cap and degree count:** Matching [memory.md](memory.md)
  §5, every node-visibility filter (`org_id`, `visibility`, `team_id`,
  `owner_type`, `owner_id`, `superseded_by`, `as_of`, expiry) executes inside
  the innermost SQL query **before** computing entity document frequency,
  evaluating the >25 hub cutoff, or applying scan/fanout caps. Hidden notes in
  the same organization never push an entity over the hub cutoff, shift a
  neighbor's score, or consume scan budget.
- **Mapping to `ua-graph` primitives:**
  - `memory_entities(org_id, note_id, kind, value, retired_at)` maps to
    `graph_nodes(kind = 'memory_entity', external_id = '<kind>:<value>')` +
    `graph_edges(kind = 'mentions', valid_to = retired_at)`.
  - `memory_links(org_id, src_id, dst_id, rel, asserted_by, proposed, actor, created_at, retired_at)`
    maps to `graph_edges(kind = rel, assertion_scope = 'note:<asserting_note_id>', state = 'proposed'|'active', asserted_by = <stable_principal_id>, valid_to = retired_at)`.

### Architectural rulings with `memory.md` (resolved in C0)

1. **One shared graph store with accepted Memory v2 bridge (amended 2026-12-24,
   CTO D2 ruling on `#2717`):** `graph.v1` is the shared cross-domain edge
   store. `memory.links.v1` (`memory_entities` / `memory_links`, `#3055`)
   landed in `ua-memory` for Memory v2 and bridges into `ua-graph` via K5
   Slice 2 (`crates/ua-graph/src/projection.rs`, `#3147`, `memory_entity`
   nodes + `refers_to` edges). That split is accepted permanently — no
   separate migration of `memory.links.v1` into `graph_edges` is planned
   without new user capability.
2. **`asserted_by` means only the principal:** `asserted_by` is always the
   asserting principal (`PrincipalId`); memory's per-note assertion ownership
   ("keep live until every asserting note retires") lives in
   `assertion_scope = 'note:<note_id>'`. `'default'` rows store a provisional
   label; outside `'default'`, non-system writes require a verified immutable
   principal id (`AgentId`, `NodeId`, or active member `UserId` per I7e +
   `#3125`), else `principal_id_required`.
3. **Close with `valid_to`, never delete (with mirror-close carve-out):**
   `graph_edges_no_delete` stands. When an authoritative domain column changes
   (for example `memory_restore` clearing `superseded_by`), the owning domain
   closes its mirrored edge (`source_kind = 'mirror'` or enclosing event `seq`)
   by setting `valid_to = now` — distinct from topical retirement. Re-mirroring
   inserts a new row with a new ULID, permitted by `idx_graph_edges_live_unique`.
4. **`GraphRepo` in `ua-store`:** `GraphRepo` and its SQLite implementation
   live in `ua-store` (beside `OrgRepo` and `MemoryRepo`), exposing bounded
   adjacency primitives only while `k_hop`, `shortest_path`, and `seed_expand`
   stay in `ua-graph`. (`crates/ua-memory/tests/it/boundary.rs` guards which
   crates may depend on `ua-memory` — `["ua-tools"]` — not `ua-memory`'s own
   dependencies; `ua-memory` already depends on `ua-org` for `authz`.)

## Benchmark floor (C1 acceptance gate)

C1 must include a reproducible benchmark harness (invoked as a bench binary or
`--release` bench test, never shipping fixture data inside the production `ua`
library) and **meet or beat every floor below before merge**.

### Fixture shape

- **Determinism:** fixed PRNG seed (`0x5541_4752_4150_4801`), on-disk SQLite
  WAL database in a temporary directory (measures real page-cache and WAL
  behavior, not `:memory:`), `PRAGMA foreign_keys = ON`, all `graph.v1` and
  `organization.v1.graph` triggers and indexes active.
- **Scale:**
  - **20,000 nodes** and **100,000 live edges** (`valid_to IS NULL`) plus
    **10,000 historical closed edges** (`valid_to IS NOT NULL`), total 110,000
    edge rows.
  - **2 organizations:** 90,000 live edges in org A (`'default'`) and 10,000
    live edges in org B (seeded inside the bench harness using
    `asserted_by = 'system'`, `asserted_by_kind = 'system'`,
    `source_kind = 'import'`, respecting the pre-#2790 non-default-org
    principal rule), exercising `org_id` index selectivity on every read.
- **Degree distribution** (heavy-tailed, matching task/memory/vault graphs):
  - 70.0% ordinary nodes (degree 2–10),
  - 25.0% medium nodes (degree 11–50),
  - 4.5% high-degree nodes (degree 51–200),
  - 0.5% super-hubs (degree 500–2,000, exercising degree-cap and hub-skip
    guards).
- **Kind and visibility mix:**
  - Nodes: 40% `memory_note`, 25% `memory_entity`, 15% `task`, 10% `vault_note`,
    10% across `agent`, `person`, `skill`, `plan`, `run`, `deliverable`.
  - Visibility: 85% `org`, 10% `team` (across 5 teams), 5% `private` (across 20
    owners).
  - Edges: 35% `mentions`, 20% `links_to`, 15% `depends_on`, 10% `extends`, 10%
    `evidence`, 10% across `produces`, `executes`, `delegates_to`, `supersedes`.

### Required C1 floors

Measured in `--release` with warmed SQLite page cache over 200 deterministic
queries per workload (reporting p50, p95, p99, and hardware/SQLite version in
the C1 PR):

| Workload | Parameters | Floor |
| --- | --- | --- |
| Batched edge insert | 1,000 edges/tx across 100k edges, triggers + indexes active | **≥ 15,000 edges/sec** |
| Single governed edge write (normal) | 1 edge + `ledger::append` in one write transaction, including write-time acyclicity check on a 500-hop `depends_on` chain | **≤ 3 ms p95** |
| Cycle-check bound-hit probe | 1 `depends_on` write exceeding `CYCLE_CHECK_MAX_NODES` (1,000) / `CYCLE_CHECK_MAX_EDGES` (5,000) / `CYCLE_CHECK_DEADLINE_MS` (2,000 ms backstop) | **≤ 60 ms p95**, refused with `invalid_argument` (`cycle_check_bound_exceeded`) |
| 2-hop `k_hop` (100k edges) | 3 seeds, `max_hops = 2`, `max_degree_per_node = 50`, `max_nodes = 100`, `as_of` active, org-fenced | **≤ 15 ms p95** (≤ 25 ms p95 with `memory_note` sub-org visibility filter) |
| `seed_expand` PPR (100k edges) | 5 seeds, 2-hop bounded subgraph (≤5,000 nodes, ≤25,000 edges), `damping = 0.85`, `max_iters = 30`, `eps = 1e-6`, `max_results = 10` | **≤ 40 ms p95** (≤ 20 ms p95 on exact ≤5k-node subgraphs) |
| `shortest_path` (100k edges) | Bidirectional BFS, `max_depth = 4`, `max_expanded_edges = 10,000` | **≤ 15 ms p95** |
| Super-hub DoS probe | `k_hop` (`max_hops = 3`) and `seed_expand` seeded directly on a 2,000-edge super-hub | **≤ 50 ms p95**, bounded memory, `truncated = true` |

**SQLite writer memory budget:** `ua-store` sets `PRAGMA cache_size = -16384`
(16 MiB) and `PRAGMA wal_autocheckpoint = 4000` (16 MiB WAL threshold) on the
**single writer connection only** (+14 MiB over SQLite's 2 MiB default, total
across the hub). Read pool connections keep SQLite's default 2 MiB page cache
and `mmap_size` is left unset. Measured on the 100k-edge fixture with quotas
enabled, stock SQLite writer defaults yield `8,223 edges/sec` batched insert and
`3.89 ms` p95 (`27.53 ms` p99) single governed writes due to index cache spills
and mid-burst checkpoints, versus `16,383 edges/sec` and `2.53 ms` p95
(`2.86 ms` p99) with the 16 MiB writer-only budget.

## Security model

### Cross-org probing and same-org visibility

- **Caller-bound tenancy:** `org_id` always comes from the verified
  `Caller.org_id`. Tool argument structs use `#[serde(deny_unknown_fields)]`
  and never accept an `org_id` parameter. Unknown or suspended organizations
  are refused at `Registry::admit` before any handler runs.
- **Zero existence oracle across organizations:** Any lookup, traversal,
  shortest-path query, or edge write naming a `node_id`, `(kind, external_id)`,
  or `edge_id` that exists only in another organization returns the **exact
  same error or empty result** (`not_found` for point/endpoint queries, empty
  list for expansions) as an identifier that does not exist anywhere in the hub.
  Error text never discloses foreign counts, labels, or node kinds.
- **Same-org visibility without side channels:** For node kinds that carry
  sub-org visibility (`memory_note`, and any future restricted kind), the
  caller's visibility predicate runs inside every adjacency query **before**
  degree counts, hub cutoffs, PPR transition normalization, shortest-path
  expansion, and result caps. A readable source stays visible when its target
  is private. The link appears in neither direction and cannot connect two
  readable nodes through a hidden intermediate node. Exact PPR counts a link
  against the edge cap only when both endpoints are in the caller's filtered
  node set. Adding hidden links cannot by itself exhaust that cap and switch
  ranking to bounded expansion. This protects result content and metadata
  (the Step 4 before/after invariant in [software-factory.md](software-factory.md)).
  Query time can still vary, and the SQLite deadline still applies.

### Bounded traversal against DoS

- **Hard non-overridable caps:** Every read operation clamps or refuses bounds
  above its hard maximum (`max_hops ≤ 4`, `max_depth ≤ 6`, `seed_ids ≤ 20` / 50
  for PPR, `max_degree_per_node ≤ 200`, `max_visited_edges ≤ 10,000` / 25,000
  for PPR, `max_nodes ≤ 500`, `max_edges ≤ 1,000`, `max_iters ≤ 50`,
  `deadline_ms ≤ 2,000`). Write-time acyclicity checks enforce
  `CYCLE_CHECK_MAX_NODES = 1,000`, `CYCLE_CHECK_MAX_EDGES = 5,000`, and
  `CYCLE_CHECK_DEADLINE_MS = 2,000` ms backstop, refusing `invalid_argument` with distinct
  reason codes `cycle_detected` (real cycle) vs `cycle_check_bound_exceeded`
  (any bound exceeded).
- **Cycle immunity:** All traversals track visited node IDs in memory; cyclic
  subgraphs cannot cause infinite recursion or exponential blowup.
- **Storage and payload caps:** Configurable per-organization quotas
  (`graph_max_nodes_per_org`, `graph_max_edges_per_org`, enforced in O(1) via
  `graph_org_counts`), per-node live-edge cap (`graph_max_live_edges_per_node`,
  default `5,000`, counting live outgoing + incoming edges on both endpoints and
  refusing with `node_edge_limit_exceeded`), JSON metadata byte limits (`8 KiB`
  on nodes, `4 KiB` on edges), `external_id` length limit (256), and standard
  policy rate limits on write tools. **Known limit:** `graph_org_counts.edge_count`
  is monotonic across all historical rows (because `graph_edges` rows are closed
  with `valid_to` and never deleted), so repeated add/retract churn on
  dependencies, goal links, or other edges counts permanently toward the
  `2,000,000` per-org `graph_max_edges_per_org` cap; operators with high edge
  churn can raise `graph_max_edges_per_org` until a live-edge quota or archival
  split is added.

### Who may create/mutate nodes and assert/retract edges

All graph reads and writes pass through `Registry::call` (profile → policy →
approval gate → typed arguments → handler → same-transaction ledger event).
Authority comes from `ua-org::authz` (identity and membership), never from a
session profile:

1. **No public `graph_node_upsert` or `graph_node_update` tool; nodes are domain-owned per kind.**
   Neither C1 nor C2 exposes a public generic node-creation, node-upsert, or
   node-update tool. Instead, `ua-graph` / `GraphRepo` exposes internal
   primitives for **domain code paths only**:
   - `graph_node_ensure(org_id, kind, external_id, provenance)` creates the node
     row if absent (recording its immutable provenance) and touches nothing else
     if the row already exists.
   - **C2 slice 1 (landed):** `graph_node_update` updates only the mutable
     columns (`visibility`, `team_id`, `owner_type`, `owner_id`,
     `display_label`, `meta_json`, `archived_at`) and appends
     `agent.graph.node_updated` in the same write transaction;
     `graph_edge_update_weight` updates `graph_edges.weight` on live edges and
     appends `agent.graph.edge_updated` in the same write transaction. A
     workspace source-scan guard (`crates/ua-graph/tests/it/update_guard.rs`)
     enforces:
     - an explicit file allowlist (`DOMAIN_UPDATE_CALL_ALLOWLIST`, empty in C2
       slice 1; currently holding `crates/ua-graph/src/projection.rs` and
       `crates/ua-tools/src/families/vault/graph_index.rs`, while
       `families/graph_store.rs` and `ua-server` are permanently forbidden) for
       calling `graph_node_update` / `graph_edge_update_weight`;
     - no direct calls to `GraphRepo::update_node_mutable` /
       `update_edge_weight` outside `crates/ua-graph/src/write.rs` and
       `crates/ua-store/src/graph.rs`;
     - no `UPDATE`, `INSERT OR REPLACE`, `REPLACE INTO`, or
       `ON CONFLICT ... DO UPDATE` targeting `graph_nodes`, `graph_edges`, or
       `graph_org_counts` (across unquoted, single/double/backtick/bracket
       quoting and any schema prefix) outside their exact sanctioned sites in
       `crates/ua-store/src/graph.rs` and `crates/ua-graph/src/schema.rs`;
     - no `format!` literals with a dynamic `{...}` table slot in `UPDATE` or
       `REPLACE` statements across crates that use the graph tables.
     *(Static-scan limit: arbitrary runtime SQL string concatenation outside
     `format!` cannot be caught statically; SQLite immutability and no-delete
     triggers still protect identity, provenance, and row retention at the
     database layer, while code review guards against dynamic SQL builders.)*
   Both node creation and every mutable-field update (`visibility`, `team_id`,
   `owner_type`, `owner_id`, `display_label`, `meta_json`, `archived_at`) are
   domain-owned per node kind — `visibility`, `owner_*`, and `team_id` change
   only through the owning domain code path. This prevents forging `approval`,
   `policy_revision`, or `person` nodes and prevents flipping an existing
   `person`/`agent` node to `private` through a generic tool.
2. **Domain-owned edges cannot be forged via generic graph tools.** Edges
   representing governance, approvals, deliverables, team topology, memory
   entity indexing, memory evidence, or authoritative domain links
   (`approved_by`, `governed_by`, `reviewed_by`, `produces`, `executes`,
   `executed_by`, `delegates_to`, `reviews`, `escalates_to`, `can_observe`,
   `depends_on`, `subtask_of`, `serves_goal`, `goal_parent`, `delegated_to`,
   `uses_skill`, `promoted_from`, `supersedes`, `derives`, `mentions`,
   `evidence`) may be written **only** by their owning domain code path. Calling
   generic `graph_edge_assert` or `graph_edge_retract` with one of those kinds
   is refused (`domain_owned_edge`). In particular, `mentions` is strictly
   domain-owned by `ua-memory` / vault ingest (drives the memory graph leg's hub
   cutoff and PPR retrieval scores), and `evidence` is strictly domain-owned by
   `ua-memory` (`memory.evidence` is the single authority with owner-only
   `task:` refs; allowing generic assertions would bypass the owner rule and
   shift the memory graph leg).
3. **Generic assertions (`extends`, `contradicts` as `proposed`, `links_to`,
   `plan_tracks`):**
   - **Never create nodes:** `graph_edge_assert` never creates missing nodes;
     both endpoint nodes must already exist in the caller's organization
     (`org_id`), else the call returns `not_found` identically for missing and
     foreign-org endpoints (zero existence oracle). In C1, domain code paths and
     tests create nodes via internal `graph_node_ensure`.
   - Require a verified caller (`ActorKind::Human` or `ActorKind::Agent`) in
     the target organization; anonymous callers cannot write.
   - Outside `'default'`, non-`'system'` writes require a verified immutable
     principal id (`AgentId`, `NodeId`, or active member `UserId` per I7e +
     `#3125`), enforced in both `ua-tools` (`families/graph_store.rs`) and
     `GraphRepo` in `ua-store`; callers without one are refused
     (`principal_id_required`).
   - Require read visibility on **both** endpoint nodes (prevents linking to or
     probing hidden records), and validate endpoint node kinds against the typed
     edge table (`invalid_endpoint_kind`).
   - Require `valid_from = asserted_at` (no caller-supplied backdating) and
     `valid_to IS NULL` on assert (`valid_to <= now` on retract).
   - Every write records `asserted_by` from the verified caller's `PrincipalId`
     (never caller-supplied).
4. **Retraction (`graph_edge_retract`, sets `valid_to = now`):**
   - Allowed only on generic-assertable edge kinds, for the original
     `asserted_by` principal, an `Authority::Operator` (`org_admin`+ once
     memberships land), or `Authority::LifecycleOperator` for fleet maintenance
     — all checked via `ua_org::authz::require` in `ua-tools`
     (`families/graph_store.rs`) before calling `ua-graph`.
   - Retracting another principal's edge as an operator records the retractor
     in the `agent.graph.edge_retracted` ledger event while leaving the edge's
     original `asserted_by` untouched.
5. **Profile exposure (C1):**
   - Read tools (`graph_node_get`, `graph_neighbors`, `graph_traverse`,
     `graph_shortest_path`, `graph_expand`) are `.read_only()` and exposed to
     standard read-capable profiles.
   - Write tools (`graph_edge_assert`, `graph_edge_retract`) are omitted from
     read-only profiles (`public`, `research`, `reviewer`) and remain subject to
     `approval_tools` and policy rules. There is no `graph_node_upsert` tool.

## Slices and gates

| Slice | Scope | Gate |
| --- | --- | --- |
| **C0** | This document (`docs/graph.md`). | CTO design read + independent diff read. No code. |
| **C1** | `GraphRepo` (SQLite) in `ua-store`, `crates/ua-graph`, `graph.v1` + `organization.v1.graph`, `org_classification.rs` entry, governed tools (`graph_node_get`, `graph_neighbors`, `graph_traverse`, `graph_shortest_path`, `graph_expand`, `graph_edge_assert`, `graph_edge_retract`), internal `graph_node_ensure`, isolation & DoS tests, benchmark harness meeting [Benchmark floor](#benchmark-floor-c1-acceptance-gate). | Independent review + benchmark floor + CI/Cloud Build green. |
| **C2** | Consumer migrations, one PR per consumer: C2 slice 1 (landed: `graph_node_update`, `graph_edge_update_weight`, workspace update guard), **C2a (landed across all orgs: `task_dependencies` → `depends_on`, frozen legacy table)**, **C2b (landed across all orgs: `task_goal_links` → `serves_goal`, frozen legacy table)**, **C2c (landed: `memory_note` live visibility join)**, **vault `links_to` indexed PPR (landed: `#3146`)**, **KG K1–K8 + K5 S2 `memory_entity` projection (landed: `#3142`/`#3147`)**, **S1 (landed: all-org C2a/C2b cutover, closes `#2717`)**, **`#3257` S3 (landed: `ua kg bench` extraction)**, **`#3257` S2 (landed: derived `GET /api/platform/provenance-graph` read model over `evidence_report`)**. Lineage mirrors, `live_edge_counters`, and `team_specs` topology (blocked on `organization.v3`) remain tracked in `#3257`. | Per-consumer parity + isolation tests. |
| **C3** | **Landed (`docs/workflow-graph.md`, C3a–C3d):** dependency-driven workflow graph runner, skips, and step-attempt journal. | Complete on `main`. |

**What C1 must not do:** no consumer rewrites, no `graph.links.v1`, no
`memory_links` / `memory_entities` tables, no `graph_node_upsert` public tool,
and no label-based identity in a non-default organization.

## Ruling — `memory_note` visibility is read from `memory` (2026-11-30)

Appended by the CTO, owner of this lane, to close open question 1. It decides
the read path only: no schema part changes here, and nothing in C1 is
retrofitted.

**Decision: join `memory` at read time. Do not mirror visibility into
`graph_nodes` with a trigger.**

1. **The failure mode is a disclosure.** A note narrows from `org` to
   `private`. If the graph copy is stale, traversal keeps returning it to
   callers who may no longer read it. A join has no window in which that can
   happen, because the predicate is evaluated against the row that decides it.
2. **`memory.md` §5 already requires this shape.** Eligibility runs inside the
   innermost query, *before* document frequency, the >25 hub cutoff and the
   scan budget. A mirror makes those filters read a second copy of a column
   whose authority is `memory`, so "before the cap" would mean "before the cap,
   on a copy that may lag".
3. **The join is bounded.** One unique-index lookup per candidate
   (`memory.id` is `UNIQUE`; `seq` is the primary key), and candidates are
   already bounded by the scan budget and the fanout caps. The mirror saves
   that lookup; the cost of drift is a leaked note.
4. **A trigger cannot see every writer.** `memory` is written by the memory
   family, by restore, and by any part that runs SQL in its own path. No
   `graph_nodes` trigger observes an `UPDATE` that never happened, and the
   append-only graph shape makes re-synchronisation a write rather than a
   correction.

**Mechanically:**

- `graph_nodes.visibility` / `team_id` / `owner_type` / `owner_id` stay
  authoritative for every non-`memory_note` kind. For `memory_note`, now that
  `memory.scope.v1` (`#2847`) has landed the visibility columns on `memory`,
  the `graph_nodes` columns are a **pre-filter only**: a narrowing that can
  never *widen* what `memory` allows (see *What the join enforces* below).
- Every read that can return a `memory_note` joins `memory` on
  `(org_id, id)` and applies §5's eligibility list there, inside the innermost
  query, before caps — the part of that list the columns can support today,
  and the rest as the columns land.
- One test pins the behaviours: narrowing a note in `memory` alone (no
  `graph_nodes` write) removes it from `neighbors`, `k_hop` and `seed_expand`
  in the same transaction, and widening it in `graph_nodes` does not make a
  private note visible.
- One guard test pins the shape, and it names its own mechanism: it reads
  `crates/ua-store/src/graph.rs` and fails on any node read of either shape
  (`FROM graph_nodes` or `JOIN graph_nodes`) that lacks `push_visibility_sql`,
  rather than asserting a behavioural outcome that a differently-shaped query
  could also satisfy. A later "optimisation" that trusts the mirror then fails
  CI rather than review.

**`memory.v1` is a dependency of a graph database.** The join is
unconditional: a database without the memory schema cannot read nodes at all —
the read fails naming the missing table rather than returning `memory_note`
rows unfiltered. Skipping the predicate when the table is absent was
considered and refused, because it reopens the disclosure the join exists to
close. The store-level tests in `ua-graph` build a documented shape stub of
`memory` (a dev-dependency on `ua-memory` would still be a direct call path
that skips the registry, `crates/ua-memory/tests/it/boundary.rs`) and the
governed-path tests in `ua-tools` run against the real memory schema; both pin
that refusal.

**One choke point.** `push_visibility_sql` in `crates/ua-store/src/graph.rs`
builds this predicate for every node read, so a new node query inherits it
without repeating it. A source-scan test fails if a `FROM graph_nodes` reader
skips it; the only exempt sites are the `find_node_by_*_internal_sql` writer
lookups, which must see a row regardless of the caller's visibility.

**What the join enforces (`memory.scope.v1` landed under `#2847`).** When C2c
first landed, `memory` carried only `org_id` and lifecycle columns; since
`memory.scope.v1` (`#2847`) added `visibility`, `owner_type`, `owner_id` and
`owner_verified`, `push_visibility_sql` (`crates/ua-store/src/graph.rs`)
enforces the original C2c predicates below, the not-deleted predicate
(`MEMORY_NOT_DELETED_M`, the `meta:deleted` tag) and the note's own visibility
(`push_memory_visibility_sql`):

1. **Existence.** An inner join on `(org_id, id)`, so a `graph_nodes` row
   whose note has been deleted or never existed is not returned by
   `neighbors`, `k_hop` or `seed_expand`.
2. **The organization fence.** `m.org_id` is the caller's organization, so a
   note from another organization cannot be reached through a graph node even
   if that node were mis-scoped.
3. **Supersession.** `m.superseded_by IS NULL`, unconditionally. A traversal
   cannot opt out (owner decision, 2026-11-30): a graph walk answers "what is
   connected to this now", and returning a superseded note would carry an old
   value along a path the caller never asked to trust. A search may ask for
   history; a traversal may not. There is therefore no
   `include_superseded` input on any graph read, and adding one would reverse
   this decision rather than extend it.
4. **Expiry.** `expires_at` is not in the past, unconditionally, for the same
   reason as supersession. `valid_from` / `valid_to` are **not** applied: the
   predicate has no `as_of` to bracket, and the `as_of` a traversal carries
   filters edges, not the note's validity. Adding a note-validity bracket is a
   later, deliberate slice, and it has to decide what a node-only read (which
   carries no `as_of` today) does at the same time.
5. **Private / org visibility (`memory.scope.v1`, `#2847`).**
   `push_memory_visibility_sql` admits a note that is `org`-visible, or
   `private` and owned by the caller (`m.owner_type`, `m.owner_id`), in the
   same innermost position before caps. The `team` tier does not exist on
   `memory` yet; it waits for `memory.scope.v2` (see [memory.md](memory.md)).
   The visibility columns on `graph_nodes` are therefore a pre-filter only for
   `memory_note` and can never widen what `memory` allows.

**Not decided here:** whether `graph_nodes` retains its four visibility columns
for `memory_note` long-term or relies solely on the `memory` join. Today they
remain populated as a pre-filter that never widens `memory` visibility.

## Remaining open questions (C2 / CI details)

1. ~~Authoritative visibility for `memory_note` nodes in C2~~ — **resolved
   2026-11-30** by the ruling above.
2. **CI benchmark enforcement.** Shared CI runners have variable CPU timing.
   Confirm whether CI should run a smaller deterministic smoke fixture (for
   example 10k edges + super-hub DoS + B4 cycle-check bound) while the full
   100k-edge floor is verified on a pinned local/Cloud Build run and recorded
   in the C1 PR.
