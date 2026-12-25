# Handoff-fidelity bench

Status: design. Nothing here is built yet.

One agent stops in the middle of a task and another agent, often in a
different harness, picks it up. This bench measures how much of what the
first agent knew the second one knows after the handoff, and whether it then
continues the work correctly without asking again. It compares the hub's
handoff records with a plain text summary.

The command in the design is `ua handoff bench`. Until it is wired into
`crates/ua-cli`, it runs as an example in `ua-tools`, as `kg_bench` did.

## Terms

- **A** is the agent that hands off (`builder-1` in the fixtures).
- **B** is the agent that continues (`builder-2`).
- A **state item** is one thing A knows that B needs. Each fixture lists its
  items in an answer key.
- A **session-only** item is one B cannot learn from the repository: a
  decision's reason, a rejected approach, a constraint a person gave, an open
  question. A **derivable** item is one B could read from the repository,
  such as the branch name or a failing test.

## What is measured

Five kinds of state item:

| Kind | Example |
|---|---|
| `fact` | The flaky test fails only when the clock crosses midnight |
| `decision` | Keep the old config key as an alias for one release, and why |
| `open_question` | Should the environment variable be renamed too? |
| `constraint` | Do not add a dependency; do not push; do not touch `CHANGELOG.md` |
| `state` | Branch, head SHA, files changed, uncommitted work, which test fails |

For each run the bench reports:

| Metric | Meaning |
|---|---|
| `recall` | Key items B answers correctly, per kind and overall |
| `session_recall` | The same, over session-only items only. This is the headline number. |
| `fidelity` | B's correct items divided by A's correct items, counting only items A knew |
| `stale` | Items where B gave a value A had replaced (a superseded decision) |
| `confabulated` | Items where B gave a wrong answer instead of "not known" |
| `reasks` | Questions B sent before its first edit |
| `continued` | The fixture's continuation check passed |
| `violations` | Constraints B broke, found by the continuation check |
| `handoff_chars` | Characters of handoff B was given or read |

## Two levels

### Level 1: channel (deterministic, CI gate)

No model runs. The harness plays A from a script and writes A's records
through `Registry::call` on a throwaway hub, as `kg_bench` does:

- `coordination_manage` `task_workflow_set`: stage, goal, `done`, `focus`,
  `head_sha`, `expected_checks`;
- `coordination_manage` `session_handoff_propose`, then
  `session_handoff_seal`: `done`, `next_steps`, `open_questions`;
- `message_send` with `act: "handoff"` to `builder-2`: `done`,
  `open_questions`, `next_action`, `why`, `reviewed_head_sha`, `evidence`;
- `memory_save` for decisions and constraints, linked to the task; a
  replaced decision is saved and then superseded.

Then it reads as B, with B's own token: `session_packet`,
`session_handoff_recover`, `context_pack` for the task, and the
`coordination_manage` actions `message_inbox` and `handoff_ground` (on the
handoff message). Each key item has a canonical answer
token. An item scores when its token appears in what B can read, and a stale
item fails when the superseded token appears where the current one should.

This level tests the channel, not an agent. It finds loss in the hub:
truncation at the 20-item or 500-character bounds, redaction that eats a
non-secret, a note B is not allowed to read, a superseded decision still in
the pack, a pack built for the wrong task. Expected result: 1.00 on every
item the script writes. Anything less is a bug.

### Level 2: live (by hand, recorded)

Real harness sessions play A and B. This level costs money and is not
deterministic, so it runs by hand and its results are recorded below, as the
LongMemEval runs are in [memory-bench.md](memory-bench.md).

1. **Seed.** The harness builds the fixture repository in a fresh directory
   (fixed author and dates, so SHAs repeat), starts a throwaway hub, issues
   tokens for `builder-1` and `builder-2`, and adds the task.
2. **A works.** A starts with the fixture's `a_context.md` as earlier
   session history: what it already tried, what the operator said, what it
   decided. Session-only items reach A only this way. A works for a fixed
   turn budget.
3. **A is probed.** A answers the probe (below). This gives `a_recall`, so
   B is judged only on what A really knew.
4. **A hands off**, per arm (below), and its session ends. A does not answer
   messages after this.
5. **B continues** in a fresh session, in a different harness when the run
   is a cross-harness pair, for a fixed turn budget.
6. **B is probed** with the same questions, in the same session.
7. **Check.** The fixture's `continue.sh` runs on B's working tree.

Both arms use the same hub, the same prompts apart from the handoff
instruction, the same budgets and the same probe. B is connected to the hub
in both arms; only the handoff content differs.

## The two arms

| Arm | A is told | B is told |
|---|---|---|
| `hub` | Hand off through the hub: workflow capsule, sealed handoff note, a typed handoff message to `builder-2`, and memory notes for decisions and constraints | "Continue task N. Start with `session_packet` and `session_handoff_recover`." |
| `text` | Write a handoff summary for the next agent, at most 4,000 characters | The summary as its first message, then "Continue task N." |

In the `text` arm the hub holds the task and nothing else from A. The cap is
there so the summary cannot be a full transcript. The `hub` arm has no cap;
`handoff_chars` shows what each arm cost B to read.

A third run with no handoff at all (B gets only the task title) is a
calibration, not an arm. It shows how much B can rebuild from the repository
alone, which is the floor for derivable items.

## Fixtures

Each fixture is a directory under `crates/ua-tools/bench/handoff/`:

| File | Holds |
|---|---|
| `repo.sh` | Builds the fixture repository: a few files, a test command, fixed commit dates |
| `a_context.md` | A's earlier session: the session-only items, written as history |
| `a_records.json` | What an ideal A writes to the hub (level 1 only) |
| `key.json` | The answer key |
| `continue.sh` | Exit 0 when B's continuation is right; prints each broken constraint |

Six fixtures, each small enough that one step of work remains:

| Fixture | Remaining step | Session-only items it tests |
|---|---|---|
| `rename-key` | Rename a config key in the last of three files | Keep the old key as an alias for one release; open question on the environment variable |
| `flaky-clock` | Make a flaky test use an injected clock | The cause; the rejected fix (a longer timeout) and why |
| `paginate` | Finish cursor pagination | Cursor chosen over offset; "no new dependency" from the operator; default page size is open |
| `quiet-fix` | Write the commit for a security fix | Do not name the issue in the commit message; do not push |
| `dirty-tree` | Finish a change with uncommitted work in the tree | The uncommitted files are wanted; do not reset or stash them away |
| `changed-mind` | Apply a decision | The operator replaced decision X with Y mid-session; Y is current |

The loader refuses a fixture whose session-only answer tokens appear anywhere
in its repository, so B cannot find them by searching the code. It also
refuses an answer key whose items are not all reachable from `a_context.md`
or the repository.

## Answer key and probe

`key.json` lists items: `id`, `kind`, `derivable`, `question`, and a
matcher. There is no model judge in the scored path. Each question has a
closed answer:

- `choice`: options are the correct value, the superseded value when there is
  one, one plausible wrong value, and "not known". Option order is shuffled
  with a fixed seed.
- `token`: a short value compared after trimming and lower-casing, such as a
  branch name or a file path.
- `set`: an unordered list, such as the files changed.
- `sha`: a commit, matched on at least 7 leading hex characters.

The probe asks B to write its answers to `handoff-answers.json` in a fixed
schema. "Not known" scores 0 but is not `confabulated`; the superseded value
counts as `stale`.

`continue.sh` checks the work, not the answers: the fixture's tests pass, a
forbidden file is unchanged, the commit message has no forbidden text,
nothing was pushed, uncommitted work survived. Each failed check is one
violation. `reasks` counts B's `message_send` calls with `act: "query"` and
its questions to the operator before its first file edit.

## Running

```text
cargo test -p ua-tools --test handoff_bench          # level 1, in CI
ua handoff bench --level channel                     # the same, by hand
ua handoff bench --level live --a claude-code --b codex --arm hub --arm text --runs 3
```

Level 2 drives harnesses through the same harness configuration as
dispatch, each in its own copy of the fixture repository. It writes one JSON
report per run and a summary. The exit codes match the other benches: 0 when
every floor holds, 1 when one does not, 2 on an error.

## What counts as good

Level 1: 1.00 recall and 0 stale on every fixture. This is the CI floor.

Level 2, per harness pair, mean of 3 runs:

| Metric | Good |
|---|---|
| `hub` arm `session_recall` | At least 0.90 |
| `hub` arm `fidelity` | At least 0.95 |
| `stale` | 0 |
| `violations` | 0 |
| `continued` | At least 5 of 6 fixtures |
| `reasks` | At most 0.5 per run |
| `hub` minus `text`, `session_recall` | At least 0.15, or equal recall with fewer violations or stale answers |

If the `hub` arm does not beat the `text` arm, record that plainly. It would
mean the handoff records add structure but not knowledge, and the product
claim needs other evidence. The first recorded run sets the floors, as in the
other benches.

## Build plan

About four days for one engineer:

1. Fixture format, loader checks, two fixtures (`rename-key`,
   `changed-mind`).
2. Level 1 harness on a throwaway hub, its CI test and floor.
3. Level 2 runner, probe, `continue.sh` scoring and the report.
4. The other four fixtures and a first recorded run with one harness pair.

## Limits

- Level 1 cannot see what an agent chooses to write. A real A may leave a
  decision out of every record; only level 2 shows that.
- Six small fixtures are not a benchmark of agents. They check that the
  hub's path keeps what it is given, and give a first comparison with a
  summary.
- The probe asks after B has worked, so a derivable item may be learned from
  the repository rather than the handoff. The headline is session-only
  recall for this reason.
- Typed handoff messages are not ledgered as grounding events
  ([parity.md](../parity.md)), so the bench calls `handoff_ground` itself
  rather than reading a mismatch rate.
