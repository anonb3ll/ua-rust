# Mixed-workload baseline

A reproducible measurement of the shared runtime paths, taken before any of
the conditional changes to them: database admission and doctor, evidence
bundle export and verification, live event fan-out and vault query. Each of
those changes goes ahead only if this baseline shows the cost it targets, and
only against a budget agreed after the baseline is recorded.

There are two parts:

| Part | Where | Gate |
|---|---|---|
| Repeatable work bounds on the hot reads | `crates/ua-server/tests/it/hot_query_work.rs` | Yes: an ordinary test, run by `ci` |
| Wall-clock load numbers | `crates/ua-server/examples/bench_mixed.rs`, workflow `bench-mixed` | No: a same-host comparison only |

## The workload

`bench_mixed` seeds a disposable file-backed hub database in a temporary
directory, in a release build, through the registry, the way agents write:

- Two organizations, `default` (60% of seeded rows) and `org-b`.
- `--tasks` tasks: 70% then closed as `done`, 5% `blocked`, 25% left `open`;
  20% on the `dispatch-ready` lane; eight projects, three priorities.
- `--notes` memory notes, about 40 words each, one of six tags, visible to
  their organization (`visibility: org`).
- Four callers: in each organization an ordinary agent (`developer`) and a
  restricted one (`research`, and refused task and note writes by policy).
  Default-organization callers use static tokens, `org-b` callers managed
  tokens. Hub configuration speaks only for the default organization, so the
  restricted default-organization caller gets `research` from `[profiles]`
  and the `org-b` one from a seeded session binding; every request carries
  its caller's session key (`X-UA-Session`). The policy's deny rules name the
  profile (`profile:research`), not agent labels.
- An active policy file (in the result as `workload.policy_yaml`): the
  restricted callers' write denials, an approval rule for `task_delete` and a
  rate limit on `web_search`. With a policy file set, every governed call
  evaluates it and reserves its `tool_calls` row in one write transaction,
  which is the serialization the admission change is about.

Each client count in `--clients` then runs on a fresh copy of that seeded
file, so every tier, and the baseline and candidate builds, start from the
same data. A phase runs `--warmup` unmeasured seconds and `--duration`
measured seconds of closed-loop clients plus long-lived stream subscribers:

| Entry point | Operations (`ops` keys in the result) |
|---|---|
| Registry dispatch (`Registry::call`, the MCP adapter's path) | `registry.task_list`, `registry.memory_search`, `registry.task_add`, `registry.memory_save`, and the restricted callers' refused `registry.task_add.restricted`, `registry.memory_save.restricted` |
| Dispatch poll | `dispatch.poll`: `task_list` on the `dispatch-ready` lane, as a headless executor polls |
| Control Center HTTP API, through the full router in process | `http.tools.task_list`, `http.tools.message_send`, `http.api.tasks`, `http.api.board`, `http.api.task_create` |
| Live event stream | `/api/events/stream` subscribers, one per client by default (`--sse`) |

Clients alternate organizations; every fourth pair is restricted, so a run
with 8 or more clients has a quarter restricted callers and a single client
is an ordinary default-organization caller. Ordinary callers run about 70%
reads and 30% writes by weight; the mixes are in the result
(`workload.ordinary_mix`, `workload.restricted_mix`). Messages go to the
other caller of the same organization, so every message is a row each
subscriber must pass through the stream's per-event visibility check.

The same `--seed` gives the same data and the same operation sequence per
client. The default tiers are 10,000 and 100,000 tasks and notes with 1, 8
and 32 clients.

## What a result records

One JSON file per run (`schema: ua-bench-mixed/1`):

- `meta`: revision, whether the worktree was dirty, build profile, Cargo
  features, SQLite version, and the host's OS, architecture, CPU count and
  model, memory and kernel. Nothing names the machine or a person.
- `workload`: every parameter above, the policy text, the identities.
- `seed`: registry calls, seeding time, seeding errors by code, and the
  seeded rows by organization and status (check these match before comparing
  two runs).
- `vm_probe`: SQLite VM instructions each focused read takes on the seeded
  database, one call at a time: `registry.task_list`, `dispatch.poll`,
  `registry.memory_search`, `http.tools.task_list`, `http.api.tasks`, and the
  stream visibility check for the recipient and for another organization.
  Counted on the pooled readers only.
- `phases[]`, one per client count:
  - `totals`, `classes` (read, write, denied-write) and `ops`: calls,
    calls/s, p50/p95/p99/max latency, ok, denied and error counts with codes.
  - `handler_ms`: the registry's own record of handler time per tool
    (`tool_calls.duration_ms`, whole milliseconds), p50/p95/p99/max. Client
    latency minus handler time is the pre-handler gates (profile, policy,
    reservation) plus the call record.
  - `sse`: subscribers, open latency, events delivered, mail rows delivered
    (each needed a visibility read), gaps, revocations, and delivery delay
    p50/p95/p99/max. Delay is receive time minus the event's ULID timestamp,
    which is minted inside the write transaction, so it covers commit,
    broadcast, the visibility check and the response body.
  - `cpu`: user and system seconds (`getrusage`), cores busy, utilization
    and steal percentage. The scope is `hub plus generator (in-process)`.
  - `org_limits` on each local phase records the intended and effective
    modes, the exact limits document and its SHA-256 digest.
  - `rss`: the phase's peak RSS (Linux: `VmHWM` after a reset at measure
    start; elsewhere the process-lifetime `ru_maxrss`).
  - `wal`: WAL size before, after and peak (sampled every 50 ms), and growth;
    `db`: main file size before and after; `ledger_events_appended`.
- `not_captured`: what the run cannot see, and why (below).

### Not captured

- **Admission wait versus execution.** `ua-store` has no hook to time the wait
  for a reader or the writer apart from the work, and the harness does not
  change runtime code. `handler_ms` gives the handler's time, its own database
  waits included. Splitting wait from work needs instrumentation in
  `crates/ua-store/src/db.rs`, which is the first step of the admission change
  itself.
- **Transaction time**, for the same reason.
- **Writer VM work.** The writer's progress handler is the store's deadline
  guard and is reinstalled after every exclusive use, so `vm_probe` counts
  reader work only.
- **The socket.** HTTP requests and streams run through the router in process
  (`tower::ServiceExt::oneshot`); hyper's connection handling is outside the
  measurement.
- **Embeddings.** The default build has no embedder, so memory search is
  lexical. A run with the `embeddings` feature must use the same model and
  provider location on both sides.
- **Evidence bundles and vault queries** are not in the mixed workload; their
  decision rows below name the measurement each needs.

## The CI part

`hot_query_work.rs` holds the cheap, repeatable assertions. It counts the
SQLite VM instructions a hot read takes on a small seeded database, adds rows
the read has no reason to visit, and asserts the count barely moves (under
half an instruction per added row; a scan costs several per row):

| Hot read | Added rows it must not visit | Bound by |
|---|---|---|
| Task queue list (`task_list`, `status: open`) | another organization's open tasks, this organization's closed tasks | `idx_tasks_org_status` |
| Dispatch poll (`task_list`, `lane: dispatch-ready`) | the same | `idx_tasks_org_status` (the lane filter applies within the organization's open tasks) |
| Stream visibility check (`EventReader::includes`) | other agents' mail in both organizations | `event_log.seq`, the unique `message_index.event_ulid` |

A control read (`status: all`), which does walk the closed tasks, proves the
counter sees the reads. The tests also check what each read returns: only the
caller's organization's open tasks, only the `dispatch-ready` lane, mail
visible to its recipient and not to another organization.

## Running it

Locally, a short smoke run in a debug build shows that the harness works; its
numbers mean nothing:

```sh
cargo run -p ua-server --example bench_mixed -- \
    --tasks 200 --notes 200 --clients 2 --duration 3 --warmup 1 --out smoke.json
```

A real run is a release build on an otherwise idle machine:

```sh
cargo run --release -p ua-server --example bench_mixed -- \
    --tasks 10000 --notes 10000 --clients 1,8,32 --duration 60 --out result.json
cargo run --release -p ua-server --example bench_mixed -- summary result.json
```

On GitHub Actions, run the `bench-mixed` workflow by hand (Actions, then
bench-mixed, then Run workflow) on the candidate branch. Inputs: `tiers`
(default `10000,100000`, one job each — total `--tasks`/`--notes` in legacy
mode, or `--tasks-per-org`/`--notes-per-org` when `orgs` is set), `clients`
(default `1,8,32`, used in unpaced mode), `duration` (default `60`, max
`3600`), `warmup` (default `10`, max `1800`), optional `baseline_ref`, and
optional multi-organization / paced / noisy-neighbor inputs `orgs` (e.g.
`1,5,10,15,20,30`, max `50`), `rate_per_org` (e.g. `120`), `burst_orgs`,
`burst_clients` (`1`–`64`), and `seed`. The JSON results and markdown summaries
are uploaded as the `bench-mixed-<tier>` artifact, and the summaries go to the
job summary. `matched_set` runs
[all six fairness runs in one job](#all-six-fairness-runs-on-one-machine).

### Organization limits on disposable copies

The workflow's `org_limits` choice defaults to `off`. Selecting `on` uses
[the fixed limits file](mixed-org-limits.yaml) from the candidate for both
builds. An enabled baseline must also support the flag. For the fairness
experiment leave `baseline_ref` empty and pin the same revision for all six
reports. The workflow passes `--checkout candidate` so Git reads the revision
and tracked changes in the checkout used for the build. A missing checkout
or revision mismatch stops the run.

Locally, use `--org-limits off` (default) or `--org-limits FILE`. A file must
enable limits. Its contents appear in the report, so supply only the synthetic
limits settings. The harness snapshots the document once in its temporary
directory. Both modes seed and probe without limits, then hold the serve lock
on each measured copy and read the active mode back from the serving hub.
A configuration fault or mismatch stops the phase before traffic starts.
External drivers cannot set the remote hub's limits.

Request budgets start empty. Before opening streams, both local paced modes
idle for two seconds outside warmup and measurement. This fills the eight
request tokens at four per second for the fixed experiment. Stream attempts
measure setup and delivery, without asserting a separate subscriber cap.

## Comparing a baseline and a candidate

Runner hardware varies from job to job, so compare only two runs from the
same machine. With `baseline_ref` set, each tier job builds both refs and runs
the baseline and then the candidate on the same runner, then appends
`bench_mixed compare baseline.json candidate.json`: p95 and calls/s per
operation, stream delay and peak RSS, with the change in percent. The compare
output flags a pair whose seed, size or host differs. The baseline ref must
already contain this harness.

Locally:

```sh
bench_mixed compare baseline.json candidate.json
```

Before reading a difference, check that `seed.dataset` and `seed.errors`
match between the two runs, and repeat a run that looks surprising: one
runner can be noisy.

## Decision areas

Each conditional change has a criterion; this is the metric that decides it.
Budgets are agreed after the first baseline run, not before.

| Area | Proceed if | Deciding metric | Where |
|---|---|---|---|
| Database admission and doctor | queue time or long diagnostic reads materially raise interactive p95 | read-class p95 and p99 as clients go 1 → 8 → 32, against `handler_ms` for the same tools (the gap is gate and record time); write-class p95; `wal.peak_bytes`. A direct wait-versus-work split needs the `ua-store` instrumentation the change starts with. | `phases[].classes`, `phases[].ops`, `phases[].handler_ms` |
| Evidence bundle export and verification | supported-size fixtures show material RSS or runtime pressure | peak RSS and wall time of export and verify on tiny, large and near-limit bundles | Not in this harness: a fixture run per bundle size, recording `rss` the same way |
| Live event fan-out | authorization reads become a significant share of pool work or event delay as subscribers grow | `sse.delay_p95_ms` and `sse.visibility_checked_delivered` per delivered event as subscribers go 1 → 8 → 32; read-class p95 at the same time; `vm_probe` `sse.visibility_check` | `phases[].sse`, `vm_probe` |
| Vault query | repeat-query profiles on representative vault sizes show a material cost | repeated and cold `vault_query` p95 and cache RSS | Not in this harness: needs a seeded vault directory; add an operation when that change is scoped |

## Baseline numbers

Pending the first Actions run.

| Tier | Clients | calls/s | p95 ms | p99 ms | stream delay p95 ms | peak RSS MiB | WAL growth MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| 10,000 | 1 | | | | | | |
| 10,000 | 8 | | | | | | |
| 10,000 | 32 | | | | | | |
| 100,000 | 1 | | | | | | |
| 100,000 | 8 | | | | | | |
| 100,000 | 32 | | | | | | |

## Shared-cell multi-organization and external driver mode

`bench_mixed` also supports paced multi-organization scaling, noisy-neighbor
isolation runs, and an external HTTP+SSE driver for measuring a remote hub VM:

- **Multi-organization paced scaling (`--orgs`, `--tasks-per-org`,
  `--notes-per-org`, `--rate-per-org`, `--bucket-s`):** seeds `N` synthetic
  organizations (`default`, `org-b`, `org-3`..`org-N`) and drives a fixed
  scheduled offered load per organization (default 70% reads, 25% writes, 5%
  policy-denied writes) over a strict half-open window `[measure_from,
  measure_until)`. Records coordinated-omission-free scheduled-time latency
  (`completed_at - scheduled_at`) alongside `service_p95_ms`, separate
  `drain_s`, per-org breakdowns (`by_org`), completion-time `buckets[]`
  (including zero-completion buckets), `plateau_degradation_pct`, SSE
  `disconnects`, and Linux `/proc/stat` `steal_pct`.
- **Noisy-neighbor burst (`--burst-orgs`, `--burst-clients`, `--burst-sse`):**
  designates the trailing `K` organizations (`K < org_count`) as unpaced
  write-heavy bursters (80% writes, 20% reads) while the remaining
  organizations run paced steady traffic as victims, reporting `roles.victim`
  and `roles.burster` separately (including per-role SSE disconnects and gaps).
- **Second-machine external driver (`seed-db` + `--target-url` +
  `--credentials-file`):** on a VM sizing run:
  1. Run `bench_mixed seed-db --db cell.db --policy-out policy.yaml
     --credentials-out creds.json --orgs <N> --tasks-per-org 1000
     --notes-per-org 1000`. This seeds managed tokens and restricted `research`
     session profile bindings for **all** organizations (including `default`)
     using fresh per-run random tokens, and writes `creds.json` with mode
     `0600`.
  2. Copy `cell.db` and `policy.yaml` to the measured hub VM and start
     `ua serve` pointing at them (`enforce_auth = true`, `oauth_enabled = false`,
     `policy_file = policy.yaml`; no static `agent_tokens` or `[profiles]`
     config overrides are needed).
  3. On a **second machine**, run `bench_mixed --target-url <URL>
     --credentials-file creds.json --rate-per-org 120 --warmup 180
     --duration 300 --out result.json` (one org count per external run).
     Running the load generator on a separate host keeps the measured VM's
     sustained CPU share and memory dedicated strictly to `ua serve`; hub
     `cpu`/`rss` and one-way SSE delay are reported as `null` (generator
     resources sit under `phases[].generator`, and stream events are counted by
     generator receive time).


## Separate completed calls from useful work

For historical comparisons, `calls_per_s` and `completed_in_window` count
every response inside the window, including fast refusals. Use the following
two counts for fairness. Both exclude capacity refusals and failures.

- `useful_in_window` counts successful ordinary operations. Divide by the
  window duration for `useful_per_s`.
- `fulfilled_in_window` also counts restricted write probes that returned
  the expected policy or profile denial inside the window.

`expected_denials` includes probes that finish during drain. A successful
restricted write is an unexpected success. A policy loader failure or an
unrelated denial cannot satisfy a probe.

The accounting identities for each organization are

- `offered_calls = calls + dropped_schedule_ticks`
- `calls = ok + denied + capacity_refused + errors`
- `calls - completed_in_window` counts drain completions. They contribute
  to scheduled-time latency but cannot increase useful throughput.

Paced offers include ticks that the producer missed before shutdown.
Unpaced clients count each call started in the window. Neither path retries
a refusal. Inspect `by_org.*.outcomes_by_op` for registry, HTTP and board
results. HTTP 429 and the registry's `organization_limited` verdict count
as capacity refusals. The registry code must be checked again against the
implemented controller before the first enabled run. Stream setup is
separate from calls. Each subscriber attempt contributes to one of
`opened`, `denied`, `capacity_refused` or `failed`. Successful writes use
completion-time bucket numbers in `writes_in_window_by_bucket`. A missing
number means zero progress.

## Offline check of the three fairness reports

Use existing in-process reports only. The
[organization limits experiment](../organization-limits.md#demonstrate-fairness-before-rollout)
specifies the measurements. Pin one clean release, runner class, SQLite
version, settings and seed `0x55414d4958454431` for each set. Use ten
organizations with 1,000 tasks and 1,000 notes each. Every steady organization
has four clients at a combined 120 calls per minute and two streams. Warm up
for 180 seconds and measure for 300 seconds in 30-second buckets. A2 is
steady. In A3a and A3b the last organization instead uses eight and sixteen
unpaced clients respectively, with 80% writes and eight stream attempts.

```sh
python3 scripts/mixed-fairness-selftest.py
python3 scripts/mixed-fairness.py --expect-limits off off/A2.json off/A3a.json off/A3b.json
python3 scripts/mixed-fairness.py --expect-limits on on/A2.json on/A3a.json on/A3b.json
```

Run the checker from the pinned revision. It verifies the document bytes
against the fixed settings or the disabled document, recomputes SHA-256 and
checks that intended and effective modes agree throughout the triple.
Use `--expect-limits` to catch a whole triple from the wrong arm.

### All six fairness runs on one machine

Hosted runners differ in CPU model from job to job, and the checker refuses a
triple that mixes them. `matched_set: true` therefore runs the whole set in
one job, from one checkout and one release build:
[`scripts/bench-mixed-matched.sh`](../../scripts/bench-mixed-matched.sh) runs
A2, A3a and A3b with limits off, then the same three with limits on. Each run
is a new process with a newly seeded database. This order is fixed before the
run; it neither alternates nor changes after a result. The other inputs must
name the fixed set, and the plan step refuses anything else:

```sh
gh workflow run bench-mixed.yml --ref <pinned branch> -f matched_set=true \
    -f tiers=1000 -f clients=4 -f duration=300 -f warmup=180 -f orgs=10 \
    -f rate_per_org=120 -f seed=0x55414d4958454431
```

Before each run the script waits 60 seconds and records free disk, available
memory and load in `machine.tsv`. It stops below 4 GiB of free disk. The first
harness error, or a run over 20 minutes, stops the set without a retry, and an
incomplete triple has no verdict. After each run it compares the runner class,
instance and image and the operating system, architecture, CPU model and CPU
count with the first run. It stops on a difference or if the report lacks one
of them; after a difference neither triple has a verdict. The checker then
runs on both triples. The artifact holds `off/`, `on/`, both checker outputs
and `summary.md`.

Read the result in this order:

1. Compare A2 with limits off and A2 with limits on. They are the same quiet
   workload in each half. If they differ materially, the set has no verdict.
2. Limits off is the control. A missed latency or throughput bound there is
   expected, is reported as context, and neither fails the job nor holds
   progression. A correctness failure
   there does hold progression: errors, peer refusals, stream gaps, a WAL
   above the bound or a burst bucket without a write. The checker stops at its
   first failed check, so after a missed bound read the reports for the rest.
3. Limits on must pass every check, or the job fails and progression holds.
   If a limits-on run is near CPU saturation or shows high steal, the verdict
   is `inconclusive — runner saturated`, whatever the checker says. That is not
   a pass. Stop there: do not repeat the set on the same runner size. A larger
   runner costs money, so that decision goes to the owner. In the limits-off
   bursts saturation is recorded as context only.

Keep the same runner class and image family across all six reports.
`meta.runner` records the class, image, image version and instance (workflow
run, attempt and tier identify the runner job). Record any differences
between triples. Never compare absolute CPU across runner instances.
If a limits-on run shows utilization near saturation or high steal, the verdict
is `inconclusive — runner saturated` and progression holds. In the limits-off
bursts record it as context. Review this manually.

The checker requires the new counters and one phase per file. It compares
each peer to the same organization in A2, then aggregates over those nine
peers only. Both bursts must retain at least 85% of each peer's rate
for both fulfilled calls and useful work. Read p95 must stay within twice
baseline and 200 ms. Write p95 must
stay within 2.5 times baseline and 500 ms. Stream p95 must stay within
1,000 ms with no gaps. Failed calls, missing evidence, peer capacity
refusals, lost ticks, a peak WAL above 64 MiB or any bucket without a
successful burst write fail the check. Use the sampled peak, including both
endpoints. A small WAL after checkpoint cannot erase an earlier peak.

An exit of zero covers only the recorded checks. The 50 ms sampler can miss
shorter peaks. Require independent evidence of disk headroom, internally
retried burst-induced busy errors below 0.1%, zero unrecovered busy or
reader-wait errors in the control, no disclosure or panic, and successful
ledger verification. Retain the disabled control and both disabled bursts.
After separate authorization, repeat with fixed enabled settings and retain
all six reports and settings. Compare both quiet runs before interpreting
relative gains. The checker never dispatches load or authorizes rollout.
