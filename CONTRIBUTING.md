# Contributing

The [software factory direction](docs/software-factory.md) describes what
ua-rust is building toward and the evidence that will show it works across
harnesses. Use it to judge a proposal's value alongside its compatibility
requirements.

## Layout

| Crate | Rule |
|---|---|
| `ua-core` | No I/O beyond reading config. Types, profiles, sandbox resolvers. |
| `ua-ingress` | The address classifier and the guarded outbound HTTP client (`Outbound` with a named `Policy`). Depends only on `ua-core`; only `ua-tools` and `ua-server` depend on it. Call other systems through it: `tests/ingress_guard.rs` fails on a new `reqwest` client builder, address classifier or inbound delivery table outside it (see [docs/ingress.md](docs/ingress.md)). |
| `ua-store` | SQLite access and the ledger. No tool logic. |
| `ua-memory` | The memory domain: schema parts, note model, save, search, ranking, embeddings, lifecycle. Depends only on `ua-core` and `ua-store`, never on the `Registry`. Its tools are registered in `ua-tools` (`families/memory`), and adapters reach memory only through them; `ua-memory/tests/boundary.rs` fails if any other crate depends on it. |
| `ua-deliverables` | The deliverable domain: schema parts, validation, reads and writes of deliverables and their revisions. Depends only on `ua-core` and `ua-store`, never on the `Registry`. Its tools are registered in `ua-tools` (`families/deliverables.rs`); `ua-deliverables/tests/dependencies.rs` fails if it gains another workspace dependency or any crate other than `ua-tools` depends on it. |
| `ua-cost` | The cost ledger domain: integer micro-USD, cost classes, spend records and rollups ([docs/cost-ledger.md](docs/cost-ledger.md)). Depends only on `ua-core` and `ua-store`, never on the `Registry`; its SQL lives in `ua_store::cost_events`. Its tools are registered in `ua-tools` (`families/cost.rs`); `ua-cost/tests/dependencies.rs` fails if it gains another workspace dependency or any crate other than `ua-tools` depends on it. |
| `ua-org` | The organization registry: offices, roles and seats. Depends only on `ua-core` and `ua-store`, never on the `Registry`. It reaches SQLite through `ua-store`'s `OrgRead` and `OrgWrite`. Its tools are registered in `ua-tools` (`families/org`), and adapters reach the registry only through them; `ua-org/tests/boundary.rs` fails if any other crate depends on it. |
| `ua-tools` | Tools. Every tool is registered in the `Registry` and runs only through `Registry::call`. |
| `ua-server` | Adapters (MCP, HTTP, UI). Adapters build a `Caller` and call the registry; they never run tool code directly. |
| `ua-cli` | The `ua` binary. |
| `ua-verify` | The standalone evidence-bundle verifier. Built from `spec/evidence/SPEC.md` alone: it depends on no workspace crate and none depends on it (`ua-verify/tests/boundary.rs`). A change to the bundle format changes the spec, the vectors in `spec/evidence/vectors/`, the reference verifier and this crate together. |

## Adding a tool family

1. Create `crates/ua-tools/src/families/<name>.rs`.
2. Tables: declare `pub const SCHEMA: SchemaPart` (or several) with a unique,
   versioned name such as `"memory.v1"`. Use `CREATE TABLE IF NOT EXISTS`.
   Never edit a released part; add `"memory.v2"` instead. Tables shared by
   several families (tasks, agents, agent_sessions) live in `core_schema.rs`.
   Classify every new table in `crates/ua-tools/tests/org_classification.rs`
   (see `docs/organization.md`, Scoping per subsystem); an unclassified table
   fails that test.
3. Tools: one argument struct per tool deriving `Deserialize` and
   `JsonSchema` with `#[serde(deny_unknown_fields)]`. Document each field with
   a `///` comment: it becomes the schema description agents read.
4. Register with `tool(name, description, handler)`, plus `.family("<name>")`
   and `.read_only()` when the tool never writes. Tools that must always have
   a human approval use `.always_gated()`.
5. Database work runs off the async runtime: `ctx.hub.db().read_async(..)` /
   `write_async(..)`, or wrap a synchronous body in `registry::blocking`.
6. State changes append a ledger event in the same write transaction
   (`ua_store::ledger::append(tx, EventInput::new("agent.<noun>.<verb>", payload).by(caller))`).
7. Add the module to the lists in `families/mod.rs` (alphabetical).
8. Tests go in `crates/ua-tools/tests/<name>.rs` and call tools through
   `builtin_registry().call(..)`, so profile and approval rules are exercised.

## Tool contract

Tool names, argument names and their meaning match the original Python hub
(`docs/tools-reference.md` there). Return shapes are JSON objects. Errors are
`UaError` values; never panic in a tool.

## Checks

```sh
cargo fmt --all
cargo clippy --workspace --all-targets
cargo test -p ua-tools --test <name>
scripts/vocab-check.sh
```

CI runs the full suite. Commit messages: imperative subject, a short body
saying what and why.

## Changelog

Do not edit `CHANGELOG.md` in a pull request. Write the entry in
`changelog.d/<task-id>.md` (for example `changelog.d/2953.md`), in the same
style as the `[Unreleased]` entries; `changelog.d/README.md` describes the
format, including how to file an entry under a section other than `Added`.
Every pull request that edited `CHANGELOG.md` conflicted with every other one
open at the time; separate fragment files do not.

```sh
scripts/changelog-compile.sh --check   # validate the fragments
scripts/changelog-gate-selftest.sh     # the gate's and the compiler's tests
```

The `vocab` CI job runs `scripts/changelog-gate.sh` on every pull request. It
fails when the pull request edits `CHANGELOG.md`, unless it is a release
compile (it deletes `changelog.d/` fragments) or its number is listed in
`scripts/changelog-grandfathered.txt` (pull requests already open when
fragments arrived; remove an entry once its pull request lands). Fragments
are folded into `CHANGELOG.md` only when a release is cut
([docs/operations.md](docs/operations.md), section 9).

## Cloud Build CI

`scripts/cloud-ci.sh` runs the `check` and `vocab` jobs of
`.github/workflows/ci.yml` for one exact commit on Google Cloud Build and posts
the results as GitHub commit statuses. GitHub Actions is the CI: its minutes
are free for this public repository, it runs the macOS dispatch job, and its
`vocab`, `check` and `dispatch-macos` runs are what the merge gate requires.
Cloud Build costs $0.0156 a minute for the same work, so it is **not** run for
a normal landing - it is the fallback for when Actions is unavailable, about
$0.25 a run.

```sh
UA_CI_GCP_PROJECT=<project-id> UA_CI_SERVICE_ACCOUNT=ua-rust-ci@<project-id>.iam.gserviceaccount.com \
  scripts/cloud-ci.sh <pr-number | branch | sha>
```

- It uploads a one-commit checkout of the resolved head, submits
  `deploy/cloudbuild/ci.yaml` from your checkout, waits for the build, and
  posts `CI / vocab`, `CI / check` and `CI / full-verification`. When the
  commit has `sdk/typescript`, an `sdk` step (Node image, the `verify` job of
  `.github/workflows/sdk.yml`) runs beside them; it has no status of its own,
  and `CI / full-verification` fails if it fails. Each status
  names the build and links to its log. A PR number or branch resolves to the
  head GitHub has, so push first.
- A head that changes only documentation is not compiled. When every changed
  path is under `docs/` or ends in `.md`, no cargo test can read it, so the
  `check` and `sdk` steps verify the checkout and report success without
  running the workspace suite, and the build runs on `E2_STANDARD_2` (the
  machine type the monthly free build-minute allowance covers) instead of
  eight vCPUs. The `vocab` step always runs, so the private denylist still
  scans those files. The classification fails closed: an unreadable
  changed-file list, an empty diff or a single unrecognised path is an
  ordinary code head and gets the full build. Every status is still posted.
- The commit's own code (build scripts, tests) runs inside the build with the
  build's credentials. A PR from a fork is therefore refused unless you have
  reviewed it and pass `--allow-fork`; a SHA is run as given. The build runs as
  `UA_CI_SERVICE_ACCOUNT` (see below). Without it the script refuses, unless
  `--default-sa` explicitly accepts the project's default build account and
  all of its permissions.
- The `vocab` step runs your checkout's `scripts/vocab-check.sh` (uploaded
  beside the step script), never the head's copy, so the private denylist is
  only handed to code you run.
- `UA_CI_GCP_PROJECT` is required; no default project is assumed.
  `UA_CI_GCP_REGION` defaults to `us-central1`, `UA_CI_REPO` to the current
  repository. `UA_CI_NO_STATUS=1` posts nothing (the build still runs and is
  billed).
- Needs `git`, `gcloud` (allowed to submit builds in the project), `gh`
  (allowed to write commit statuses) and GNU `timeout`. Statuses are posted
  from your machine; no GitHub credential enters the build.
- If the watcher is interrupted, do not resubmit. Re-attach to the same build,
  which posts its final statuses without starting another:

  ```sh
  UA_CI_GCP_PROJECT=<project-id> scripts/cloud-ci.sh --reconcile <build-id> <pr-number | branch | sha>
  ```

- An older build never overwrites a newer run's statuses: the script compares
  build creation times and refuses, posting nothing, when a context holds a
  status from a run it cannot prove older.
- The `vocab` step reads private patterns from the Secret Manager secret
  `ua-rust-vocab-denylist` (newline-separated extended regexes, the same
  format as the `VOCAB_DENYLIST` Actions secret) when it exists in the build's
  project, and needs the build's service account to be able to read it.
  Without the secret it checks the generic patterns only and says so in the
  log.

### The build's service account

Use a dedicated, least-privilege account. It needs:

- `roles/logging.logWriter` on the project, for the build log (the config
  logs to Cloud Logging only, as a user-specified account requires);
- `roles/secretmanager.secretAccessor` on the `ua-rust-vocab-denylist` secret
  only, and only if that secret exists;
- nothing else. If the first build cannot fetch its source,
  `roles/storage.objectViewer` on the `<project-id>_cloudbuild` bucket, where
  `gcloud builds submit` uploads it, is the one addition to make.

Whoever runs the script also needs `roles/iam.serviceAccountUser` on that
account, to start builds as it. The commit under test runs with this
account's token, so anything the account can read, the commit can read too:
the denylist is the only secret within its reach.

## Privacy

This repository is public. No personal names, e-mail addresses, home
directory paths, host names or real tokens in tracked files (code, tests,
docs) or in commit messages. Use placeholders such as `builder-1`, `operator`,
`~/projects`, `example.com`. `scripts/vocab-check.sh` (run in CI) enforces the
tracked-file part of this and never reads commit messages; list an intended
exception in `scripts/vocab-allowlist.txt`. An allowlist
entry can be scoped to one pattern class — `vocab` for the legacy role names,
`private` for addresses, home paths and tailnet names — and a scoped entry never
silences the other class on the same line. `scripts/vocab-check-selftest.sh`
(also run in CI) pins that behaviour.

One exception, and it is only about commit metadata: the operator's own address
is accepted in the author and committer fields of commits (2026-11-27), because
a merge commit GitHub creates carries the merging account's identity. Do not
rewrite such a commit to scrub it and do not report it as a privacy finding.
Commit messages, PR text, and everything else in tracked content stay under the
rule above.
