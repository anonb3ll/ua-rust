# Contributing

The [software factory direction](docs/software-factory.md) describes what
ua-rust is building toward and the evidence that will show it works across
harnesses. Use it to judge a proposal's value alongside its compatibility
requirements.

## Layout

The authoritative crate map and boundary rules live in
[AGENTS.md](AGENTS.md#crate-map) (13 crates under `crates/`). Do not duplicate
the crate table here.

## Adding a tool family

1. Create `crates/ua-tools/src/families/<name>.rs`.
2. Tables: declare `pub const SCHEMA: SchemaPart` (or several) with a unique,
   versioned name such as `"memory.v1"`. Use `CREATE TABLE IF NOT EXISTS`.
   Never edit a released part; add `"memory.v2"` instead. Tables shared by
   several families (tasks, agents, agent_sessions) live in `core_schema.rs`.
   Classify every new table in `crates/ua-tools/tests/it/org_classification.rs`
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

## Likely tests

On a pull request, the `likely-tests` CI job runs a small set of tests beside
the full ones, so the usual failure shows up early. `scripts/likely-tests.py`
picks the test files you edited, tests that load a helper or fixture you
changed, tests that read a source file you changed, the `*_guard` tests, and
the unit tests of the modules you changed. It is a hint, not a gate: a green
`likely-tests` does not mean the pull request passes, and `check-shards` still
runs everything. A red one still stops a landing, which needs every check run to
pass: fix the test, or rerun the job if the runner failed. To see what it would pick for your branch:

```sh
scripts/likely-tests.py "$(git merge-base origin/main HEAD)" HEAD >/dev/null
scripts/likely-tests-selftest.sh   # the picker's tests
```

## Rust version

CI and the release builds use one exact Rust version, named in every
`dtolnay/rust-toolchain` step, so a new Rust release changes nothing until a
pull request raises it. The `msrv` job is separate: it builds on the
`rust-version` in `Cargo.toml`. To raise the version, change these in one pull
request, together with any lint fixes the new clippy asks for:

- `toolchain:` in every workflow under `.github/workflows/`;
- the `rust:` images in `deploy/docker/Dockerfile` and
  `deploy/cloudbuild/ci.yaml`, with the full X.Y.Z tag (wait until they are
  published).

`scripts/check-rust-version.py` fails when they disagree or a step names no
exact version. To see the lints CI sees, install the same version:

```sh
rustup toolchain install 1.100.1 --component clippy,rustfmt
cargo +1.100.1 clippy --workspace --all-targets
```

## Cloud Build CI

`scripts/cloud-ci.sh` runs the `check` and `vocab` jobs of
`.github/workflows/ci.yml` for one exact commit on Google Cloud Build and posts
the results as GitHub commit statuses. GitHub Actions is the CI: its minutes
are free for this public repository, it runs the macOS dispatch job, and its
`vocab`, `check`, `check-shards` (the workspace tests) and `dispatch-macos` runs
are what the merge gate and a release require.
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

Follow the privacy and vocabulary rules in [AGENTS.md](AGENTS.md#privacy).
`scripts/vocab-check.sh` and `scripts/vocab-check-selftest.sh` run in CI; list
intended exceptions in `scripts/vocab-allowlist.txt` scoped to one pattern
class (`vocab` or `private`).
