# Reviewed workflow definitions

The workflows the hub ships with, ported from the Python hub's
`src/unified_agent/workflows/`. Point `workflow_dir` at this directory, or copy
it into `$home/workflows` (the default):

```toml
workflow_dir = "/usr/local/share/ua-rust/workflows"
```

Definitions are executable. Review every change like code. The format is
documented in `crates/ua-tools/src/families/workflows/mod.rs`, and
`crates/ua-tools/tests/it/workflow_definitions.rs` checks each file here: it must
load, call only curated step tools, and pass only arguments those tools
accept.

A workflow can contain up to 64 steps. Use `needs: [tests, docs]` to name
the earlier steps a step depends on. An omitted or empty list depends on the
previous step, except at the start. A template may read outputs from those
dependencies and their ancestors. The hub rejects a reference to an unrelated
branch when loading the file. Use `workflow_list` to inspect the resolved
`needs` map. Execution is one step at a time in definition order: the lowest
index whose needs are all done runs next. A failed step stops the run by
default; `on_failure: continue` on that step lets independent branches finish
while the run still ends failed, and its dependents are not run.

Changes from the Python definitions:

- `smoke-echo`: no `retries` on the `run_cmd` step. This hub retries only
  read-only tools, because a failed step that changes state is left for an
  operator.
- `post-merge-verify`: no `pytest` step. That step tested the Python repo from
  the hub's workspace, and the hub host runs no builds. Full regression is CI's
  job on the exact head. The workflow keeps `security_audit` and a refreshed
  `system_doctor`.
- `build-review-example` is not ported. It is a role workflow (`roles`,
  `actor_role`, `next_hop`), and this hub refuses role workflows; see
  `docs/parity.md`.
- `review-and-PR` is not ported. Its one step calls `review_and_notify`, a
  Python hub tool this hub does not have, so it would be refused at load.
