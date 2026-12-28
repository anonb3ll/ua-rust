# TypeScript SDK

TypeScript packages for talking to a Unified Agent hub such as `ua serve`.
They are an npm workspace with one lockfile:

| Package | What it is |
|---|---|
| [`@unified-agent/protocol`](packages/protocol/README.md) | The contract shapes as Zod schemas, exported to JSON Schema and to generated Pydantic v2 models. |
| [`@unified-agent/client`](packages/client/README.md) | `UnifiedAgentClient` (tools over MCP Streamable HTTP at `/mcp`) and `ControlCenterClient` (the HTTP/JSON routes under `/api`). |

The packages are a typed remote. Policy, approvals, sandboxing, identity and
every write stay on the hub; there is no local fallback. Both are
`"private": true` and are not published to npm.

## Build and test

Node 22 or newer. From this directory:

```sh
npm ci
npm run typecheck
npm test                 # protocol and client (with the mock conformance suite)
npm run build            # emits packages/*/dist
npm run codegen:check    # regenerates the schemas and fails if a committed file changes
```

`codegen:check` needs `uv` (it runs pinned `datamodel-code-generator` and
`ruff` through `uvx`) and `python3`. It does not need a hub. The generated
Python models have their own tests:

```sh
cd packages/protocol
uv run --no-project --python 3.12 --with 'pydantic==2.14.4' python -m unittest discover -s tests -p 'test_*.py'
```

`scripts/pack-candidates.mjs` packs the two packages into installable
tarballs under `dist/candidates/` (internal `file:` links rewritten to exact
versions, nothing published), and `scripts/check-candidates.mjs` installs them
into a temporary consumer and checks the imports and types.

## Pointing the client at `ua serve`

```sh
ua token issue sdk-agent        # prints the token once
ua serve                        # http://127.0.0.1:8765 by default
```

```ts
import { ControlCenterClient, UnifiedAgentClient } from "@unified-agent/client";

const hub = "http://127.0.0.1:8765";
const token = process.env.UA_AGENT_BEARER_TOKEN!;
const mcp = new UnifiedAgentClient({ url: `${hub}/mcp`, bearerToken: token });
const cc = new ControlCenterClient({ baseUrl: hub, bearerToken: token });

await mcp.ping();
const tasks = await mcp.taskList({ status: "open", limit: 10 });
const runs = await cc.listRuns({ limit: 5 });
await mcp.close();
```

The hub takes identity, profile and attribution from the token, never from
the request body. Which routes `ua serve` serves, and what it answers for the
ones it does not, is in [docs/sdk.md](../../docs/sdk.md).

## Capture a CI run for the factory drill

[factory-ci-evidence.mjs](examples/factory-ci-evidence.mjs) reads one
[verified CI check](../../docs/continuity.md#ci-verification) on the disposable
hub. It calls `coordination_manage` with `task_workflow_get` and the full
reviewed commit. It never records or refreshes a check.

Before the drill, bind the project to its repository and agree on the
workflow path and check name. Have the authorized writer record a whole-run
check using `task_check_record` with the task ID, name, full `head_sha`,
outcome and `ref: {kind: "ci_run", ref: "<run-id>"}`. Use a name with no
job binding. After a rerun, have the writer call `task_check_verify` again.
The helper reads the saved observation, so the same run ID can otherwise
refer to an earlier attempt.

Build the SDK as above. Set `UA_HUB_URL` to the disposable MCP endpoint and
supply its existing `UA_HUB_TOKEN` through the environment. Pass the task
ID, repository, reviewed 40-character lowercase SHA, Actions run ID,
workflow path and optional check name (default `ci`). Use values from the
review and CI records independently of the hub response.

```sh
node examples/factory-ci-evidence.mjs "$task_id" "$repo" "$reviewed_sha" \
  "$run_id" .github/workflows/ci.yml ci
```

Save stdout and the exit status together. Exit 0 emits a verified successful
run. Exit 1 emits a verified failure. Exit 2 means no usable observation,
including a missing check, a substituted run or revision, a job-only grade
or an unreachable hub. An agent report alone cannot fill the gap.

The JSON describes a whole workflow run as observed by the hub at
`verified_at`. A green run can skip individual jobs. Inspect
`workflow_unchanged` separately (`null` means unknown). The auditor still
needs to confirm the workflow, run attempt and required jobs against the
forge and verify the release evidence independently.

## Conformance

`npm run test:conformance` runs the hermetic mock suite (also part of
`npm test`). `npm run test:conformance:live` runs against a real hub and skips
unless it is configured:

| Variable | Meaning |
|---|---|
| `UA_SDK_CONFORMANCE_URL`, `UA_SDK_CONFORMANCE_TOKEN` | The hub's `/mcp` URL and an agent token. Enables the read-only suite. |
| `UA_SDK_CONFORMANCE_AGENT` | Optional label printed in one case name. |
| `UA_SDK_WRITE_CONFORMANCE_URL`, `UA_SDK_WRITE_CONFORMANCE_TOKEN` | The hub origin and an agent token. Enables the write suite, which creates a task, queues an approval and appends evidence; use a disposable hub. |
| `UA_SDK_WRITE_CONFORMANCE_HUMAN_TOKEN` | Optional token of a `human_identities` label, to check that a human can resolve the approval. The agent token is always checked to be refused (403). |
| `UA_SDK_WRITE_CONFORMANCE_APPROVAL_TOOL`, `UA_SDK_WRITE_CONFORMANCE_APPROVAL_PAYLOAD` | The approval-gated tool to request, and its JSON payload. Default `crew_intervene`, which `ua serve` always gates. |

Results against `ua serve` are in [docs/known-gaps.md](docs/known-gaps.md).
CI runs both: `.github/workflows/sdk.yml` (typecheck, tests with the mock
suite, codegen check) and `.github/workflows/sdk-live.yml` (the live suite,
with agent and human tokens, against a `ua serve` built from the commit).

## Not carried into this repository

The legacy hub's machine-layout buckets on `GET /api/queue-health` (and the
matching `Task` field) were not carried into this repository.
`ControlCenterClient.queueHealth` (`GET /api/queue-health`) now returns the
neutral queue-health counts from `coordination_manage(action="queue_health")`.

The old repository's `@unified-agent/approval-client` (a Telegram bot that
resolved approvals with a human bearer token) is not part of this import: it
encoded the old hub's resolution contract, and holding a human token in a
long-running bot is not a design to carry forward. An approval notifier is
planned as notify-only: it links to the hub's approval page, and the human
signs in there to decide.

## Docs

- [docs/getting-started.md](docs/getting-started.md): first calls.
- [docs/overview.md](docs/overview.md): invariants and reliability rules.
- [docs/compatibility-matrix.md](docs/compatibility-matrix.md): which SDK
  version speaks which MCP revision.
- [docs/known-gaps.md](docs/known-gaps.md): live conformance against `ua serve`.
- [examples/node-worker.mjs](examples/node-worker.mjs): a long-lived worker
  that reuses one client and closes it on shutdown.

## License

Apache-2.0, as the rest of the repository. See [LICENSE](../../LICENSE).
