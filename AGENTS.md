# Notes for coding agents

Guidance for any coding agent (or person) changing this repository. The
human-facing version is [CONTRIBUTING.md](CONTRIBUTING.md); where they differ,
CONTRIBUTING.md wins.

## Build, lint, test

```sh
cargo build
cargo fmt --all
cargo clippy --workspace --all-targets      # CI denies warnings
cargo test -p <crate>                        # e.g. -p ua-core
cargo test -p ua-tools --lib
cargo test -p ua-tools --test <name>         # one file in crates/ua-tools/tests/
scripts/vocab-check.sh                       # no team vocabulary or personal identifiers
```

The full suite is large. Run the tests for the crates and test files you
touched; CI runs the whole workspace (`cargo nextest run --workspace`).

## Crate map

| Crate | Holds | Rule |
|---|---|---|
| `ua-core` | Config, identity, session profiles (`profiles.rs`, `profiles.json`), errors, sandbox resolvers | No I/O beyond reading config. |
| `ua-ingress` | The address classifier (`addr`) and the guarded outbound HTTP client (`Outbound`, one `Policy` per destination class); inbound delivery handling ([docs/ingress.md](docs/ingress.md)) | Depends only on `ua-core`; only `ua-tools` and `ua-server` depend on it. New `reqwest` clients, address classifiers and delivery tables elsewhere fail `crates/ua-ingress/tests/it/ingress_guard.rs`. |
| `ua-store` | SQLite access, migrations, the hash-chained ledger | No tool logic. |
| `ua-memory` | The memory domain: schema parts, note model, save, hybrid search, ranking, embeddings (`embeddings` feature), lifecycle | Depends only on `ua-core` and `ua-store`, never on the registry. Its tools stay in `ua-tools` (`families/memory`); `crates/ua-memory/tests/it/boundary.rs` enforces that only `ua-tools` depends on it. |
| `ua-deliverables` | The deliverable domain: schema parts, validation, reads and writes of deliverables and their revisions ([docs/deliverables.md](docs/deliverables.md)) | Depends only on `ua-core` and `ua-store`, never on the registry. Its tools stay in `ua-tools` (`families/deliverables.rs`); `crates/ua-deliverables/tests/it/dependencies.rs` enforces that only `ua-tools` depends on it. |
| `ua-cost` | The cost ledger domain: integer micro-USD, cost classes, spend records and rollups ([docs/cost-ledger.md](docs/cost-ledger.md)) | Depends only on `ua-core` and `ua-store`, never on the registry; SQL lives in `ua_store::cost_events`. Only `ua-tools` depends on it (`crates/ua-cost/tests/dependencies.rs`). |
| `ua-graph` | The knowledge graph domain: entities, ontology, bitemporal facts, extraction, merges, projection, and bounded traversals ([docs/graph.md](docs/graph.md), [docs/knowledge-graph.md](docs/knowledge-graph.md)) | Depends only on `ua-core` and `ua-store`, never on `ua-org` or the registry (`crates/ua-graph/tests/it/dependencies.rs`, `crates/ua-graph/tests/it/update_guard.rs`). |
| `ua-org` | The organization registry: offices, roles and seats | Depends only on `ua-core` and `ua-store`, never on the registry. Reaches SQLite through `ua-store`'s `OrgRead` / `OrgWrite`. Only `ua-tools` depends on it (`crates/ua-org/tests/it/boundary.rs`). |
| `ua-tools` | The tool registry, the governed call wrapper (`Registry::call`), policy, approvals, tool families (`src/families/`) | Every tool is registered and runs only through `Registry::call`. |
| `ua-server` | MCP, HTTP API, OAuth, server-rendered UI | Adapters build a `Caller` and call the registry; they never run tool code directly. |
| `ua-import` | `ua import python-hub`: copies a legacy hub database, ledger chain intact | |
| `ua-cli` | The `ua` binary | |
| `ua-verify` | Standalone evidence-bundle verifier built from `spec/evidence/SPEC.md` | Depends on no workspace crate and none depends on it (`crates/ua-verify/tests/it/boundary.rs`). |

## Rules that matter most

- **Every tool goes through the registry wrapper.** Register it with
  `tool(name, description, handler)` in its family's `register`, and call it
  only through `Registry::call`, which checks the profile, the policy file and
  the approval gate, validates arguments and records the call. Do not add a
  route, CLI command or UI handler that runs tool code directly.
- Argument structs derive `Deserialize` and `JsonSchema` with
  `#[serde(deny_unknown_fields)]`; each field's `///` comment is the schema
  description agents read.
- State changes append a ledger event in the same write transaction.
- Tests in `crates/ua-tools/tests/` call tools through
  `builtin_registry().call(..)`, so profile and approval rules are exercised.
- A tool named in `crates/ua-core/src/profiles.json` must be registered; a
  unit test in `ua-tools` enforces this.
- Tool names and argument shapes match the original Python hub. Profile names
  are neutral capability tiers; old names are accepted only as aliases
  (see [docs/policy.md](docs/policy.md#profiles)).

## Privacy

This repository is public. No personal names, e-mail addresses, home
directory paths, host names, private-network addresses or real tokens in
tracked files (code, tests, docs) or in commit messages, and no team- or
organization-specific roles or vocabulary. Use placeholders such as
`builder-1`, `operator`, `~/projects`, `example.com`.
`scripts/vocab-check.sh` runs in CI; an intended exception goes in
`scripts/vocab-allowlist.txt` with a reason.

One exception, and it is only about commit metadata: the maintainer's own
address is accepted in the **author and committer fields of commits**, because
a merge commit GitHub creates carries the merging account's identity. Do not
rewrite such a commit to scrub it and do not report it as a privacy finding.
Commit messages, PR text, and everything else in tracked content stay under
the rule above.
