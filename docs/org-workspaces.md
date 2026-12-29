# Per-organization workspaces

Task #3101. Owner decision of 2026-12-16: the hub operator gives a non-default organization its own workspace root in the hub configuration. The hub refuses when the root is unset, overlaps another root, or would let a path escape it. An organization's owner cannot set or change it. A hosted organization gets no workspace unless the operator configures one.

This is a design. Code follows after the CTO read. The code change is red tier: it moves a filesystem sandbox boundary, so it needs the owner's exact-head go.

## Today

`families/workspace/mod.rs` `sandbox(ctx)` refuses every caller outside the default organization with `org_unsupported`, before any filesystem access. The default organization's roots are `workspace_root`, `read_roots` and the per-agent `agent_workspaces` overrides. `agent_workspaces` keys are configuration-reserved labels, which only the default organization may hold.

The two-organization factory run (#2792 L2) stops at org B's first `git_worktree_add` for that reason.

## Configuration

A new `[org_workspaces]` table in `config.toml` maps an organization id to one directory:

```toml
[org_workspaces]
org-b = "/srv/ua/orgs/org-b"
```

- **Only the hub configuration sets it.** No tool, HTTP route or org setting writes it. It is not an `org_settings` key, so an owner's Operator authority inside its organization (#3110) does not reach it.
- A leading `~/` expands as it does for `agent_workspaces`. After expansion the path must be absolute.
- The key `default` is refused: the default organization keeps `workspace_root`.
- An organization with no entry keeps today's refusal, word for word.

### Checked at load (`Config::check_org_workspaces`)

The hub refuses to start, with the offending pair named, when an entry:

1. is relative, or is keyed `default`;
2. equals, contains, or sits inside another entry;
3. equals, contains, or sits inside `workspace_root`, any `read_roots` entry, any `agent_workspaces` path, the hub `home` (database, keys, run state), `vault_path`, `deliverable_release_root`, or `db_path` and its directory when `db_path` is set outside `home`.

The same set, called the hub-side paths below, is used for every overlap check in this document. A hub-side data path added to the configuration later joins it.

The comparison is lexical on normalized paths. Those are all the hub can know before the directories exist. Failing the whole start is deliberate: a misconfigured boundary should be loud, not quietly narrowed to one organization.

### Checked on every call (`sandbox`)

For a caller in a non-default organization that has an entry:

1. The root is canonicalized. A missing directory answers `not_found` ("this organization's workspace root does not exist on this host"), as the default root does.
2. The canonical root is checked again against the canonical hub-side paths and every other organization's canonical root. A symlink changed after start is caught here and refused as `org_workspace_overlap`, naming nothing outside the caller's organization. Another organization's root that does not exist is treated as non-overlapping, because the load check already compared it lexically. One broken organization therefore cannot take another's tools down.
3. The sandbox is that root alone. `read_roots` is empty, because the hub's extra read roots are the default organization's. `agent_workspaces` is not consulted, so a per-agent override never applies outside the default organization.

The organization's membership gate applies before any of this, as today. A suspended organization's members are read-only, so its write tools stay refused.

Path resolution inside the root is the existing `safety.rs` code, unchanged: no `..` escape, symlinks followed and re-checked, no writes into `.git`, `.hg`, `.svn` or `.husky`, no dependency trees, and no reads of secret file names. Because nothing can write into `.git`, an organization cannot plant git hooks or git config that the hub's own `git` would run.

## Which tools a configured organization gets

The callers of `sandbox(ctx)` split by whether they only read and write files, or also run programs that can execute code from the repository.

### Enabled: files and git only

| Family | Tools | Why it is safe |
| --- | --- | --- |
| `workspace/fs.rs` | fs read, write, list, search | Path resolution is confined to the root. |
| `workspace/git.rs` | `git_worktree_add`, `git_merge_task` and the other git tools | `git` runs in the root. `.git` is unwritable through the hub, so no hook or config of the organization's runs. `git_merge_task`'s approval gate and repo binding are already organization-scoped. |
| `deliverables/file_io.rs` | Reading a deliverable's files | The organization's own deliverables, from its own root. |
| `export.rs` | Writing an export file | Into the organization's own root. The export content is already scoped to the organization. |

### Still refused outside the default organization

These keep today's `org_unsupported` refusal through a separate helper, `sandbox_default_only(ctx)`. The helper makes the split visible in code and testable.

| Family | Tools | Why it stays refused |
| --- | --- | --- |
| `workspace/shell.rs` | `run_cmd` | Allowlisted programs such as `cargo`, `npm` and `make` run build scripts from the repository, as the hub's own OS user. In a pooled hub, that user can read every organization's root and the database. Opening this needs process isolation per organization: a separate OS user or container per organization, as in the hosted cell design. That is not part of this task. |
| `code/index.rs`, `code/lint.rs`, `code/media.rs`, `code/devservers.rs` | Indexing, lint, media, dev servers | These run external programs over the tree, with the same reasoning as `run_cmd`. |
| `governance/worktrees.rs` | `cleanup_stale_worktrees` | Hub-scoped by #3111. |
| `skill_registry.rs` | Skill sources from a workspace path, and drift | The hub fetches skill sources (hub-scoped in #3110), and drift reads the hub workspace (#3111). |

## The release directory

`Destination::configured()` (`deliverables/file_io.rs`) refuses a `deliverable_release_root` that overlaps the hub home, a private home directory, `workspace_root`, `read_roots`, the vault or `agent_workspaces`. It also learns `org_workspaces`: a release root that overlaps any organization's root is refused with the same `unsafe_release_root`. Release tools stay default-only (`require_file_caller`), so without this check an organization could read or tamper with the default organization's released files through its own fs sandbox. Both sides now check: the release root against the org roots, and each org root against the release root.

## Ledger

`workspace::record` appends workspace events to `DEFAULT_ORG` today. It will append to the caller's organization instead. `crates/ua-core/tests/it/org_guard.rs` moves `families/workspace/mod.rs` out of `GLOBAL_DEFAULT_EVENT_FILES`, under the ratchet's own rule.

## Doctor

A new `org_workspaces` row reports:

- each configured organization, and whether its root exists and passes the canonical overlap check;
- DORMANT when the table is empty, which is the expected state for a hosted cell.

## Tests

Named in `crates/ua-tools/tests/it/org_workspaces.rs`, driven through `builtin_registry().call(..)`:

- `an_org_with_a_root_writes_and_reads_only_inside_it`: B writes and reads a file in its root, and a `..` path and an absolute path into the default root are refused.
- `each_org_sees_only_its_own_root`: A and B with identical agent labels write the same relative path and read back their own content.
- `an_org_without_an_entry_keeps_the_refusal`: org C is refused with the same `org_unsupported` text as today.
- `run_cmd_and_code_tools_stay_default_only`: B is refused `run_cmd`, a lint tool and `cleanup_stale_worktrees` with `org_unsupported`.
- `a_symlinked_root_into_the_default_workspace_is_refused`: the call-time canonical check refuses with `org_workspace_overlap`.
- `a_root_over_the_release_directory_is_refused`: an org root overlapping `deliverable_release_root` is refused at load, and on the call after a symlink swap. `Destination::configured()` refuses a release root inside an org root.
- `a_missing_other_org_root_does_not_block_the_caller`: org C's root is deleted, and org B's tools still work.
- `git_into_dot_git_is_refused_for_an_org`: B cannot write `.git/hooks/x` or `.git/config`.
- `workspace_events_land_on_the_callers_ledger`: B's events appear on B's ledger and not on A's.

In `crates/ua-core` config tests, `check_org_workspaces` refuses each case of the load check: relative, `default`, nested entries, inside or containing `workspace_root`, `read_roots`, home, vault, `deliverable_release_root`, or `db_path` outside home.

In `crates/ua-server/tests/factory_scenario.rs`, the org-b fixture gets a root. The two assertions that pinned `git_worktree_add` and `git_merge_task` to `org_unsupported` (#2792 L2) flip in the same change, and the org-b pipeline continues past phase 1.

## Out of scope

- `run_cmd` and program-running tools for non-default organizations. These need per-organization process isolation.
- Per-agent workspace overrides inside a non-default organization.
- Any way for an owner to set or see the configured path. The owner sees only whether its organization has a workspace.
