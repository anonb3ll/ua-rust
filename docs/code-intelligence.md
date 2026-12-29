# Code intelligence

Status: **design, with the structural-query and qualified symbol-index slices
implemented**. This document is the contract for the code-intelligence tools
an agent calls through the hub. It is not an editor design: the hub exposes
read-only answers about code; a person's editor and terminal stay outside the
hub.

## Why this exists

Agents need answers about source that are cheaper and more exact than reading
whole files:

- where a symbol is defined and where it is used;
- what an expression or declaration is shaped like across the workspace;
- which symbols a repository contains and how they relate;
- what a language server says about types, diagnostics and implementations;
- which code is semantically close to a query.

Every answer must pass through the same governed call wrapper as every other
tool: authentication, profile, policy, approval gate, validation and the event
ledger. An answer that cannot be produced must say so; it must not be guessed
from text search and presented as semantic truth.

## Principles

1. **Read-only by default.** The first tools return locations and text; they do
   not edit files, run builds, or start programs. Anything that can execute
   repository code is not a read-only tool.
2. **The hub never executes repository code.** Parsing a file with a compiled
   tree-sitter grammar is data processing. A language server may load a
   project, run build scripts, proc macros or an interpreter's startup hooks;
   it therefore belongs with the workspace host/node executor, never in the
   hub process.
3. **Workspace confinement.** Every path is resolved through the workspace
   sandbox. Symlinks and FIFOs swapped in after a check are refused, not
   followed or blocked on. Dependency, hook, build and version-control trees are
   skipped, as are gitignored paths and oversized files.
4. **Bounded work.** File count, file size, query length, capture limit and wall
   clock are capped. A truncated answer says `truncated`; a partial parse says
   `degraded` and names the affected files.
5. **Honest degradation.** Missing is not the same as absent. If a language has
   no compiled grammar, or a file failed to parse, the result says so and the
   caller treats the answer as unknown for that file.
6. **Tenant and profile boundaries.** Stored symbol and reference rows carry
   `org_id`; tools read only the caller's organization. Allow-list profiles
   gain a new tool only when their list names it; deny-list profiles keep new
   read tools unless they are denied.
7. **No editor surface.** Layout, terminals, key bindings, rendering and file
   trees are not goals. The hub returns structured answers that any client can
   use.

## Layers

| Layer | Question it answers | Where it runs | Status |
|---|---|---|---|
| Syntax / structural | What is the syntax tree shaped like? | Hub or workspace host, in-process tree-sitter | `fs_query_ast` implemented; `fs_index_symbols` already existed |
| Symbol index | Where are declarations, and later qualified names and reference candidates? | Hub SQLite today; moves to the node with the executor split | v2 implemented (`fs_index_status`, `fs_reference_candidates`); language-server answers remain planned |
| Language server | What are the exact definitions, references, implementations, types and diagnostics? | Workspace host / node only | Planned, after the node executor supports long-lived workspace services |
| Semantic search | Which code means something close to this query? | Hub with local embeddings (optional feature) | Planned; reuse the existing embedding stack |

### 1. Syntax and structural search

Compiled grammars currently cover Rust, Python, JavaScript/JSX, TypeScript/TSX
and Go. Tree-sitter gives a parse tree without compiling or executing the
project.

`fs_query_ast` accepts a tree-sitter S-expression query for one of those
languages, walks the selected workspace path, and returns every capture with
its file, line, column, node kind and a bounded text snippet. It is the tool
for questions about shape: every function with an attribute, every call with a
particular argument, every struct field of a type, every match arm with a
binding. It does not require the index to be fresh.

The result carries `files_scanned`, `files_parsed`, `parse_failed`,
`parse_failed_files`, `parse_errors`, `parse_error_files`,
`skipped_large_files`, `truncated`, `budget_exhausted` and `matches`. A
file whose tree has syntax errors is still queried, but counted in
`parse_errors` and named in `parse_error_files`, and the result is
`degraded`; a file that cannot be parsed at all is counted in `parse_failed`.
A failed or partial file is reported, never silently treated as empty.

### 2. Symbol index

The index stores declarations (`symbol_name`, `qualified_name`, kind, parent,
signature, docstring, line) per organization and workspace. It is built for a
path with a sync fail-safe, and `fs_repo_map` ranks indexed files for a
repository map. Where the rows live, and how worktrees share them, is under
[Freshness and worktrees](#freshness-and-worktrees-cg3).

Version 2 adds:

- **Qualified names.** Path-derived module or package qualifiers plus the
  enclosing type (for example `app.inventory.Inventory.count`,
  `main.Server.Start`, `web.shapes.Circle.area`), not only the short
  declaration name. Search matches short or qualified names and prefers exact
  short-name and qualified matches first, then prefix and substring matches.
- **Several words** (#3379). `fs_search_symbols` with a query that contains a
  space first returns what the whole query matches as a substring, then the
  declarations that hold at least half of its words, and never fewer than two,
  in their name, qualified name, signature or docstring. Names are split at
  `_`, `.` and capitals; a word of three letters or more also finds longer
  words that start with it, and a plural finds its singular. A word found in the
  name counts most, a rare word more than a common one. `words` lists the words
  searched (the first 16) and how many rows they added. Both parts together
  return at most 100 rows. This is a text match, not a search by meaning: a
  synonym is not found.
- **Reference candidates.** A bounded syntactic map of the first occurrence of
  each identifier name per file and occurrence kind (`definition` or
  `reference`), exposed by `fs_reference_candidates`. It is a starting set, not
  a resolved reference list.
- **File records.** Each indexed file stores its size, modification time,
  content hash and counts, so a re-index parses and replaces only changed
  files, leaves unchanged files untouched, removes rows for deleted files, and
  reports all three counts. Parsing and deleting rows for one file is guarded
  against mass removal across the indexed scope (the whole workspace or prefix),
  so moving or deleting one large file does not trip the fail-safe; a file
  that cannot be parsed keeps its last successfully indexed rows and is reported
  as degraded instead of being treated as deleted. A file with a few small syntax
  errors is indexed without them and named in `freshness` as `partial`.
- **Answers that say how sure they are.** `fs_reference_candidates` returns the
  index facts that limit it (`index`), the row count before its limit (`total`,
  `truncated`), the result files edited or removed since they were indexed
  (`changed_files`), and an `evidence` tier per row. When no reference was
  found, `absence` says why: `nothing_indexed`, `name_not_indexed` or
  `declared_without_references`. None of them means "unused". `degraded` is
  true, with `degraded_reasons`, when nothing is indexed, a reference map was
  cut short, or a result file changed. Files added or edited outside the
  result are counted in `freshness`
  ([Checking before a read](#checking-before-a-read)).
- **Index status.** `fs_index_status` reports the view that answers, indexed
  files, stored symbols and reference candidates, files with truncated
  reference maps, the latest index time, the last refresh's result and the
  `freshness` of the path. When nothing is indexed it says which call to make.

The index is a navigation aid, not a compiler database. It never claims to
know inferred types, visibility, import aliases or build configuration; those
answers require the language-server layer.

### 3. Language server backend (node only)

Language servers are the only layer that gives compiler-accurate answers. They
are also the layer that can execute a repository: `rust-analyzer` can run
build scripts and proc macros, `gopls` can load a module's environment, and
Python tooling can import project code. The hub must not spawn them.

The design is therefore a **workspace-host service** owned by the node
executor:

- A node capability brokers long-lived language-server processes per workspace
  and language, under the node's unprivileged identity and cgroup.
- Which servers may start is an explicit deployment allowlist and per-workspace
  configuration; the hub never auto-installs a toolchain or a language server.
- Requests and responses are bounded JSON-RPC messages forwarded by the node;
  the hub validates the request, applies the registry wrapper and records the
  call, but does not execute the server.
- The service starts lazily, is idle-reaped, and has memory/CPU/time caps. A
  server that dies or times out yields `degraded` with a reason, not a stale
  cached location.
- The tool surface is read-only: definition, declaration, references,
  implementation, hover/type information, diagnostics and workspace symbol
  search. Rename is a preview that returns edits to the caller and does not
  apply them.

This layer is blocked on the node executor supporting long-lived workspace
services; it is not a hub-side feature to build early.

### 4. Semantic code search

Semantic search embeds code chunks with the existing local embedding stack and
ranks them against a natural-language query. It is an optional feature because
the model and index have a real cost. When the feature is off, search remains
lexical and says so; the word `semantic` never labels a lexical fallback.

Semantic results include the model identity, chunk boundaries, index freshness
and scores. Embeddings are derived data scoped to the organization and
workspace; deleting the index returns the tool to `unavailable` until rebuilt.

## Code graph

The layers above answer "where is this name?". Agents also ask "what calls
this?", "what breaks if I change it?" and "why is it like this?". Dedicated
code-graph servers answer the first two well. None of them can answer the
third, because they do not hold the work: the tasks, runs, decisions, memory
and evidence behind a change. The hub does. The aim is to match them on the
first two and to be the place where the third has an answer.

### What is adopted

Ideas are taken from public code-graph tools (Gortex, codebase-memory-mcp,
Graft); no code is copied.

| Strength seen elsewhere | Here |
|---|---|
| Evidence tier on every edge; empty answers that admit extraction gaps | Adopted (CG0, CG1) |
| Callers, callees and bounded call paths | Adopted (CG1) |
| Diff to affected symbols, callers and tests | Adopted (CG2) |
| Index that follows the working tree, and overlays for parallel worktrees | Adopt (CG3) |
| Notes and decisions attached to symbols | Adopt and extend to tasks, runs, deliverables and facts (CG4) |
| Compact, token-budgeted answers with a cursor | Adopted (CG5) |
| Published accuracy and cost numbers | Adopted as a gate (CG6), not as marketing |
| Cross-repository contracts (HTTP routes, topics, env vars) | Adopted for routes and environment names (CG7); topics left out |
| Compiler-verified edges | Node only, through the language-server layer |
| Search by meaning | The semantic layer |
| Hundreds of grammars | Skip. Add a grammar when a workspace needs it, with fixtures |
| Dozens of analyzers, health scores, clone detection | Skip until a consumer asks |
| Editing, renaming and refactoring tools | Skip. These tools stay read-only |
| Free-form graph query language | Skip, as in [knowledge-graph.md](knowledge-graph.md) |

### Evidence tiers

| Tier | Meaning | Produced by |
|---|---|---|
| `compiler` | A language server resolved it | Language-server layer (planned) |
| `scoped` | One declaration fits the call's qualifier, receiver, import or file scope | `fs_call_graph`, `fs_change_impact` |
| `syntactic` | The name matches in a syntax tree and nothing more is known | `fs_reference_candidates`, `fs_call_graph`, `fs_change_impact` |

A caller may ask for a minimum tier. An answer that leaves rows out because of
a tier, a limit or a test filter always returns how many it left out. Callers
in test code are included by default and marked `in_test`.

### Where the data lives

Two stores, split by what the rows are:

1. **Call sites are derived index rows**, in the code index beside
   the reference candidates: file, line, enclosing symbol, callee name, and the
   qualifier or receiver text as written. They are file-local, so re-indexing a
   file replaces only that file's rows. Callees are resolved **when the question
   is asked**, against the current symbols. No cross-file edge is stored, so none
   can go stale. They are not `graph_edges`: a repository has hundreds of
   thousands of them, they are rebuildable from source, and per-edge provenance
   and validity would record nothing true.
2. **Links between code and work are graph edges.** A symbol gets a
   `graph_nodes` row of kind `code_symbol` only when something links to it, keyed
   by repository, path and qualified name. The task, run, deliverable, memory note
   or fact on the other end is already a node there, so the existing tenant fence,
   visibility join, provenance, time axes and traversal bounds apply unchanged.
   The kinds and their rules are in [graph.md](graph.md), "Code symbols".

### What a call answer covers

- A call is `scoped` when a typed receiver, a path, an import or the file
  leaves exactly one declaration. The receiver's type has to be stated in the
  file: a parameter, an annotation, a constructor call or `self`. A result
  type is not followed across files, so such a call stays `syntactic`.
- Calls resolved to another declaration, names below `min_evidence`, test
  callers left out and rows over the limit are counted in `omitted`.
- Only `scoped` calls are followed past the first step. A call there that fits
  a followed declaration by name only is counted in
  `omitted.name_only_past_first_step`, once per answer. One answer expands at
  most 2,000 declarations and reads at most 20,000 call sites per name; a cut
  is named in `degraded_reasons`.
- A few files edited since the last refresh are read for the answer
  ([Edits since the last refresh](#edits-since-the-last-refresh)). With more,
  a new caller in them is not seen until `fs_index_symbols` runs.
- `changed_files` covers the files an answer read from whose rows no longer
  match them. A file over the 1 MiB read cap counts as changed.
- Files an older extractor parsed are counted in `files_without_calls` until
  the next `fs_index_symbols` reads them again.

### Change impact (CG2)

`fs_change_impact` answers "what breaks if I make this change?" for a unified
diff, or for a list of files when there is no diff.

**From a diff to declarations.** Each file is parsed before and after the
change and compared by declaration, with the code that records what a merge
changed. A change belongs to the innermost declaration around it. The other
version of a file is made from the one on disk and the diff's hunks, so the
diff may be applied already or not; `files[].applied` says which was found.
Hunks must fit exactly, line numbers included.

- A file that cannot be compared counts as changed whole: every declaration
  the index has for it is a start with `change: "unknown"`, `files[]` has
  `mapping: "whole_file"` and a `reason` (`no_diff`, `diff_does_not_fit`,
  `parse_failed`, `file_not_found`, `file_not_readable`, `not_text`,
  `copy`, `file_repeated`, `time_budget`), and `degraded_reasons` has
  `whole_file_mapping`.
- Changed text outside every declaration, such as an import or a constant, has
  no callers to follow. The file says `outside_declarations: true`.
- A declaration that moved between files under the same qualified name, as in
  a Go package, is one row with `moved_from`. Where names follow the path, a
  renamed file is all its declarations removed and added.
- A combined diff of a merge, a malformed diff, a path that leaves `path`, and
  anything over 1 MiB are refused with `invalid_argument`.

**From declarations to callers.** The callers come from the index with the
rules above, one row for each caller and evidence at its smallest distance,
`depth` 1 to 5 (default 2). `by_distance` counts them all, before `only_tests`
and `limit`; its `in_test` rows are part of the other two counts. A changed declaration that neither the
index nor a file read for this answer holds (it was removed, or is not written
yet) is added for this answer only, inside the same limits. It has
`in_index: false`: the start came from the diff. `also_changed` marks a caller
that is part of the change. For a type, trait or interface,
`referenced_in_files` counts the files that name it, which is syntactic: those
uses are not calls and are not followed.

**Limits.** The first 200 files in the diff's order (`files_total` and
`files_considered`; `changed_files_truncated`), 500 changed declarations
(`changed_symbols_cut`), 5 seconds of parsing (`time_budget`), 200,000 call
sites (`sites_cut`) and the walk limits above. At most 100 changed declarations
are listed. With `max_tokens`, that and the file list are cut to 20 and
`test_files` is left out; `by_distance` and every count stay whole.

An answer rests on the index and the files read with it. It never says that a
change is safe: calls in files that `freshness` counts as `changed` or `added`
are not in it.

### Freshness and worktrees (CG3)

Status: **implemented**.

**Rows belong to file contents, not to a checkout.** One *blob* is one parsed
file: organization, repository, repository-relative path, language, content
hash and extractor version. Symbols, references, calls, imports, routes and
environment names hang off the blob. A *view* is one checkout, and maps each path to a blob. Two worktrees
with the same file share its blob, so a worktree adds one small map row per
file and full rows only for contents no other view has.

The alternative, a base index plus an overlay of differences, was rejected.
When the base checkout moves, every overlay on it is wrong until recomputed,
and removing the base strands them.

| Table | Holds |
|---|---|
| `code_views` | organization, workspace, view root, `revision`, last refresh and its result |
| `code_view_files` | view, path, blob, size, modification and change time |
| `code_view_unparsed` | view and path of a file that could not be parsed, its content hash, extractor version, size and times |
| `code_blobs` | the blob key, its row counts, truncation flags and whether parts with a syntax error were left out |
| `code_blob_symbols`, `code_blob_refs`, `code_blob_calls`, `code_blob_imports`, `code_blob_contracts` | the rows of one blob |

- **What a view is.** The workspace is one view and holds everything its walk
  reaches, nested repositories included. A checkout below a directory the walk
  skips, such as `.worktrees/fix`, gets its own view when `fs_index_symbols`
  is given a path in it.
- **Which view answers.** The deepest indexed view that contains `path`, else
  the workspace. Index-state answers name it as `view`. A path in a skipped
  directory that has no view answers `nothing_indexed`, never with the main
  checkout's rows.
- **Two path spaces.** `code_view_files.path`, and every path a tool takes or
  returns, is relative to the workspace. `code_blobs.repo_path` is relative to
  the repository, is the same in every worktree, and is what names and keys are
  built from.
- **Repository.** The main checkout and its linked worktrees share a repository
  key: their common git directory, read from `.git`, `gitdir` and `commondir`
  as data. Git is not run. A `.git` file is trusted only if the directory it
  names is inside the workspace and points back. Otherwise the checkout is its
  own repository and shares nothing.
- **Names.** Qualified names come from the repository-relative path, so they are
  equal in every worktree. In a workspace that holds several repositories,
  Python and JavaScript names do not include the repository's directory.
  `code_symbol` graph nodes are unaffected: they were already keyed by
  repository and repository-relative path ([graph.md](graph.md), "Code
  symbols").
- **Extractor version.** It is part of the blob key. When an extractor changes,
  its version goes up; the next refresh parses every file into new blobs and
  deletes the old ones that no view maps.
- **Tenants.** The blob key starts with the organization. Every reference
  between these tables is a foreign key on `(org_id, id)`, so the schema itself
  refuses a view that maps another organization's blob. Contents are never
  shared across organizations, even when the hash is equal.

**Revision.** A refresh that adds a path, removes one or gives one other
contents adds one to the view's `revision` in the same transaction and appends
`agent.code.indexed`. New file times alone are stored without either. Cursors
bind the view and its revision, so refreshing one view leaves another's pages
valid, and a cursor is refused when a deeper view starts to answer for its path.

**One writer.** Every change goes through one refresh function. It scans and
parses outside the transaction, and scans again if the view moved meanwhile. The
sync guard counts the symbols leaving the view, also when their blob stays for
another view.

**Removal.** A view whose root is gone is dropped by the next
`fs_index_symbols` in the workspace, unless the view was refreshed since it
looked gone. A root that cannot be read is not gone.
Blobs that no view maps are deleted in the same transaction.

**Upgrade.** `code.v4.views` creates the tables and
`organization.v1.tools.code_v4` their tenant triggers. `code.v5.unparsed` and
`organization.v1.tools.code_v5` add `code_view_unparsed`, `code.v6.contracts`
and `organization.v1.tools.code_v6` add `code_blob_contracts`. `code.v7.partial` adds the
column `code_blobs.partial`. The older tables are dropped, not converted: their rows are derived and lack the repository. The
parts that create the older tables stay in the schema history, which only
grows, so a new database creates those tables and drops them again. Until
`fs_index_symbols` has run once per workspace, answers say `nothing_indexed`
and name that call ([operations.md](operations.md#re-index-code-after-an-upgrade)).

#### Checking before a read

**Reads check and report; they do not write.** Before it answers, a code tool
compares the files its question covers with the index and returns `freshness`:

| Field | Meaning |
|---|---|
| `state` | `current`, `stale`, or `unknown` when the check could not finish and had found nothing yet |
| `revision` | revision of the view the answer was read from |
| `changed`, `added`, `removed` | how many files differ from the rows the answer was read from |
| `paths` | up to 20 of them; left out when `max_tokens` is set |
| `unparsed` | only when not 0: files whose contents the index could not parse. Their symbols are missing, or are those of the last contents that did parse |
| `unparsed_paths` | up to 20 of them; left out when `max_tokens` is set |
| `partial` | only when not 0: files indexed without the parts that have a syntax error. A symbol or call missing there is unknown, not absent |
| `partial_paths` | up to 20 of them; left out when `max_tokens` is set |
| `read_now` | only when not 0: files that differ from the index and were read for this answer, so it reflects them. They are not in the counts above |
| `read_now_paths` | up to 20 of them; left out when `max_tokens` is set |
| `reason` | only when there is something to add: `time_budget`, `file_budget`, `index_moved`, `nothing_indexed`, `older_extractor` |
| `refresh` | `refused` when the sync guard refused the last background refresh |

An agent that sees `stale` calls `fs_index_symbols` and asks again. A read
never starts a refresh.

- **What is covered.** The path asked about. For `fs_call_graph` and
  `fs_change_impact` it is the whole view, because a caller can be in any file of it. `fs_list_symbols`
  checks its one file, and is `current` when it parsed that file just now.
- **How.** The check picks files exactly as `fs_index_symbols` does and
  compares size, modification time and change time with the map. It reads
  contents only when those differ or prove nothing. A file changed less than
  two seconds before it was indexed could change again without its times
  moving, so its change time is stored as 0 and the check reads it until a
  later refresh stores the real one.
- **Files that do not parse.** A refresh records the contents it could not
  parse (`code_view_unparsed`), so the file is not `added` for good and the
  answer can be `current`. Another refresh would not help; other contents, a
  new extractor or `force` are tried again. A file with older rows in the index
  is in `changed` as well, because those rows no longer match it.
- **Files that parse in part.** One bad line, or valid code the grammar does
  not know, should not hide a whole file. When a file has at most 10 syntax
  errors that together cover at most 1% of it, the index holds everything
  outside them and marks the contents (`code_blobs.partial`). A file with more,
  or where the parser had to add a missing token such as a closing brace,
  counts as one that does not parse: what follows could be in the wrong place.
  Comparing two versions of a file (`fs_change_impact`, the code history) and
  reading an edited file for an answer (`read_now`) still need a clean parse.
- **Budget.** At most 20,000 files and two seconds. On a desktop, 20,000 small files on
  a warm cache took 0.3 seconds when their times matched and 0.9 seconds when
  every one had to be read (optimized build). A check that runs out reports what it found, never `current`.
- **Refreshes beside a read.** The check and the read run side by side, and
  each names the revision it saw. When a refresh made them differ, both are
  done again, at most three times, then `state` is `unknown` with `index_moved`.

#### Edits since the last refresh

`fs_call_graph` and `fs_change_impact` answer for the working tree when at most
50 files differ from the index. When the check finds such files, they are
parsed in memory as a refresh would, and the answer is read again with their
rows in place of the stored rows of the same paths. A removed file's rows are
left out. Nothing is written, and an index that matches costs nothing more.

- **State.** An answer that reflects every edited file is `current`, and
  `read_now` counts them.
- **Limits.** 50 files, 4 MiB and two seconds. With more files than that, none
  are read and the answer is `stale`. A file past the other two limits, or one
  that does not parse, keeps its stored rows and is counted in `changed`, or in
  `added` when it is new, so the answer is `stale`.
- **Not covered.** A worktree that was never indexed, because its files must
  not join the rows of the checkout around it, and files an older extractor
  parsed. When a refresh lands between the check and the second read, the
  first answer stands with its state.
- **Cursors** also bind the files read and their contents.

On a busy desktop, reading 50 files of 50 KiB each (2.5 MiB, 34,700 calls) took
1.2 to 1.4 seconds in an optimized build.

**The background pass** is off by default. `[code_index] refresh_secs` sets the
seconds between passes ([config.example.toml](../config.example.toml)). It uses
the same refresh function, on views that already exist and whose workspace is
still configured, and never creates one. An unchanged view costs a walk and
writes nothing. One pass parses at most 500 files, one at a time, and leaves
the rest `stale` for the next. Its `agent.code.indexed` events have the
originator `system` and `"trigger": "background"`. When the sync guard refuses
a refresh the old rows stay, `agent.code.refresh_refused` is appended once, and
answers show it until a refresh succeeds.

**A workspace that is no longer configured** keeps its rows, and no answer
reads them. A missing root may be a mistake or a disk that is not mounted, so
nothing removes it on its own. `coordination_manage(action="code_index_forget")`
lists such workspaces for an operator, and with `workspace` and `dry_run=false`
drops the one named. It refuses a configured workspace, and any while a
configured root cannot be resolved.

### Budgeting, cursors and compact form (CG5)

`fs_call_graph`, `fs_change_impact`, `fs_contracts`, `fs_reference_candidates`,
`fs_search_symbols` and `fs_list_symbols` share three optional arguments:

- `max_tokens`: positive integer token budget for the whole serialized answer,
  measured with the code family's token estimator (`(chars + 3) / 4`, the same
  estimator `fs_repo_map` uses). Only whole rows are trimmed; counts (`total`,
  `omitted`, `declarations_total`), `degraded_reasons` and `absence` are never
  cut. When rows remain, `truncated` is `true` and `next_cursor` holds the
  continuation token (otherwise `next_cursor` is `null`). If `max_tokens` is
  too small to fit even one row plus the fixed metadata, the tool refuses with
  `invalid_argument` and names the exact `minimum needed`.
- `cursor`: stateless opaque URL-safe base64 token returned by `next_cursor`. It
  binds the tool name, a canonical hash of the query arguments, and the index
  state (the view that answers and its revision, or the file content hash for
  unindexed `fs_list_symbols`). A malformed cursor,
  a cursor from another tool or different query arguments, or a cursor issued
  before a re-index (or file edit in parse mode) is refused with
  `invalid_argument` and an explicit reason. `fs_call_graph` refuses `cursor`
  together with `to` (`invalid_argument`).
- `format`: `json` (default) or `compact`. In `compact` mode the row array
  (`results`, `symbols`, or `call_path`) is replaced by `"format": "compact"`
  and `"compact"` containing a tab-separated header line followed by one line
  per row. Optional columns (`passed_as_value`, `candidates`, `calls_symbol`,
  `called_by`) appear in the header only when present on at least one row. String
  cells escape `\\`, `\t`, `\n`, `\r` (and `\,` inside string lists; literal
  `"-"` on nullable/optional columns escapes as `\-`, while `"-"` represents
  null/absent), so every compact answer round-trips losslessly back to the JSON
  rows.

When none of `max_tokens`, `cursor` or `format` is set, the response has no
`format`, `compact` or `next_cursor` key.

### Contracts between repositories (CG7)

`fs_contracts` answers "who calls this route, and in which repository?", and
the same for environment names. No text search in one repository can: the two
sides share only a path or a name.

**What is stored.** For each file, `code_blob_contracts` holds one row per
place that serves or calls a route, or sets or reads an environment name: kind,
role, method, normalized key, enclosing declaration, line, and whether it is
test code. Matching happens when a question is asked, so no stored match can go
stale.

**What is never stored:**

- the value of an environment name: what is set, what a read falls back to and
  what it is compared with. A value that looks like a path or an address is not
  taken for a route either
- a host, user, query or fragment: only that there was a host other than this
  machine (`other_host`)
- a path segment that looks like a key. Webhook addresses carry their secret in
  the path, so a segment of 20 or more characters that mixes letters and digits
  or random upper and lower case, a long number, and one with a known token
  prefix are kept as `{}`

A value is known by where it is written: anywhere in a call, object, assignment
or comparison that names or reads an environment name, in an argument or key
named `default`, in a branch that depends on a read, or bound to the same name
as a read in the same file. When in doubt the string is left out, so a route
written in such a place is not listed. A default handed over in another way, such
as one returned by a later statement or given to a settings helper whose name
does not say `env`, is a string like any other.

A short, wordlike secret in a path is not recognized. It is stored like any
other segment, as it already is in the source file the caller may read.

**What is read.**

| | Routes served | Routes called | Environment names |
|---|---|---|---|
| Rust | axum `route`, `route_service`, `nest`, `nest_service`; `#[get("/x")]` attributes | any path-like string, template or concatenation | `env::var`, `env!`, clap `env = "X"`; `set_var`, `.env("X", ..)` |
| Python | FastAPI, Flask and Starlette decorators, `Route`, `Mount`, `add_*_route`, router and blueprint prefixes | the same, with `%` and `.format` | `os.environ`, `getenv`; assignment, `setdefault`, `setenv` |
| TypeScript, JavaScript | Express-style `app.get`, `router.route(..)`, `app.use(prefix, router)` | the same, with `fetch` options | `process.env`, `import.meta.env`, `Bun.env`, `Deno.env` |
| Go | `HandleFunc` and `Handle` patterns, gorilla `Methods`, chi, gin and echo methods, `Route`, `Mount`, `Group` | the same, with `Sprintf` | `Getenv`, `LookupEnv`; `Setenv` |

Like call sites, this is read file by file. A prefix is joined to a route when
the same file mounts the router. A mount in another file is not known, so such a
route may also match the end of a longer path. A file keeps at most 1,000 rows
and a path 256 characters; a cut is reported as `contracts_truncated`.

**Matching.**

- `exact`: every segment is equal. `pattern`: a filled-in segment stood for
  text, or only the end of a path was compared (`partial: true`).
- A segment the caller fills in never matches one the route spells out:
  `/tasks/{id}` is no evidence for `/tasks/next`.
- Known methods must agree; `HEAD` fits `GET`.
- A route in the caller's own repository wins over others. In each repository
  the most specific route wins. When several fit equally, each is a row with
  `ambiguous: true`.
- A route without one named segment (`/`, `/{id}`) would fit anything. It is
  counted, not matched.

**Orphans.** `orphans=true` returns routes with no use found, and calls that
begin like a known route but fit none (`no_route_found`, `other_method`). Both
say only that none was found in the indexed repositories. Calls to another host
are never orphans.

**Which repositories.** The caller's workspace and the configured `read_roots`,
in the default organization, as for every tool that reads files. Views of other
workspaces are counted in `omitted.views_outside_roots` and reported in
`degraded_reasons`, never named. Each repository is answered for by one
checkout: the one that holds `path`, else the workspace's own; others are
counted in `omitted.other_checkouts`. All views are read in one database
snapshot, `freshness` covers all of them, and a cursor ends when any moves.
Each workspace has to be indexed with `fs_index_symbols` by an agent that works
in it.

Topics of message queues are not covered. They have no common syntax, and a
wrong link costs more than a missing one.

### Slices

Each slice is one PR with registry tests, a fixture in all five languages and
the read-only audit entry for a new tool.

| Slice | Status | Scope | Depends on |
|---|---|---|---|
| **CG0** | Implemented | `fs_reference_candidates` says how sure it is: evidence tier, `absence`, index facts, changed files, counts. | none |
| **CG1** | Implemented | Call-site rows (schema `code.v3`), `scoped` resolution at read time, `fs_call_graph` (callers, callees, bounded path, `min_evidence`, counts left out). | CG0 |
| **CG2** | Implemented (#3284) | `fs_change_impact` ([below](#change-impact-cg2)): a diff or file list in; changed symbols, callers by distance, tests that reach them, and what could not be resolved out. | CG1 |
| **CG3** | Implemented (#3285) | Freshness: a cheap check of the working tree before an answer, an optional bounded background refresh, and rows shared by content so a worktree stores only what differs ([design](#freshness-and-worktrees-cg3)). | CG1 |
| **CG4** | Built (#3286) | `fs_symbol_history`: which tasks, runs and approvals changed this symbol or file, and which memory notes, vault notes and facts are about it, from `code_symbol` nodes and `changes` edges. The context pack gains `code_history`. | CG1, `graph.md` ruling |
| **CG5** | Implemented | Token budget (`max_tokens`), stateless index-bound `cursor` and lossless `compact` tabular form shared by `fs_call_graph`, `fs_reference_candidates`, `fs_search_symbols` and `fs_list_symbols`. | CG1 |
| **CG6** | Implemented | `ua code bench` ([evals/code-bench.md](evals/code-bench.md)): caller recall and precision on a labelled fixture, index time and size, answer tokens against a text-search baseline. Gates CG2 on. | CG1 |
| **CG7** | Implemented (#3289) | `fs_contracts` ([above](#contracts-between-repositories-cg7)): routes and environment names, matched provider to consumer across the repositories a caller may read. Schema `code.v6`. | CG1, CG3 |

### Done means

- Caller recall and precision on the labelled fixture are at least those of
  the best code-graph server measured on the same fixture, and no answer hides
  a caller without counting it.
- "What breaks if I change this?" and "why is it like this?" are one call
  each, and the second cites the task, run or note it came from.
- After an edit, the next answer reflects it or says it does not.
- Another organization's symbols, call sites and links never appear, checked
  before ranking and limits.

## Tool surface

| Tool | Kind | Layer | Status |
|---|---|---|---|
| `fs_index_symbols` | index write (read-only parsing, stored derived rows) | syntax/index | existing |
| `fs_list_symbols` | read-only | index/syntax | existing |
| `fs_search_symbols` | read-only | index | existing; name match, or several words (#3379); semantic flag reports unavailability |
| `fs_repo_map` | read-only | index | existing |
| `fs_query_ast` | read-only | syntax | implemented |
| `fs_index_status` | read-only | index | implemented (v2) |
| `fs_reference_candidates` | read-only | index | implemented (v2; syntactic candidates with stated limits) |
| `fs_call_graph` | read-only | index | implemented (code graph CG1) |
| `fs_change_impact` | read-only | index and syntax | implemented (code graph CG2) |
| `fs_contracts` | read-only | index | implemented (code graph CG7) |
| `fs_definition`, `fs_references`, `fs_implementations` | read-only | language server | planned |
| `fs_symbol_info`, `fs_diagnostics` | read-only | language server | planned |
| `fs_semantic_code_search` | read-only | embeddings | planned |

Names above are the contract once implemented; a planned name is not a tool
until it is registered and listed in this document as implemented.

## Security and governance

- **Registry wrapper.** Register with `tool(...)`, call only through
  `Registry::call`. Read-only tools declare `.read_only()` and are pinned in
  the read-only audit list; a write behind a read-only name fails review.
- **Sandbox.** Reuse the code family's workspace sandbox and walker rather than
  adding a second path parser. Reject paths outside the workspace, dependency
  or hook trees, symlinks and non-regular files.
- **Resource caps.** File size limit (1 MiB), file count limit (20,000), query
  source length cap, capture cap (default 100, maximum 500), per-call time
  budget, and tree-sitter match limit. Hitting a cap returns a truncated result
  with the reason.
- **Tenant isolation.** Index and reference tables carry `org_id` with the
  standard tenant triggers; every read filters by the caller's organization.
  Workspace keys use the canonical workspace root, never a display path.
- **Ledger.** Index mutations append an `agent.code.indexed` event in the same
  transaction as the rows, and a refused background refresh appends
  `agent.code.refresh_refused`. Pure reads are recorded by the call wrapper; they
  append no domain event.
- **No secrets, no execution.** Parse only source bytes from the sandbox; never
  expand environment variables, invoke a shell, or load repository
  configuration.

## Slice plan

1. **Structural query slice (implemented).** `fs_query_ast` over the five
   compiled grammars, sandboxed, bounded, read-only, with tests for query
   captures, language/path errors, truncation and symlink/FIFO safety. Profile
   and build-feature reporting updated.
2. **Symbol index v2 (implemented).** Qualified names, reference candidates,
   per-file content-hash and mtime records, incremental re-index and index
   status. Schema parts `code.v2.index`, `code.v2.qualified_names` and
   `organization.v1.tools.code_v2`; tenant triggers, sync guard on affected
   files, tests for qualification, references, unchanged/changed/deleted files
   and stale rows. No new process execution.
3. **Language-server broker (node).** Design note first for the node service
   protocol and lifecycle; then read-only definition/references/hover/
   diagnostics tools. Requires the node executor's long-lived service support.
   Never hub-side.
4. **Semantic code search.** Feature-gated chunk embeddings over the local
   embedding stack, with an evaluation fixture and honest unavailability.
5. **Code graph.** Slices CG0 to CG7 in [Code graph](#code-graph). All are
   implemented.

## Non-goals

- An editor, terminal multiplexer, file explorer, layout engine or renderer.
- Arbitrary command execution or build/test orchestration through these tools.
  Those remain the governed workspace/run tools.
- Automatic toolchain or language-server installation.
- Cross-organization search or sharing derived indexes.
- Storing inferred type information as if it were a compiler database.

## Verification

- Unit and integration tests call tools through `builtin_registry().call` with
  a real temporary workspace, so profile, policy and read-only checks run.
- Every new grammar is covered by a fixture query and a parse-failure case.
- Symlink/FIFO swap tests remain part of the code family suite.
- A benchmark records workspace size, files parsed, wall time and result size
  for a fixed query set before a default-on rollout.
- `scripts/vocab-check.sh` and the repository privacy rules apply to all docs,
  tests and fixtures.
