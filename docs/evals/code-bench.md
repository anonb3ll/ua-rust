# Code-graph bench

`ua code bench` measures how well `fs_call_graph` finds the callers of a
symbol, how well `fs_change_impact` finds what a change reaches, how well
`fs_contracts` finds the calls between two repositories, whether
`fs_search_symbols` finds a declaration by words, and what the index and the
answers cost. The checked-in fixture is a
CI gate (`crates/ua-tools/tests/it/code_bench.rs`): a run below
`crates/ua-tools/bench/code/floor.json` in any language fails it.

```text
cd crates/ua-tools/bench/code
ua code bench --workspace fixture --labels labels.json --floor floor.json \
  --contracts contracts.json
ua code bench --workspace ~/src/my-repo --labels my-labels.json --out report.json
```

The JSON report goes to stdout and a summary to stderr. The exit code is 0
when every floor holds (or none was given), 1 when one does not, and 2 on an
error. The workspace is only read, the configured hub is never opened, and
every call goes through `Registry::call` on a throwaway hub. The fixture is
not compiled into `ua`.

## Fixture

A small shop written in Rust, Python, TypeScript with JavaScript, and Go. The
same names are declared more than once on purpose (`count`, `limit`,
`total`), and callers use imports, renamed imports, re-exports, typed
receivers, untyped receivers, macros and functions passed as values.
TypeScript and JavaScript share the label `web`, because the JavaScript file
calls the TypeScript modules.

`labels.json` lists, for each query, the symbol, the file that declares it and
its true callers. A caller is a file and the name of the enclosing
declaration; the name is absent for code outside any declaration. Passing a
function as a value counts as a caller.

The optional `changes` list holds diffs against the workspace as it is, one for
each language: the declarations each changes and everything that calls them
within two calls.

The optional `searches` list holds words a person would type, the directory
searched, and the declaration meant.

`contracts.json` (`--contracts`) names two more small repositories, a service
and its clients, and lists the true links between them and the calls no route
answers. Each is a workspace of its own and the first reads the other. Some of
it is out of reach on purpose: a path taken from an object of another file, and
one put together by `url.JoinPath`.

## Metrics

| Metric | Meaning |
|---|---|
| `recall` | True callers returned at any evidence tier |
| `precision` | Returned rows that are true callers |
| `scoped_recall`, `scoped_precision` | The same, for `scoped` rows only |
| `impact_recall` | True changed declarations and callers that `fs_change_impact` returned |
| `impact_precision` | What it returned that is true |
| `contract_recall` | True links and unanswered calls that `fs_contracts` returned, by the language of the calling file |
| `contract_precision` | What it returned that is true |
| `search_recall` | Word searches whose declaration is among the first five rows of `fs_search_symbols` |
| `tokens.answer` | Size of the default JSON answers, at four characters a token |
| `tokens.compact` | Size of the same answers with `format: "compact"`, at four characters a token |
| `tokens.compact_ratio` | `tokens.compact / tokens.answer` |
| `tokens.matching_lines` | Size of a word search for the short name |
| `tokens.matching_files` | Size of the files with a match, which an agent would open to learn which function each line is in |
| `index` | Files, calls, seconds, database growth and the slowest query |

`differences` lists each caller missed, each `scoped` row that is wrong and
each row found by name alone that is not a caller.

## Results

Fixture, 40 queries and 82 callers:

| Language | Recall | Precision | Scoped recall | Scoped precision |
|---|---|---|---|---|
| Rust | 1.00 | 1.00 | 0.95 | 1.00 |
| Python | 1.00 | 0.91 | 0.85 | 1.00 |
| TypeScript and JavaScript | 1.00 | 0.83 | 0.70 | 1.00 |
| Go | 1.00 | 1.00 | 0.90 | 1.00 |
| All | 1.00 | 0.93 | 0.85 | 1.00 |

Fixture answer tokens (40 queries, averaging ~2 callers per query): default JSON
answers total 10,481 tokens, `format: "compact"` answers total 9,570 tokens
(`0.91x`; Go 2,286 -> 2,084, Python 2,867 -> 2,663, Rust 2,616 -> 2,395,
TypeScript and JavaScript 2,712 -> 2,428), matching lines total 4,515 tokens,
and matching files total 16,301 tokens. Because the fixture averages ~2 rows per
query and compact mode keeps the fixed metadata envelope (`declarations`,
`omitted`, `index`, `changed_files`, `degraded_reasons`) intact, envelope bytes
dominate small answers; compact savings grow as row count increases.

Changes, 4 diffs with 27 declarations and callers:

| Language | Impact recall | Impact precision |
|---|---|---|
| Rust | 0.88 | 1.00 |
| Python | 1.00 | 1.00 |
| TypeScript and JavaScript | 0.78 | 1.00 |
| Go | 1.00 | 1.00 |
| All | 0.89 | 1.00 |

What is missed is two calls away behind a receiver whose type the file does not
state. Past the first step such calls are counted in
`omitted.name_only_past_first_step`, not listed.

Word searches, 5 queries, such as `verify agent identity token principal`: 1.00
in every language. These are few and easy, so read it as a guard.

Contracts, 16 links and 2 calls without a route:

| Calls written in | Contract recall | Contract precision |
|---|---|---|
| Rust | 1.00 | 1.00 |
| Python | 1.00 | 1.00 |
| TypeScript and JavaScript | 0.86 | 0.86 |
| Go | 0.75 | 1.00 |
| All | 0.89 | 0.94 |

codebase-memory-mcp 0.13.0 on the same labels scores 0.76 recall and 0.98
precision with call edges only, and 0.84 and 0.95 with its usage and reference
edges added. The fixture was written for this tool, so read that as a check
that the floor is not too low rather than as a ranking.

This repository, 10 queries and 59 callers labelled by hand: 1.00 on all four
metrics. The slowest query took 0.12 s. Since the index stores rows by file
contents (task #3285), a debug build indexes 701 files and 293,303 calls in
35 s into 70 MB; the build before it took 51 s and 116 MB on the same files. The answers came to 4,340 tokens, the matching lines to 4,258 and
the matching files to 922,711: an answer costs about what a text search does,
and also names the calling function.

## Limits

- The labels cover calls that syntax can show. Calls through reflection,
  generated code or macros that build names are not in them.
- Scoped recall is lowest in TypeScript and JavaScript, where the type of a
  receiver often comes from a function's result. Those callers are still
  returned, as `syntactic`.
