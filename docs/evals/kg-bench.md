# Knowledge-graph bench

`ua kg bench` measures the knowledge layer against the floors in
[knowledge-graph.md, Evaluation](../knowledge-graph.md#evaluation). The
checked-in fixture is a CI gate (`crates/ua-tools/tests/kg_bench.rs`); a run
below a floor in `crates/ua-tools/bench/kg/floor.json` fails it.

`ua kg bench` arrives with the `ua kg` CLI (slice K10). Until then run the
`kg_bench` example:

```text
cargo run -p ua-tools --example kg_bench
cargo run -p ua-tools --example kg_bench -- --fixture my-fixture.json --out report.json
```

It prints the JSON report on stdout and a summary on stderr. It exits 0 when
every floor holds, 1 when one does not, and 2 on an error.

Every check calls the same tools agents call (`Registry::call`) on a
throwaway hub. Profiles, organization fences and visibility apply as they do
in production. The report carries no ids or timestamps, so two runs on the
same fixture print the same bytes; the CI test checks that.

## Fixture

`crates/ua-tools/bench/kg/fixture.json` (version 1):

- `actors`: `{label, org}`. `org` is `default` or another organization id.
  The harness creates the organization, and registers each actor outside the
  default organization as a live agent with an immutable id. Actors use the
  `developer` profile.
- `mentions`: resolved in order with `kg_entity_upsert`. Each has `id`,
  `actor`, `category`, `class`, `label`, optional `aliases`, `keys` and
  `visibility` (`org` or `private`), `truth` (the real-world thing it names)
  and optional `expect_candidates` (how many tier-2 candidates the upsert
  must report).

The loader refuses a fixture that names an unknown actor, repeats an id, or
gives one `truth` to mentions in two organizations. Unknown keys are refused
too, so a later slice adds its fields to the loader along with the data.

## Sections

| Section | Slice | Measures |
|---|---|---|
| `resolution` | K2 | Pairwise precision, recall and F1 over mentions; per-category accuracy; tiers used; `expect_candidates` checks |
| `leaks` | every slice | Failed fence checks; must be 0 |
| `temporal_qa` | K3 | `world_at` / `as_of` question accuracy |
| `extraction` | K4 | Structural extraction precision and recall |
| `multi_hop` | K6 | 2–3 hop recall@10 with a cited path |
| `latency` | K6 | `kg_search` p95 |

A section a later slice owns reports `{"status": "not_built", "slice": ...}`
until that slice adds it. To add one:

1. Add its fixture arrays (for example `facts` and `questions`) to `Fixture`
   and to `fixture.json`.
2. Add a `*_section` function to `crates/ua-tools/bench/kg/harness.rs`. Run it
   after resolution, so it can use the resolved entities.
3. Remove the section from `NOT_BUILT`.
4. Add its floor keys to `floor.json` and to `Floor`, and check them in
   `floor()`.

### Resolution

A pair of mentions counts as a true positive when both landed on the same
entity and share a `truth`. It is a false positive when they share an entity
but not a truth, and a false negative when they share a truth but not an
entity. A mention is correct for its category when it agrees with every
earlier mention. A scored mention is judged against scored mentions only, as
the pairwise score is.

Category `fuzzy` needs resolution tier 3 (K7: trigram and embedding
similarity). It is reported, and counted in `all`, but not scored against
the floor.

### Leaks

- Resolution never lands on an entity the caller cannot see, and never names
  one as a candidate.
- Every entity is unreadable to every actor outside its organization, and a
  private entity to everyone but its owner. The harness checks this through
  `kg_entity_get`, by node id and by external id. The read must fail with
  `not_found`; any other error is also a failure.
- A name given only in private mentions never shows on an entity that anyone
  but its owner can see. A name also given in an organization-visible
  mention of the same organization counts as public.

## First run (K2b)

| Metric | Value | Floor |
|---|---:|---:|
| Resolution precision (scored) | 0.9697 | 0.96 |
| Resolution recall (scored) | 1.0 | 1.0 |
| Resolution F1 (scored) | 0.9846 | 0.98 |
| Resolution F1 (all, with `fuzzy`) | 0.8767 | — |
| Leak checks | 92, 0 failures | 0 failures |

The one scored miss was category `visibility`. An actor owns a private
`Nightjar`, then upserts an organization-visible `Nightjar`. Tier 2 matched
the private entity, so the shared mention landed on a private entity.

## Visibility fix (K2b)

Tier 2 now matches only entities in the requested visibility partition (same
visibility, team and owner). That closes the `Nightjar` miss, and it closes a
leak the fixture then gained a case for: a private mention whose name matched
an organization entity added its private aliases to that entity, publishing
them to the whole organization (`m37`). Leak check 3 below catches it.

| Metric | Value | Floor |
|---|---:|---:|
| Resolution precision (scored) | 1.0 | 1.0 |
| Resolution recall (scored) | 1.0 | 1.0 |
| Resolution F1 (scored) | 1.0 | 1.0 |
| Resolution F1 (all, with `fuzzy`) | 0.8975 | — |
| Leak checks | 119, 0 failures | 0 failures |

With the partition filter removed, the same fixture scores F1 0.9143 and
fails leak check 3 on `m37`.

Floors only move up. Lowering one needs a ruling in `knowledge-graph.md`.
