# Knowledge-graph bench

`ua kg bench` measures the knowledge layer against the floors in
[knowledge-graph.md, Evaluation](../knowledge-graph.md#evaluation). The
checked-in fixture is a CI gate (`crates/ua-tools/tests/it/kg_bench.rs`); a run
below a floor in `crates/ua-tools/bench/kg/floor.json` fails it.

Run `ua kg bench` directly (or the `kg_bench` example):

```text
ua kg bench
ua kg bench --fixture my-fixture.json --out report.json
ua kg bench --latency-100k
cargo run -p ua-tools --example kg_bench
```

It prints the JSON report on stdout and a summary on stderr. It exits 0 when
every floor holds, 1 when one does not, and 2 on an error.

Every check calls the same tools agents call (`Registry::call`) on a
throwaway hub. Profiles, organization fences and visibility apply as they do
in production. The report carries no ids or timestamps, so all non-timing
sections print the same bytes across runs (the CI test asserts this after
normalizing only the live `latency` millisecond measurements). Passing
`--latency-100k` seeds a separate 5,000-entity / 100,000-fact synthetic hub
for the `latency` section against the same `p95 <= 150 ms` floor.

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
- `facts`: K6 multi-hop entity facts (`BenchFact`): `id`, `actor`,
  `subject` and `object` (truth keys), `predicate`, optional
  `world_from`/`world_to`. Asserted with `kg_fact_assert` after resolution
  for the `multi_hop` section; a triple already asserted live by
  `temporal_facts` is kept as-is.
- `temporal_facts`: K3 temporal-QA facts, asserted in order with
  `kg_fact_assert` after resolution, then reviewed by the harness's internal
  operator caller where `review` asks. Each has `id` (`t01`…), `actor` (a
  fixture actor or `operator`), `subject` and optional `object` (mention ids),
  `predicate`, `literal`, optional `world_from`/`world_to`, `confidence`,
  `sources` (`episode`, `extractor`, `extractor_version`, `confidence`),
  optional `review` (`accept` or `reject`), `expect_state`,
  `expect_invalidated` (temporal fact ids) and `expect_contradiction`
  (`proposed_contradicts_edge` or `proposed_fact`). The harness seeds two
  episodes (`ep-org` organization-visible and `ep-builder-1` private to that
  actor) and two published bench predicates:
  `primary_service` (`Project -> Service`, cardinality one, no auto-accept)
  and `linked_thing` (`Thing -> Thing`, cardinality one, auto-accept). The
  ontology tools do not expose `auto_accept` yet, so the harness seeds these
  rows the way `tests/it/kg_facts.rs` seeds predicates.
- `questions`: read with `kg_facts` as `reader` (a fixture actor or
  `operator`). `kind` is `world_at` (needs `at`) or `as_of` (gives `at` or
  `at_fact`, whose fixture fact id supplies its first assertion's
  `valid_from`). Optional filters are `subject`/`object` (mention ids),
  `predicate`, `literal` and `include_proposed`. `expect` is the exact list
  of temporal fact ids expected (in fixture order); `absent` lists fact ids
  that must not appear.
- `multi_hop_queries`: K6 multi-hop questions (`id`, `actor`, `query`,
  optional `classes`, `expected_truth`, `min_hops`) scored by the
  `multi_hop` section.
- `extraction_docs`: K4 structural-extraction documents (`id`, `actor`,
  `source` in `memory` or `vault`, `title`, optional vault-relative `path`,
  `content`, optional `visibility`, `expect_entities`, and `expect_facts`)
  ingested through `memory_save` / vault files and `kg_ingest` on a fresh
  throwaway hub and scored by the `extraction` section.

Besides the mention rules, the loader refuses duplicate fact or question ids,
unknown actors, subjects, objects, predicates, episodes or fact references,
a fact whose endpoints are in another organization than its actor, literal
facts without a literal or entity facts without an object, unknown review,
state or contradiction values, and a question whose `at`/`at_fact` shape does
not match its kind. Unknown keys are refused too, so a later slice adds its
fields to the loader along with the data.

## Sections

| Section | Slice | Measures |
|---|---|---|
| `resolution` | K2 | Pairwise precision, recall and F1 over mentions; per-category accuracy; tiers used; `expect_candidates` checks |
| `leaks` | every slice | Failed fence checks; must be 0 |
| `temporal_qa` | K3 | `world_at` / `as_of` question accuracy |
| `extraction` | K4 | Structural extraction precision and recall |
| `multi_hop` | K6 | 2–3 hop recall@10 with a cited path |
| `latency` | K6 | `kg_search` p95 |

All six sections above are live (`status: "ok"`). To add a new section:

1. Add its fixture arrays to `Fixture` and `fixture.json`.
2. Add a `*_section` function to `crates/ua-tools/bench/kg/harness.rs`.
3. Add its floor keys to `floor.json` and `Floor`, and check them in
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

### Temporal QA

The `temporal_qa` section first asserts every `fact` and applies any
`kg_fact_review`, checking the declared assertion state, invalidation and
contradiction route. It then runs each question through `kg_facts` and maps
returned row ids to fixture fact ids, so the report never contains ULIDs or
timestamps. The section reports `status` (`ok`), `total`, `correct`,
`accuracy` (rounded to four places), `by_kind` (`world_at` and `as_of`) and
`failed` question entries with expected and returned fixture keys.

The fixture covers entity and literal facts, world-time windows and
boundaries, bitemporal invalidation by a later `world_from` (the old row
closes its record time and a replacement carries its `world_to`), proposed
versus active facts and review acceptance/rejection, evidence sources
including an episode private to one actor, hidden endpoints (a private
entity) and hidden sources, contradictions (both a proposed `contradicts`
edge and a literal note), and cross-organization facts. The `world_at` and
`as_of` question sets expect exact fact keys both present and absent.

### Extraction

The `extraction` section runs `extraction_docs` on a dedicated throwaway hub
seeded with the fixture's organizations and actors (with a scratch vault
configured for `source = "vault"` documents). For each document, it saves the
source note (`memory_save` or vault file), runs `kg_ingest` once to ingest it
and a second time unchanged to verify hash-gate idempotency
(`episodes_processed == 0`, `episodes_skipped_unchanged >= 1`), and reads back
extracted entities and episode-cited structural facts through `kg_export`
(`format = "jsonld"`, `include_proposed = true`).

Entities are scored per visibility partition `(org, visibility, private_owner)`
so shared organization entities resolve across documents while every spurious
entity (including fenced or inline code decoys) counts as a false positive.
Facts are scored per ingested episode (`sources[].episode` matching the
episode's external id). Combined precision, recall and F1 are compared against
the `extraction` floor in `floor.json` (minimum gate 0.98 precision / 0.95
recall in [knowledge-graph.md](../knowledge-graph.md#evaluation), ratcheted to
1.0 / 1.0 on the checked-in fixture).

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
- A fact hidden by a private endpoint or by having only hidden sources is
  not returned by `kg_facts` to a reader who cannot see it. A conflicting
  assertion by that reader leaves the hidden fact's active row untouched and
  writes no contradicting edge naming it, touching its private endpoint or
  leaving a literal contradiction note that names it.
- Cross-organization facts are never visible in either direction.
- Ingested private and cross-organization episodes, their exclusive entities,
  and their episode-cited facts remain invisible (`not_found` on
  `graph_node_get`, absent from `kg_export`) to every unauthorized caller.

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
them to the whole organization (`m37`). Leak check 3 above catches it.

| Metric | Value | Floor |
|---|---:|---:|
| Resolution precision (scored) | 1.0 | 1.0 |
| Resolution recall (scored) | 1.0 | 1.0 |
| Resolution F1 (scored) | 1.0 | 1.0 |
| Resolution F1 (all, with `fuzzy`) | 0.8975 | — |
| Leak checks | 119, 0 failures | 0 failures |

With the partition filter removed, the same fixture scores F1 0.9143 and
fails leak check 3 on `m37`.

## First run (K3)

The fixture gains 23 `temporal_facts` and 60 questions (38 `world_at`, 22 `as_of`).

| Metric | Value | Floor |
|---|---:|---:|
| Temporal QA accuracy (`world_at` / `as_of`) | 1.0 / 1.0 | 1.0 |
| Leak checks (entity, fact and cross-organization) | 170, 0 failures | 0 failures |

The temporal-QA floor started at the `knowledge-graph.md` gate of 0.90 and
was ratcheted to the first measured accuracy, 1.0. Resolution precision,
recall and F1 remain 1.0.

Floors only move up. Lowering one needs a ruling in `knowledge-graph.md`.
