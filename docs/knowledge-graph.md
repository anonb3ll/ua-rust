# Knowledge graph

Status: **shipped (K0–K10) on `main`.** Scope: the knowledge layer of track C
(#2717), task #3142. This document started as the K0 design gate before code
landed, in the same way [graph.md](graph.md) was for the graph store, and
remains the ruling reference for the knowledge layer. A change to a shape it
fixes goes through a ruling here first.

Companions: [graph.md](graph.md) (the store this builds on),
[memory.md](memory.md) (§4 links and entities, §5 graph leg, §6 context pack),
[organization.md](organization.md) (tenancy, roles), and
[evidence-export.md](evidence-export.md) (provenance).

## Why

`ua-graph` is a good **operational** graph. It has canonical node identity,
closed and typed node and edge kinds, a tenant fence in the innermost
predicate, immutable provenance, `[valid_from, valid_to)` validity with
`as_of` reads, write-time cycle checks, and bounded `neighbors`, `k_hop`,
`shortest_path` and Personalized PageRank (`seed_expand`). Tasks, goals and
dependencies already live on it (C2a, C2b).

The original K0 audit against `dd75dae0` found an operational graph without
entities, facts, world time, an ontology, ingestion, graph retrieval,
communities, interchange, or quality floors. Checked against `main` at
`aa549d8b` (after K1–K10):

| A knowledge graph needs | ua today |
|---|---|
| Canonical entities (people, projects, services, concepts) with names and aliases | Shipped in K2a/K2b (`graph_nodes(kind='entity')`, `graph_node_aliases`, `kg_entity_upsert`, `kg_entity_get`, `kg_entity_merge`, `kg_entity_unmerge`). Memory's mention keys (`memory_entities`) are projected as `memory_entity` nodes with `refers_to` edges (K5) and pruned on edit/retire/maintenance (`#3166`). |
| Entity resolution (one thing, many names) | Shipped: deterministic key and exact-alias tiers 1–2 in K2a; tier 3 trigram FTS5 + embedding cosine scoring and tier 4 proposed `same_as` edges in K7 (`ua_graph::resolution`). |
| Facts: subject, predicate, object, with evidence and confidence | Shipped in K3 (`graph_edges(kind='fact')`, `kg_literals`, `graph_edge_sources`, `kg_fact_assert`, `kg_fact_review`, `kg_facts`). |
| World time (when a fact was true) apart from record time (when ua learned it) | Shipped in K3: independent `world_from`/`world_to` and `valid_from`/`valid_to` axes, bitemporal invalidation, and `world_at`/`as_of` filters on reads. |
| An ontology: classes, predicates, domain and range, cardinality | Shipped in K1 (`kg_classes`, `kg_predicates`, built-in core pack, `kg_ontology_get`, `kg_ontology_propose`, `kg_ontology_publish`). |
| Ingestion: text in, entities and facts out | Shipped in K4 (`kg_ingest` structural extractor, `episode` nodes, hash gate, `#3119` fail-safe, vault `links_to` indexing and disk-outside-tx sync `#3167`) and K7 (optional `kg_model_extract` behind hub + org gates). |
| Graph retrieval in recall | Shipped: memory §5 graph leg over `memory_entities`/`memory_links` + `refers_to` (K5), plus `kg_search`, `kg_path`, `kg_entity_timeline`, and the `context_pack` facts section (K6). |
| Global questions ("what are the main themes across this org?") | Shipped in K8 (`ua_graph::communities` deterministic seeded Leiden communities, summaries, and `kg_search mode="global"`). |
| Interchange | Shipped in K9 (`kg_export` / `kg_import` for JSON-LD with PROV-O, JSONL, Apache Ossie 0.1.1, and Turtle export) and `#3157` (OKF v0.3 Markdown + YAML bundles). |
| A quality bar | Shipped in `ua kg bench` (`crates/ua-tools/bench/kg/`): deterministic fixture and 100k latency mode covering resolution, extraction, leaks, temporal QA, multi-hop QA, and latency (all six sections live). |

Peers have parts of this. Temporal knowledge-graph memory (Zep / Graphiti)
separates world time from record time and invalidates facts instead of
deleting them. GraphRAG and LightRAG cluster entities into communities and
summarise them for global questions. Unity Ontology has a typed concept
vocabulary, a draft-then-publish gate and per-link read filtering. All of them
are single-tenant, and none has approvals, a hash-chained ledger, or
visibility enforced before ranking. ua already has those. The aim of this
design is to add the knowledge layer without giving any of them up.

## The bar

"Premiere" is defined by the acceptance tests, not by adjectives. The
knowledge layer is done when all of these hold:

1. **Cited answers.** Every fact returned carries its evidence (source
   episode, span, extractor, confidence) and both time axes. A multi-hop
   answer also returns the path that connects it.
2. **Bitemporal.** `world_at` ("true when?") and `as_of` ("known when?") are
   independent query parameters on every read, and both are reproducible.
3. **Nothing is silently lost.** Merges, invalidations and retractions close
   rows or add edges; they never delete. Every change appends a ledger event in
   the same transaction.
4. **The fence holds.** Organization, visibility and per-link filtering
   (#3120) apply to entities, facts, evidence and community summaries alike,
   before any cap, degree count or score.
5. **Measured quality.** `ua kg bench` meets the floors in
   [Evaluation](#evaluation) for extraction, resolution, multi-hop and temporal
   QA, and latency. Each slice that touches quality gates on it.
6. **Portable.** Export, then import into an empty organization, gives the same
   entities and facts and no duplicates; drops are reported with reasons.

## Layering

```
          ┌──────────────── knowledge layer (this document) ───────────────┐
          │ ontology registry · entities + aliases · facts · episodes       │
          │ resolution · extraction · communities · kg_search · interchange │
          └─────────────────────────────┬───────────────────────────────────┘
                                        │ GraphRepo (one store, graph.v4)
          ┌─────────────────────────────┴───────────────────────────────────┐
          │ operational graph (graph.md): task, goal, agent, run, memory_note│
          │ vault_note, … closed kinds, domain-owned writers                 │
          └──────────────────────────────────────────────────────────────────┘
```

- **One store.** The knowledge layer adds kinds, columns and side tables to
  `graph_nodes` and `graph_edges`. It does not add a second edge store, for the
  same reason as graph.md ruling 1.
- **Operational kinds stay closed and domain-owned.** The knowledge layer never
  writes `depends_on`, `serves_goal` or any other operational edge. An
  operational node may be the subject or object of a fact ("task 412 is about
  the billing service"), so the two layers join in one traversal.
- **The ontology is open but governed.** New classes and predicates are rows in
  a registry, versioned and published through a gate, not `CHECK` list
  changes. Only the few structural kinds below are closed.

## Ontology registry

Absorbs #3121 (4a). Two tables, organization-scoped, versioned:

- `kg_classes(org_id, id, name, parent_id, description, state, version, …)`.
  Single inheritance, depth at most 8, acyclic.
- `kg_predicates(org_id, id, name, inverse_name, domain_class_id,
  range_class_id | range_datatype, cardinality, temporal, symmetric,
  lifecycle, auto_accept, state, version, …)`.
  - `cardinality`: `one` (functional: at most one live object per subject at a
    given world time) or `many`.
  - `temporal`: whether world time is meaningful (for example `works_on`) or
    not (`born_in`).
  - `lifecycle`: `topical` or `lineage`, with the same meaning as graph.md.
  - `range_datatype` (string, integer, decimal, boolean, date, url, json)
    makes the predicate literal-valued instead of entity-valued.
  - `auto_accept`: whether a model-extracted fact for this predicate may
    become `active` above the confidence threshold without review (default
    false).
- `state` is `draft` or `published`. Agents may write drafts. Publishing needs
  the organization's operator role (or the org owner) and appends
  `agent.kg.ontology_published`. Only published classes and predicates are
  accepted on fact writes; a write naming a draft or unknown predicate is
  refused (`unknown_predicate`), so typos cannot split traversals.
- **Core pack.** Every organization has the same published core, served by
  `ua-graph` rather than stored, so it needs no per-organization seeding and
  cannot drift. Classes form one tree under `Thing`: `Actor` (`Person`,
  `Agent`, `Team`, `Organization`), `Work` (`Project`, `Task`, `Goal`,
  `Plan`, `Run`, `Deliverable`), `Artifact` (`Document`, `Repository`,
  `MemoryNote`, `VaultNote`, `Skill`), and `Service`, `Tool`, `Concept`,
  `Decision`, `Event`, `Place`. The operational kinds appear as classes so
  they can be a fact's domain or range. Predicates: `works_on`, `owns`,
  `part_of`, `depends_on_service`, `located_in`, `decided`, `about`, `uses`,
  `reports_to`, and the literal-valued `homepage` and `started_on`. Core ids
  are `core:<name>`; an organization's own names may not reuse a core name.
  Aliases and `same_as` are not predicates; they are the alias table and the
  merge edge.
- Changes are additive. Retiring a predicate stops new writes; existing facts
  stay readable. Renames keep the id.

## Entities and resolution

### Identity

A new node kind `entity`. `external_id` is `<class_name>:<ULID>`, assigned at
creation and never derived from a name, so renames do not move the node. The
class is also stored in an indexed `class_id` column (not in `meta_json`),
because class filters are on the hot path.

Names live in a side table, not in the node:

```
graph_node_aliases(org_id, node_id, alias, alias_norm, kind, lang,
                   source_kind, source_ref, asserted_by, created_at, retired_at)
```

`kind` is `label` (the preferred name, one live per node), `alias`, or `key`.
A `key` is an exact external identifier (a repository URL, an e-mail domain, a
package name, an agent id), unique among live keys in the organization.
`alias_norm` is NFKC, case-folded and whitespace-collapsed, and is the
match key. FTS5 (trigram) indexes `alias` for fuzzy candidates.

Memory's mention keys stay where they are: `memory_entities` rows
(`memory.links.v1`, written by memory save since #3113 and backfilled by
#3124) remain authoritative for which note mentions what. The knowledge layer
projects each distinct live `(kind, value)` key as a `memory_entity` node and
links it to its resolved entity with a `refers_to` edge. A key that is not
resolved yet still works for the memory graph leg, which reads
`memory_entities` and `memory_links` directly, so §5 does not wait for
resolution.

### Resolution

Resolution runs on every entity write from extraction or import, in tiers, and
stops at the first tier that decides:

1. **Key match.** Same live `key` in the organization: same entity. Automatic.
2. **Exact normalised alias within one class.** Automatic when exactly one live
   entity matches; when several do, step 4.
3. **Candidates.** Trigram FTS over aliases plus cosine similarity of the
   entity's description embedding (reusing the `ua-memory` embedder), top 10,
   then a deterministic scorer (alias similarity, class compatibility, shared
   neighbours, shared source episodes).
4. **Decision.** At or above `merge_auto` (default 0.97, and only for tiers 1
   and 2 unless the organization lowers it), merge. Between `merge_review`
   (default 0.80) and `merge_auto`, create the new entity and a `same_as` edge
   in `state = 'proposed'` for the review queue. Below, create a new entity.

**Merging never deletes.** A merge asserts an active `same_as` edge from the
merged node to the survivor and sets `merged_into` on the merged node. Reads
follow `merged_into` (one hop; chains are collapsed on merge), so the old
external id still resolves. Its names and facts are re-pointed by new rows,
with the old rows closed: each live name is retired and copied to the
survivor (its label becomes an alias there; a name the survivor already
carries is not copied), and each live fact is closed and re-written on the
survivor with its live sources copied. A fact between the two entities, or
one the survivor already carries, is closed without a successor. **Unmerge**
closes the `same_as` edge, clears `merged_into` and writes the merged
entity's names and facts back on it, all in one transaction, with
`agent.kg.entity_unmerged`. Names, facts and sources are never reopened, so
the restored rows are new rows; `kg_merge_moves` records what each merge
moved, so an unmerge restores exactly that. A moved fact closed after the
merge (invalidated, rejected) stays closed history, and facts asserted on the
survivor after the merge stay on the survivor.

In K2a, `kg_entity_upsert` runs tiers 1 and 2 and `kg_entity_get` reads an
entity. Two rules settled there: keys are only given to organization-visible
entities (so a key match never reveals a private or team entity), and when
the caller gives keys and none matches, an entity that carries keys of its
own is not a tier-2 match. Tier 2 matches the exact class and the requested
visibility partition only (same visibility, team and owner): an
organization-visible mention never lands on a private or team namesake, and
a private or team mention never adds its names to a wider entity, which
would publish them (K2b). When several entities match, the new entity is
created and the matches are returned as `candidates` until tiers 3 and 4
land (K7).

Who may merge: the resolver (automatic tiers), or an agent or person with
write access to every fact being moved. A merge whose facts the caller cannot
all see is refused (`merge_scope_denied`), so a merge cannot be used to probe
hidden facts.

Shipped in K2b (`kg.v4.merges`, tools `kg_entity_merge`, `kg_entity_unmerge`):
both need reviewer authority (operator, or an organization owner/admin, as
`kg_fact_review`); the two entities must be visible, live, unmerged, of
related classes and in the same visibility partition (visibility, team,
owner), so a merge never publishes a private entity's names or facts
(`merge_visibility_mismatch`); at most 1000 live facts and 1000 live names
move in one merge (`merge_too_large`). An entity whose survivor has itself
been merged since is unmerged after that survivor (`survivor_merged`).
Cardinality-one conflict routing is not run on the facts a merge brings
together; reviewing those conflicts is part of K7.

## Facts

### Shape

A fact is an edge of kind `fact` with a predicate:

- `predicate_id` (column, indexed): a published `kg_predicates` row whose
  domain and range classes match the endpoints, or the write is refused
  (`invalid_endpoint_class`). A draft or unknown predicate is refused
  `unknown_predicate`.
- `world_from`, `world_to` (columns, nullable): when the fact holds in the
  world. `NULL` `world_from` means "unknown start"; `NULL` `world_to` means
  "still true as far as we know". Both are validated RFC 3339 and normalized
  to the storage form; `world_to >= world_from`.
- `valid_from`, `valid_to`: unchanged from graph.md, and from now on named
  **record time** in the docs: when ua believed the fact.
- `confidence` (column, 0..1): the aggregated confidence of its sources.
- `state`: `active` or `proposed` (graph.md allows `proposed` only for
  `contradicts`; graph.v4 extends that to `fact` and `same_as`).

Literal-valued facts (a service's port, a project's start date) go in
`kg_literals(org_id, id, node_id, predicate_id, value_json, world_from,
world_to, valid_from, valid_to, confidence, state, provenance…, meta_json)`
with the same rules, since an edge needs a node at both ends. `node_id` must
name an `entity` node (K0 ruling 4); a literal on any other node kind is
refused `invalid_endpoint_class`. `value_json` must match the predicate's
`range_datatype` (`string`, `integer`, `decimal`, `boolean`, `date`, `url`,
`json`); a value of another type is refused `invalid_endpoint_class`.

Reifying every fact as a node was considered and rejected: it doubles the
hops of every traversal and breaks PPR's edge-weight semantics. Evidence,
which is the reason to reify, goes in a side table instead.

Shipped in K3 (`kg.v3.facts`, tools `kg_fact_assert`, `kg_fact_review`,
`kg_facts`):

- **Writes and state.** `kg_fact_assert` resolves subject and object through
  `kg_entity_get`'s visibility rule inside the write transaction, validates
  the published predicate's domain and range (subclasses allowed), and
  refuses a live duplicate `(subject, predicate, object)` or
  `(subject, predicate, value)` with `duplicate_fact` (the refusal names the
  existing fact id only when that fact is visible to the caller). A verified
  human operator (or an organization owner/admin person session) writes an
  `active` fact. Any other caller writes a `proposed` fact, except that a
  predicate with `auto_accept = true` activates a **non-model** assertion
  directly; a model-extracted assertion (`extractor = "model"`) stays
  `proposed` (K7's ingestion accept threshold is a separate K7 rule; K3's
  direct `kg_fact_assert` never auto-accepts a model-extracted assertion).
  `kg_fact_review` accepts or rejects a proposed fact and needs
  reviewer authority (operator, or an organization owner/admin person
  session); a reviewer cannot review a fact they asserted
  (`self_review_forbidden`), and a fact hidden from the reviewer reads as
  `not_found`. Conflict routing for `cardinality = one` predicates considers
  only facts the caller can see (the `kg_facts` visibility rule: endpoints
  visible, and a fact with sources has at least one visible source); hidden
  facts are neither invalidated nor named in a `contradicts` edge, and the
  duplicate refusal above drops a hidden fact's id.
- **Acceptance and rejection.** Acceptance closes the proposed row's record
  time and writes an active successor row with the same content, confidence
  and copied live source rows (`accepted_from` names the closed row);
  `graph_edges` rows are closed, never state-flipped. Rejection closes the
  proposed row and records `agent.kg.fact_invalidated` with a review note on
  the event.
- **Reads.** `kg_facts` filters by subject, predicate, object, literal value,
  `as_of` (record time: `valid_from <= as_of < valid_to`, or live rows when
  omitted) and `world_at` (world time: `(world_from IS NULL OR world_from <=
  world_at) AND (world_to IS NULL OR world_to > world_at)`), with
  `include_proposed` and a bounded `limit` (default 100, max 200). Endpoint
  visibility and evidence visibility are applied before returning rows (see
  Governance and security).

### Evidence

```
graph_edge_sources(org_id, edge_id | literal_id, episode_id, span_json,
                   extractor, extractor_version, confidence, closed_at,
                   created_at)
```

A fact may have many sources; a source names exactly one of `edge_id` and
`literal_id`, and `(fact, episode_id, extractor)` is unique among live rows.
`episode_id` is validated as 1–128 bytes with no control characters; it gains
its node foreign key in K4 when episode nodes are written. Rows are never
deleted or edited; a source row is closed (`closed_at`) when its episode is
replaced, and `ua_graph::facts::close_episode_sources` closes the affected
facts whose last live source closed, unless a person asserted the fact
directly. A fact's `confidence` is `1 - Π(1 - c_i)` over its live sources,
capped at 0.99 when any source's extractor is `model`. A direct assertion with
no sources carries the caller's confidence (default 1.0).

### Time and contradiction

When a new fact is written for a `cardinality = one` predicate, and a live
active fact for the same subject and predicate has a different object and an
overlapping world interval:

- If the new fact is `active` and its `world_from` is later than the old
  fact's (a `NULL` old start counts as earlier), the old fact is
  **invalidated**: its record time closes (`valid_to = now`) and a new row
  with `world_to = new.world_from` and `valid_from = now` replaces it, with
  its live source rows copied. The event is `agent.kg.fact_invalidated`
  (reason `superseded_later_world_time`). History stays readable with
  `as_of`.
- Otherwise (same start, older start, or the new fact is only `proposed`),
  both stay and a contradiction is routed to review:
  - **Entity-valued facts:** fact rows are not nodes, so a proposed
    `contradicts` edge is written from the new object entity to the old
    object entity (`state = 'proposed'`, `meta_json.contradicts_facts`
    carrying both fact ids, plus `predicate_id` and `subject_id`). Unless an
    identical live proposed edge already exists, one edge is written per
    conflicting old fact.
  - **Literal-valued facts:** there is no object node; the new row carries
    `meta_json.contradicts_facts` listing the old literal ids, and a proposed
    new fact is surfaced by the proposed-fact review queue (K7).

For `cardinality = many`, nothing is invalidated automatically; overlapping
facts stay active. A proposed fact never invalidates an active fact.

## Episodes and ingestion

### Episodes

A new node kind `episode`: one unit of source content, keyed
`<source_kind>:<source_id>:<content_hash>`. Sources are memory notes, vault
notes, task and pull-request comments, run summaries, and imported documents.
An `episode` stores no text; it points at its source (`derived_from` edge to
the `memory_note`, `vault_note`, `task` or `run` node, or an import reference).
Visibility is the source's, read through the same choke point graph.md uses for
`memory_note`.

### Pipeline

`kg_ingest` (tool and scheduled job) runs per source:

1. **Hash gate.** Unchanged content is a no-op. Changed content creates a new
   episode, and the old episode's sources close after the new extraction
   commits.
2. **Structural extractor** (deterministic, always on): `[[wikilinks]]` and
   front-matter keys mapped through the ontology, task and pull-request
   references, repository and branch names, agent ids, people from the
   organization's membership, URLs and domains. Confidence 1.0 for keys,
   0.9 for aliases.
3. **Model extractor** (optional, off by default). One trait,
   `Extractor`, with an OpenAI-compatible-endpoint implementation. The prompt
   carries the published ontology; the output is JSON validated against it.
   Source text is fenced as untrusted, and extracted text is data, never
   instructions. A fact from it is `proposed` unless its predicate has
   `auto_accept` and its confidence is at least `accept_threshold`
   (default 0.85). It is switched on in two places, both required, following
   the `allow_remote_embedder` precedent:
   - **Hub configuration** (`config.toml`, for a self-hosted hub) names the
     endpoint and model. No section, no extractor:

     ```toml
     [kg.extract]
     backend = "off"                 # off | openai_compat
     # openai_compat_url = "https://llm.example.com/v1"
     # openai_compat_model = "example-model"
     # key from UA_KG_EXTRACT_API_KEY only, never from the file
     # accept_threshold = 0.85        # hub default; an organization may raise it
     # max_episodes_per_hour = 200    # per organization
     ```

   - **Organization settings** (columns on `orgs`, changed only through
     `org_settings_update` with an `agent.org.settings` event):
     `kg_model_extraction` (default off; `org_owner`, the same authority as
     `allow_remote_embedder`) and `kg_accept_threshold` (default: the hub's;
     `org_admin`; may only raise it). An organization with the setting on and
     a hub with no endpoint reports the extractor as `unconfigured` in
     `system_doctor` and ingests with the structural extractor alone.

   Shipped in K7 slice 1 (`organization.v2.kg_extraction`, tools
   `kg_model_extract` and `kg_review_queue`, `[kg.extract]` / `[kg.resolution]`):
   - `ua_graph::model_extract::Extractor` trait and `OpenAiCompatExtractor`
     over `ua-ingress` (`KG_EXTRACTOR_LOCAL` / `KG_EXTRACTOR_REMOTE`, 2 MiB
     response cap, zero redirects, `UA_KG_EXTRACT_API_KEY` only, refusing
     cleartext `http://` with a bearer key to non-loopback hosts).
   - Fresh CSPRNG-nonce untrusted-source fencing with marker scrubbing,
     strict validation against the organization's published ontology,
     per-episode caps (64 entities, 128 facts, 32 aliases per entity, 16 KiB
     cumulative `span_json`), confidence capped at `0.99`, and per-org hourly
     budget (`max_episodes_per_hour`).
   - Resolution tier 3 (`ua_graph::resolution`): trigram FTS5 over
     `graph_node_aliases_fts` joined strictly on `retired_at IS NULL`,
     visibility-partition isolation, deterministic multi-signal scoring
     (alias similarity, class compatibility, shared visible neighbours and
     episodes, optional embedding cosine), and tier 4 proposed `same_as`
     edges in `[merge_review, merge_auto)` (capped below the default `0.97`
     auto-merge threshold).
   - `kg_review_queue` (read-only): surfaces proposed facts, proposed
     `same_as` merges, and proposed `contradicts` edges with endpoint and
     source-episode visibility enforced in SQL before `LIMIT`.

   Shipped in K7 slice 2 (`#3181`):
   - `kg_ingest` (both the MCP tool and scheduled job) wires
     `OpenAiCompatExtractor` into step 3 so newly ingested or changed episodes
     automatically run model extraction over server-loaded source content when
     both hub `[kg.extract]` and organization `kg_model_extraction` are enabled
     (staying structural-only when `disabled` or `unconfigured`, and keeping
     structural commits if the model endpoint hits quota or errors).
   - **Independent model ingest log:** each completed step-3 model run records
     its own `kg_ingest_log` row (`extractor = "model"`,
     `extractor_version = <model>`) atomically with its committed entities and
     facts, so episodes that hit quota, saw an endpoint error, or were
     structurally ingested before `kg_model_extraction` was enabled are retried
     on subsequent passes even when the structural hash is unchanged, while
     unchanged episodes with a completed model run make zero outbound calls.
   - **Visibility scope of outbound payloads:** calling `kg_ingest` with both
     gates on sends the caller's own ingested `private` and `team` notes (as
     well as `org` notes) to the configured model endpoint while keeping
     extracted entities confined to the episode's visibility partition. The
     scheduled `kg_ingest` job ingests and sends `org`-visible notes only, and
     checks its cancellation token between episodes.
   - **Hourly limiter semantics:** `kg.extract.max_episodes_per_hour` is
     enforced by an in-process per-organization sliding window (resets on hub
     restart) and is charged on every outbound extractor call, including
     `kg_model_extract` with `dry_run = true`.
4. **Resolution** for every extracted entity, then fact writes, then source
   rows, all in one write transaction per episode with one
   `agent.kg.episode_ingested` event that lists counts. When structural
   extraction emits a fact whose object entity is not yet resolved and its
   extracted class does not fit the predicate's `range_class`, ingestion
   creates or resolves the object under the predicate's `range_class` instead
   of skipping the fact.
5. **Fail-safe** (#3119). Replacing a source that would close more than 10 of
   its facts and more than 75% of them is refused unless forced, and a forced
   run is ledgered.

Caps per episode: 64 entities, 128 facts, 32 aliases per entity, 16 KiB of
`span_json`. A cap hit truncates and reports; it never fails silently.

## Retrieval

### `kg_search`

One tool for agents, with these legs:

| Leg | Over | Notes |
|---|---|---|
| Lexical | FTS5 over aliases and a rendered fact sentence (`subject predicate object`) | Same scoring as memory's lexical leg |
| Semantic | Entity description and fact sentence embeddings | Reuses the `ua-memory` embedder and chunk store pattern |
| Graph | `seed_expand` PPR from the entities the first two legs matched | Hub cutoff, eligibility before caps (graph.md) |
| Community | Summaries of the communities the seeds belong to | Only for `mode = "global"` |

Fusion is reciprocal-rank fusion, as in memory. Parameters: `query`,
`classes?`, `predicates?`, `world_at?`, `as_of?`, `mode` (`local` | `global`),
`max_results`, `explain`. With `explain = true`, each result carries the
shortest path from a seed and the evidence rows that support every hop.
Evidence snippets are returned inside the same untrusted fence the context pack
uses.

Other read tools: `kg_entity_get` (entity class, class ancestry, label,
aliases, and keys, plus `resolved_from` when following a merge redirect; facts
and neighbours are read through `kg_facts`, `kg_entity_timeline`, and
`graph_neighbors`, and combined on the Control Center `/ui/app/kg/entities/{id}`
page), `kg_entity_timeline` (facts ordered by world time), `kg_facts` (filter
by subject, predicate, object, time), `kg_path` (explainable path between two
entities).

Shipped in K6 (`ua_graph::retrieval`, tools `kg_search`, `kg_path`,
`kg_entity_timeline`, plus `context_pack` facts section):

- **`kg_search`** (`.read_only()`): lexical leg (trigram FTS5 over live
  `retired_at IS NULL` aliases + exact normalized alias/key lookup + scoped
  BM25 over rendered visible fact sentences without cross-org `bm25()` stats),
  optional semantic leg reusing `ua-memory`'s `embedder_for_org`, and bounded
  3-hop ego Personalized PageRank over visible `fact` edges (honoring
  `world_at`, `as_of`, `include_proposed`, `predicates`, hub cutoff, and
  live-source evidence visibility before caps), fused with Reciprocal Rank
  Fusion. Caps: 200 candidates per leg, 50 results. `mode = "global"` reports
  `community_leg` status (see "Communities", K8). With `explain = true`, returns the
  shortest visible path from a matched seed plus visible evidence per hop
  inside a fresh 128-bit OS-CSPRNG untrusted fence (`<<<UA_KG_EVIDENCE:...>>>`)
  with case-insensitive marker scrubbing.
- **`kg_path`** (`.read_only()`): bounded bidirectional BFS (1–6 hops) over
  visible `fact` edges returning an explainable shortest path with fenced
  evidence per hop; hidden endpoints return `not_found`, and hidden bridges or
  private-only episodes are never traversed.
- **`kg_entity_timeline`** (`.read_only()`): visible outgoing, incoming, and
  literal facts touching an entity ordered chronologically by world time
  (`world_from`, `world_to`, `valid_from`).
- **`context_pack` facts section**: attaches up to 15 visible active KG facts
  matching task/branch/project/query anchors (skipped under narrowed
  `SessionGrant`), rendered inside the pack's 128-bit untrusted fence in
  `format = "hook"` with raw unfenced `kg_facts` stripped.

### Memory and context pack

- **Memory §5 graph leg** (shipped in K5, `#3147`, with mention pruning on
  edit/retire/maintenance in `#3166`) reads the live §4 tables
  (`memory_entities`, `memory_links`) with memory.md's caps and, once a key is
  resolved, follows `refers_to` into the entity layer. It joins fusion at a
  lower weight than the content legs, as memory.md specifies. The
  `"status": "disabled"` report is gone.
- **Context pack** (memory §6, entity section from #3113; facts section
  shipped in K6) adds the top facts about the entities in play, with evidence
  and world time, inside the pack's fence.
- `vault_query` (shipped in K4 Slice 1, `#3146`; updated in `#3167`) reads its
  links from the indexed `vault_note` / `links_to` rows the vault sync
  mirrored (graph.md C2), never from edges a caller asserted, and from the
  notes on disk when the index does not match them.

## Communities

For global questions. A scheduled job runs Leiden community detection over
active, org-visible entity-to-entity facts (weights from confidence), and
writes `community` nodes with `member_of` edges and a summary.

- **Visibility.** Communities are computed only over facts readable by the
  whole organization. Team and private facts never shape an organization-wide
  community or its summary. Per-team communities are a later option, not a
  default.
- **Summaries.** Deterministic by default (top entities by PageRank, top
  predicates, date range). A model summary is optional, labelled as generated,
  and carries the ids of the facts it was given, so it can be checked.
- **Versioned.** Each run closes the previous run's `member_of` edges and
  writes new ones, so `as_of` shows the communities of the time.

Shipped in K8 (`#3150`): `ua_graph::communities` runs a deterministic seeded
Leiden partition (`leiden_partition`) over org-visible, org-sourced active
entity-to-entity facts weighted by confidence, capped at 20,000 facts and
2,000 entities per org (`facts_truncated` / `entities_truncated` reported).
Each rebuild writes org-visible `community` nodes with
`community:<run_id>:<n>` external ids, `member_of` edges (`entity -> community`),
and a `meta_json` summary (`kind = "community_summary"`, `generated = false`,
`summary`, `top_entities`, `top_predicates`, `date_range`, `fact_ids`,
`run_id`, `run_fingerprint`). An unchanged graph produces the same
fingerprint and is a no-op (no writes, no event). The scheduled job runs when
`kg_communities_interval_s > 0` (default `0`), emits one
`agent.kg.communities_rebuilt` event per rebuild, and `kg_search`
`mode = "global"` adds the community leg (`legs.community_leg`:
`applied` | `no_communities` | `no_matching_seeds`; `skipped_local` in local
mode and `skipped_as_of` for historical `as_of` reads), returns each seed community's summary fenced as untrusted data, and
fuses its members into RRF. Summaries reflect the most recent rebuild: with
`kg_communities_interval_s = 0` they stay as of that run until the job runs
again.

## Governance and security

Everything in graph.md's security model applies. In addition:

- **Writes.** Agents may write entities, aliases and proposed facts. Accepting
  a proposed fact, publishing ontology, merging below `merge_auto` and forced
  re-ingest need a reviewer: the operator role, or a seat the organization's
  team spec gives `kg_curate`. A reviewer cannot accept a fact they asserted.
- **Per-link filtering** (#3120) applies to facts: a fact whose other endpoint
  or whose every source the reader cannot see is hidden, and the entity stays.
- **Evidence follows its source.** A reader sees a source row only when they
  can read its episode's source. A fact whose sources are all hidden is hidden
  from that reader, even if its endpoints are visible.
- **Ledger events:** `agent.kg.ontology_proposed`,
  `agent.kg.ontology_published`, `agent.kg.entity_created`,
  `agent.kg.entity_named`, `agent.kg.entity_merged`,
  `agent.kg.entity_unmerged`, `agent.kg.fact_asserted`,
  `agent.kg.fact_accepted`, `agent.kg.fact_invalidated`,
  `agent.kg.episode_ingested`, `agent.kg.communities_rebuilt`,
  `agent.kg.imported`. Outside the default organization they carry ids and
  counts only, never labels or text (graph.md rule).
- **Bounds.** All reads use graph.md's caps. `kg_search` adds at most 200
  candidates per leg and 50 results. Ingest is limited per call (16 episodes)
  and per organization per hour (configurable).
- **Prompt injection.** Ingested text, aliases and summaries are data. They
  are returned fenced and are never interpolated into an instruction position
  of any prompt the hub builds, including the model extractor's.

## Interchange

Absorbs #3121 (4b), with the ordering that task settled:

1. **Export** an organization's (or a class's) published ontology, entities,
   aliases, facts and evidence references as JSON-LD, using PROV-O terms for
   provenance and both time axes. Vocabulary also exports as Apache Ossie
   YAML/JSON behind a versioned adapter.
2. **Import** JSON-LD, and a plain JSONL shape (`entity`, `alias`, `fact`
   records) for moving from other knowledge bases. Dry-run first; the report
   lists created, merged (through resolution), and dropped records with
   reasons. Imported rows carry `source_kind = 'import'` and may set historical
   `valid_from` (graph.md rule).
3. Turtle stays a specialist edge, export only, if someone needs it.
4. **OKF v0.3 bundles (`okf`)** — the human-readable Markdown + YAML twin of
   JSON-LD behind versioned adapter `okf/0.3` (`ua_graph::okf`, task #3157).
   `kg_export format=okf` emits one concept file per visible entity, visible
   memory note, and visible indexed Wiki page (`type`, `resource`, `status`,
   `generated`, `verified`, `stale_after`, `superseded_by`, `sources[]` with
   `[^src-N]` footnotes, bundle-relative links in `## Relationships`, and
   `x-ua-edges` / `x-ua-facts` extension keys), plus per-directory `index.md`
   (root carries `okf_version: "0.3"` and `x-ua-ontology`, reserving the
   `index.md` leaf so concepts titled `Index` suffix `-2` instead of colliding)
   and newest-first `log.md`. Obsidian `[[wikilinks]]` are rewritten to
   bundle-relative Markdown links on export only; vault files on disk are never
   modified. Exports are bounded by `max_entities` (default 1,000 / max 5,000),
   `max_facts` (default 2,000 / max 10,000), `max_notes` (default/max 199),
   `max_wiki_pages` (default/max 200), `max_log_entries` (default/max 200), and
   100 outgoing non-fact edges per node; whenever any bound is reached,
   `ExportResult.truncated`, `document.truncated`, `document.truncation`, and
   root `index.md` `x-ua-truncated` report the exact truncated section(s)
   (including `as_of_note_window` if historical `as_of` hits the live note
   listing cap). The `wiki/` section reads vault file bodies only when the
   caller's profile allows `vault_read`; otherwise it is omitted and
   `wiki_vault_read_denied` is reported in `x-ua-truncated`. `log.md` checks
   every referenced node/entity/fact against the caller's visibility and fails
   closed (dropping non-org-level events with no checkable id). Within those
   bounds, `kg_export` → `kg_import` → `kg_export` round-trips ontology,
   entities, aliases, keys, and facts losslessly.
   `kg_import format=okf` shares K9's savepoint dry-run, tier 1–2 resolution,
   `source_kind = 'import'`, and `agent.kg.imported` ledger machinery, skipping
   reserved/non-typed Markdown files and tolerating unknown types, unknown
   extension keys, and broken links per OKF §11. Org and per-link (#3120)
   visibility fences apply on every exported node, fact, note, and edge.

The round trip is a test: export, import into an empty organization, export
again, and compare.

Shipped in K9 (`ua_graph::interchange`, tools `kg_export`, `kg_import`):

- **`kg_export`** (`.read_only()`): exports published ontology, visible
  entities, live aliases/keys, visible facts (both time axes) and visible
  evidence refs in `jsonld` (PROV-O context, `ua.kg.jsonld.v1`), `ossie_json`
  or `ossie_yaml` (versioned adapter `ossie/0.1.1` targeting Apache Ossie core
  `0.1.1`), or `turtle` (export-only). Supports optional `class` subtree
  scoping, `as_of`, `world_at`, `include_proposed`, and bounded caps.
- **`kg_import`**: imports `jsonld` and `jsonl` (`class`, `predicate`,
  `entity`, `alias`, `fact`) bounded by 2 MiB / 2,000 records and at most 2,000
  attempted new episode inserts per call (counting attempts even when a fact
  merges as a duplicate or rolls back; excess facts drop with
  `import_episode_limit_exceeded`). Defaults to
  `dry_run = true` (simulated via rolled-back transaction savepoint, preserving
  inner errors), resolves entities via K2a tiers 1–2, stamps
  `source_kind = 'import'`, permits historical `valid_from <= now`, drops
  closed/invalidated facts carrying a non-null `validTo`
  (`closed_fact_not_importable`) so re-importing an `as_of` export never revives
  closed facts as live, treats live duplicates as `merged` (zero duplicates on
  re-import), keeps custom ontology definitions as drafts unless an operator
  passes `publish_ontology = true`, and emits one `agent.kg.imported` ledger
  event (`ORG-EVENT-DEFAULT`). **Curator promotion note:** re-importing facts
  exported with `include_proposed = true` under reviewer/curator authority
  (operator or organization owner/admin) runs `assert_fact` with `curator = true`
  and writes those facts as `active`, promoting proposed facts to active; omit
  `include_proposed` on export or import under a non-curator identity when
  unreviewed facts should remain `proposed`.

## Surfaces

- **MCP tools** (all 18 shipped on `main` through `Registry::call`):
  - Read-only (8): `kg_ontology_get`, `kg_entity_get`, `kg_facts`,
    `kg_entity_timeline`, `kg_search`, `kg_path`, `kg_review_queue`,
    `kg_export`.
  - Write and review (10): `kg_ontology_propose`, `kg_ontology_publish`,
    `kg_entity_upsert`, `kg_entity_merge`, `kg_entity_unmerge`,
    `kg_fact_assert`, `kg_fact_review`, `kg_ingest`, `kg_model_extract`,
    `kg_import`.
  Read tools join the profiles that hold `graph_neighbors`; write and review
  tools follow `graph_edge_assert` (`kg_model_extract` is omitted from
  `OPERATOR_ALLOWED_TOOLS`).
- **HTTP and the TypeScript SDK** expose the same calls.
- **Control Center:** an entity page (label, aliases, facts by predicate with a
  timeline, evidence with source links, neighbours), a review queue (proposed
  facts, proposed merges, draft ontology), and a bounded graph view of a
  `kg_path` or `k_hop` result.
- **CLI:** `ua kg ingest|search|export|import|bench`.

Shipped in K10 slice 1 (`#3152`):
- **`ua kg` CLI** (`crates/ua-cli/src/ops/kg.rs`): `ua kg ingest`, `ua kg search`,
  `ua kg export` (including `--out` and OKF `--out-dir` with path-traversal and
  symlink refusal), `ua kg import` (dry-run by default, `--apply` to commit,
  file/stdin/OKF-directory input), and `ua kg bench` (throwaway scratch hub,
  exit codes 0/1/2). Every hub-backed subcommand calls through `Registry::call`
  and enforces the same multi-org local auth policy as `ua call`.
- **TypeScript SDK (`@unified-agent/client`)**: typed methods and Zod response
  schemas covering all 18 `kg_*` tools (`kgOntologyGet`, `kgOntologyPropose`,
  `kgOntologyPublish`, `kgEntityGet`, `kgEntityUpsert`, `kgEntityMerge`,
  `kgEntityUnmerge`, `kgFactAssert`, `kgFactReview`, `kgFacts`, `kgIngest`,
  `kgSearch`, `kgPath`, `kgEntityTimeline`, `kgExport`, `kgImport`,
  `kgReviewQueue`, `kgModelExtract`), plus unit and live conformance tests.

Shipped in K10 slice 2 (`#3152`) and moved to the React Control Center (`#2671`):
- **Control Center (`/ui/app/kg`, legacy `/ui/kg*` redirects `302` to `/ui/app/kg*`)** (`web/src/Kg*Page.tsx`):
  - `/ui/app/kg`: hybrid `kg_search` (local and global modes, class/predicate/temporal
    filters, optional `explain` path) plus vocabulary and review-queue summary.
  - `/ui/app/kg/entities/{id}`: entity identity (label, aliases, keys, class
    ancestry, merged-entity redirect notice), facts grouped by predicate,
    world-time timeline, evidence with resolved source links (`/ui/app/memory/{id}`,
    `/ui/app/work?task={id}`, `/ui/app/runs/{id}`), and 1-hop neighbours.
  - `/ui/app/kg/review`: review queue surfacing proposed facts, proposed `same_as`
    merges, proposed contradictions, and draft ontology classes/predicates, with
    CSRF-protected `/api/tools/*` actions (`kg_fact_review`, `kg_entity_merge`,
    `kg_ontology_publish`).
  - `/ui/app/kg/graph`: bounded graph view rendering `kg_path` and `k_hop`
    (`graph_traverse`) results with inline SVG and node/edge
    tables. Every read and write runs through `Registry::call`.

## Evaluation

`ua kg bench`, built like `ua memory bench` (fixtures in the bench harness,
never in the shipped library):

- **Fixture:** a synthetic organization corpus (memory notes, vault notes,
  task comments) with ground-truth entities, aliases and facts, including
  renames, merges, a moved service (world-time change), contradictions, and
  private and team notes for leak tests.
- **Metrics and initial floors** (set from the first measured run in K2 and
  ratcheted, never lowered without a ruling here):

| Metric | Initial floor |
|---|---|
| Structural extraction precision / recall | ≥ 0.98 / ≥ 0.95 |
| Model extraction precision (accepted facts) | ≥ 0.90 |
| Entity resolution pairwise F1 | ≥ 0.92 |
| Multi-hop QA (2–3 hops) answer recall@10 with a valid cited path | ≥ 0.80 |
| Temporal QA (`world_at` / `as_of`) accuracy | ≥ 0.90 |
| Leak tests (hidden fact, source or member visible to a reader) | 0 |
| `kg_search` p95 at 100k facts, warm, local leg set | ≤ 150 ms |
| Memory recall with graph leg on vs off (LongMemEval-S slice) | no regression; report the delta |

CI runs a small deterministic fixture; the full fixture runs on a pinned
machine and is recorded on the slice PR (graph.md open question 2).

## Schema (`graph.v4`)

The `kind` lists are `CHECK` constraints, so adding kinds needs a table rebuild:
a `graph.v4.knowledge_columns` schema part (the names `graph.v2.*` and
`graph.v3.*` are taken by the counter parts) copies `graph_nodes` and `graph_edges` into new tables
with the extended lists and columns, keeps every id, trigger and index, and
records counts in `schema_procedures`. It runs once, in one transaction, and
the C1 benchmark floor is re-run on the PR.

- `graph_nodes.kind` adds `entity`, `episode`, `community`; new nullable
  columns `class_id`, `merged_into`.
- `graph_edges.kind` adds `fact`, `refers_to`, `same_as`, `derived_from`,
  `member_of`; new nullable columns `predicate_id`, `world_from`, `world_to`,
  `confidence`; `state = 'proposed'` allowed for `contradicts`, `fact`,
  `same_as`.
- New indexes: `(org_id, src_id, predicate_id, state, valid_to)`,
  `(org_id, dst_id, predicate_id, state, valid_to)`, and
  `(org_id, class_id)` on nodes.
- New tables: `kg_classes`, `kg_predicates`, `graph_node_aliases` (+ FTS5),
  `graph_edge_sources`, `kg_literals`, `kg_ingest_log`, and the embedding
  tables for entity and fact sentences. K3 ships `kg_literals` and
  `graph_edge_sources` in the `kg.v3.facts` schema part with the
  `organization.v1.kg_facts` tenant triggers; K2b adds `kg_merge_moves`
  (`kg.v4.merges`, `organization.v1.kg_merges`); an entity fact uses
  `graph_edges(kind = 'fact')` with `assertion_scope = predicate_id` so
  distinct predicates between the same endpoints coexist. K4 ships
  `kg_ingest_log` in `kg.v4.ingest` with `organization.v1.kg_ingest`,
  `episode` nodes (`<source_kind>:<source_id>:<hash>`) linked via domain-owned
  `derived_from` edges, the `kg_ingest` tool, and the optional scheduled
  structural ingester (`kg_ingest_interval_s`, default `0`; hourly cap
  `kg_ingest_max_episodes_per_hour`, default `200`).
- `GraphRepo` gains the matching primitives; `ua-graph` keeps the
  algorithms. A second backend (graph.md) maps the new columns one to one.

## Slices

Each slice is one PR with its own tests, and the ones that touch quality gate
on `ua kg bench`. Existing tasks are folded in, not duplicated.

| Slice | Status | Scope | Depends on | Gate |
|---|---|---|---|---|
| **K0** | Shipped | This document. | — | Design read + independent diff read |
| **K1** | Shipped | `graph.v4` rebuild; ontology registry with the core pack; `kg_ontology_*` tools (#3121 4a). | K0 | Migration parity, C1 floors, refusal tests |
| **K2** | Shipped (K2a/K2b) | Entities, aliases, keys, resolution tiers 1–2, merge and unmerge; `kg_entity_*` tools; `ua kg bench` harness and fixture. | K1 | ER floor, leak tests |
| **K3** | Shipped | Facts with predicate, world time, confidence, evidence; literals; invalidation and contradiction routing; `kg_fact_*`, `kg_facts`. | K2 | Temporal QA floor |
| **K4** | Shipped (Slices 1–2) | Episodes, structural extractor, `kg_ingest` with hash gate and fail-safe (#3119); memory notes and vault notes as sources; vault `links_to` indexing (graph.md C2, `#3167`). | K3 | Structural extraction floors |
| **K5** | Shipped | The memory §5 graph leg over `memory_entities` / `memory_links` (#3113, #3124); projection of mention keys as `memory_entity` nodes with `refers_to` to resolved entities (pruning in `#3166`). | Leg: none. Projection: K2 | Memory bench no regression, leak tests |
| **K6** | Shipped | `kg_search` (lexical, semantic, PPR, fusion, `explain`), `kg_path`, `kg_entity_timeline`, context-pack facts section; predicate-before-cutoff and latency bench (`#3170`). | K4 | Multi-hop QA floor, latency floor |
| **K7** | Shipped (Slices 1–2) | Model extractor (`Extractor` trait, OpenAI-compatible implementation, off by default), `kg_model_extract`, `kg_review_queue`, resolution tiers 3–4, and step-3 `kg_ingest` / scheduled pass wiring (`#3181`). | K4 | Model-extraction precision floor, injection tests |
| **K8** | Shipped | Communities (seeded Leiden) and summaries; `kg_search` `mode = "global"`. | K6 | Leak tests on summaries |
| **K9** | Shipped | Interchange: JSON-LD export and import, JSONL import, Ossie vocabulary export (#3121 4b), Turtle export, and OKF v0.3 Markdown+YAML bundles (`#3157`, `#3171`). | K3 | Round-trip test |
| **K10** | Shipped (Slices 1–2) | `ua kg` CLI, TypeScript SDK, and Control Center `/ui/app/kg` entity page, review queue, and graph view (`#3152`, `#2671`). | K6 | UI tests |

#3120 (per-link read filtering) has landed (`b6b003b0`); K3 builds on it.
#3118 (human-promoted canonical memory notes, Memory v2) stays separate from
fact acceptance here, as #3123 (metrics) does: a canonical note may be an
episode that facts cite, but accepting a fact does not promote a note, and
promoting a note does not accept its facts.

## Decisions taken here

1. One store; knowledge kinds are added to `graph_nodes` / `graph_edges` by a
   rebuild, not a parallel store.
2. Facts are edges with a predicate column, not nodes; evidence is a side
   table.
3. Bitemporal: world time is new columns; record time is the existing
   validity interval.
4. The ontology is data (registry with a publish gate), not `CHECK` lists.
5. Entity identity is a ULID; names are aliases; merges are reversible edges.
6. Deterministic extraction first and always on; model extraction is optional
   and its output is proposed unless the predicate opts in.
7. Communities and summaries see only organization-wide facts.

## Rulings (2026-12-16)

The four open questions of the first draft, as decided:

1. **Model extractor.** Off by default. It runs only when the hub configuration
   names an endpoint (`[kg.extract]`, the self-hosted switch) **and** the
   organization turns on `kg_model_extraction` (the per-organization switch).
   The structural extractor always runs.
2. **Auto-accept.** Every core predicate ships with `auto_accept = false`. A
   predicate may be switched to `true` by the operator only after its
   model-extraction precision has met the floor in `ua kg bench` for 30
   consecutive days; the bench run is cited in the
   `agent.kg.ontology_published` event.
3. **Communities.** Organization-wide only in K8. Per-team communities are
   later work, not part of K8.
4. **Literal facts.** Entity nodes only. `kg_literals.node_id` must name an
   `entity` node; literals on operational nodes are refused
   (`invalid_endpoint_class`) until a later ruling here.

## Non-goals

- A reasoner (OWL, rules engine) or a general query language (SPARQL,
  Cypher). Reads stay bounded tool calls.
- A separate graph database. SQLite stays, with the second-backend mapping
  graph.md describes.
- Storing a model's answer as a fact without evidence rows.
- Metrics over numeric data (#3123 is separate).
