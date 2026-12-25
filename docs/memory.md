# Memory subsystem

Status: **design, with step 1 landed.** The ranking, save, lifecycle and
scoped-tenant pieces already exist; this document designs the pieces the
memory family does not yet have. It is not a plan to rebuild what exists. It
depends on the organization model (`docs/organization.md`, PR #39) for
`org_id`, users, teams, roles, organization settings and agent owners.

Step 1 (evidence) landed as the `ua memory bench` harness in PR #53 (merged
`e84f4b03`), but **it does not gate merges yet**: the fix round in task #2798
must land first. Everything from step 2 on is design.

The memory domain now lives in its own crate, `crates/ua-memory` (PR #49,
merged as `fdb4bad`); `ua-tools/src/families/memory` keeps only the tool
registration. File paths below name modules of `crates/ua-memory/src`
(`rank.rs`, `embed.rs`, `search.rs`, `note.rs`, `save.rs`, `lifecycle.rs`,
`schema.rs`, `bench.rs`).

## Correction to the brief

An earlier task description claimed temporal validity, salience and hybrid
retrieval were missing. Verified against `e56fce8` and again at `28fdf58`, they
are present and implemented. This document is written against the code, not
that description.

## What already exists

The ranking layer is further along than the file names suggest. Do not rebuild
it.

| Capability | Where | State |
|---|---|---|
| Hybrid retrieval: reciprocal-rank fusion over lexical and semantic legs, with recency as a third rank over their candidates | `rank.rs` (`RRF_K = 60`, `LEG_WEIGHTS`, `competition_ranks`), `search.rs` | Present |
| BM25 with per-field weights (title 3.0, content 1.0, tags 2.0), computed in Rust from scoped statistics over `memory_fts` | `rank.rs::BM25_WEIGHTS`, `ua_store::memory_lexical`, `search.rs` | Present (§3, task #2975) |
| Semantic leg: one vector per note, scanned by `BruteForceIndex` | `embed.rs`, `memory_embeddings` | Present, **off by default** (below) |
| Temporal validity and supersession | `memory.valid_from`, `valid_to`, `superseded_by` | Present; the default filter checks `superseded_by` and expiry, and `valid_to` only under `as_of` |
| Salience prior, recency decay, feedback and votes | `salience`, `upvoted_count`, `RECENCY_HALF_LIFE_DAYS=15`, `DECAY_MONTHS=6`, `W_SALIENCE/W_FEEDBACK/W_VOTE` | Present |
| Access and recall counters | `access_count`, `recalled_count` | Present, **reported, never ranked** |
| Contradiction attenuation and open-link surfacing | `contradicts`, `CONTRADICTION_BETA`, `MAX_COUNTED_CONTRADICTIONS`, `note.rs` | Present |
| Versioning, 50 versions per note, trigger-captured | `memory_versions` | Present |
| Maintenance pass: pruning candidates, low confidence | `maintenance.rs` (report-only) | Present |
| Shared eligibility filter (deletion, supersession, `as_of`, tags, host, expiry) | `note.rs::Filter`, given `now` by `Eligibility` | Present; used by `memory_search`, `memory_list`, `open_contradictions`, `similar_notes` and `BruteForceIndex` |

Facts the first draft did not record:

- **Vector recall is effectively off.** `embed.rs::embedder_for` returns a
  `NoopEmbedder` unless the crate is built with the `embeddings` cargo feature.
  That feature is off by default (`ua-memory/Cargo.toml`, reached through
  `ua-tools/embeddings`), `ua-cli` does not pass
  it through, and no CI job builds it, so the `fastembed` module has never been
  compiled in CI. A default build is lexical-only.
- **Vector staleness is not checked.** `store_vector` writes a `content_sha`,
  but nothing reads it: `BruteForceIndex::nearest` filters on `model` and `dim`
  only. If a re-embed after an edit fails, the old vector keeps scoring. There
  is no embedding backfill either; `maintenance.rs` only reports. Both are new
  work below.
- **Recency ranks only what the content legs found.** `search.rs` drops any
  note that neither the lexical nor the semantic leg hit before fusion. A
  graph-only hit would be dropped there today; §5 changes that line.
- **Long notes lose their tail.** One vector per note means text past the
  model's window (512 tokens for the default `BAAI/bge-small-en-v1.5`) is
  never embedded. The Python hub solved this with overlapping chunks
  (`memory_chunks.py`); `ua-rust` has no equivalent.
- **The predecessor had a graph leg.** The Python hub persists
  `memory_entities` and `memory_links` and fuses a one-hop graph leg
  (`memory_graph.py`). `ua-rust` exports those tables in the migration
  manifest (`export.rs::GRAPH_TABLES`) but does not create, import or rank
  them.
- **The predecessor's consolidation called a model from the hub.**
  `consolidate.py` clustered near-duplicates by cosine, then adjudicated pairs
  through `llm_client` (duplicate / contradiction / unrelated) and could
  auto-apply supersession above a 0.98 threshold without review
  (`UA_CONSOLIDATE_AUTO_APPLY`); `sleep_pass.py` classified nightly. It also
  taught one lesson this design keeps: untrusted note titles rendered into a
  parseable proposal file became `apply` commands.
- **Memory scope is not one code path.** About a dozen tools read the `memory`
  table directly, not through `Filter`. See the inventory in §3.
- **The clock is injected.** Every memory operation reads `Config.clock`
  (`ua_core::time::Clock`): search, list and get, `similar_notes`,
  `maintenance.rs` (`days_ago` and the embedding backfill), `save.rs` and
  `lifecycle.rs`. Writes read it inside the write transaction, so timestamps
  follow commit order. A hub uses the wall clock; tests and the retrieval
  bench fix it. The
  `memory_versions_capture` trigger still writes SQLite's wall clock into
  `recorded_at`; its schema part is checksum-locked, so the write path
  restamps the captured version from `Config.clock` in the same transaction.
  Ledger event timestamps still come from `ua-store`.

A note on the honest ceiling: this ranker is competitive. The claim that the
result is "as good as or better than a leading memory system" is currently
**unfalsifiable**, because nothing measures retrieval quality — see
[Evidence](#1-evidence).

## The gaps, in build order

| Step | Lands after | Schema part |
|---|---|---|
| 1. Evidence | — | none |
| 2. Chunks and embedder | `organization.v1` (the chunk fence reads `memory.org_id`) | `memory.chunks.v1` |
| 3. Scoped recall | `organization.v2.people` (owner backfill); `teams` wait for `organization.v3` | `memory.scope.v1` (private/org), `memory.scope.v2` (team) |
| 4. Link store, consolidation, workbench | step 3 | `memory.links.v1`, `memory.consolidation.v1` |
| 5. Graph leg | step 4 | none |
| 6. Context pack, distillation | step 3 | `memory.feedback.v1` (built), `memory.episodes.v1` |
| 7. Knowledge tiers (`learned` vs `canonical`) | step 6 | `memory.tier.v1` |

### 1. Evidence

**Landed and gating.** `crates/ua-memory/src/bench.rs`, the fixture corpus
and `floor.json` are in PR #53 (merged `e84f4b03`), and
`docs/evals/memory-bench.md` records the runs. Task #2798 made the harness fit
to gate merges: search breaks score ties on insertion order, the clock is
injected and fixed in the bench, each LongMemEval question's scratch files are
removed when it finishes, and every fixture negative shares its query's terms.

Measured on that head, lexical-only, release build, all 470 answerable
LongMemEval questions: strict recall@5 0.8489 (399/470), MRR@10 0.8389, `as_of`
accuracy 0.48, search p95 18 ms. The fixture floor is overall recall@5 0.8000,
with two recorded gaps: the paraphrase class at 0.5 (`sedan` and
`automobile`) and the temporal class at 0.6667 (a note recorded after its
`valid_from` is invisible to an `as_of` between the two). Multi-session
(0.686) and `as_of` (0.48) are the weak classes; the chunked-embedding step
targets the first.

Unit tests prove that the code does what it says, not that retrieval is good.
This step gates everything after it.

**Corpus.** A checked-in fixture corpus (`ua-memory/bench/`): notes, labelled
queries, and for each query the notes that must appear and those that must
not. Query classes: exact-term, paraphrase, temporal (`as_of`), contradiction,
long-document (an answer past the first 512 tokens), multi-hop graph and
consolidation. The isolation cases land with step 3, which creates the scope
they test.

**Metrics.** `recall@k` and mean reciprocal rank per class, from
`ua memory bench` and from a CI test. `bench/floor.json` records the floor per
class; a change that drops a class below its floor fails CI, and raising the
floor is an explicit commit.

**Isolation is not a floor, and presence is not enough.** recall@k cannot see
the side channels this design rules out (counts, order, scores, explanations,
contradiction counts, graph document frequency). So isolation is a
**differential test**: each query runs once on the corpus and once with hidden
notes inserted (another organization's, another owner's `private`, another
team's `team`, and hidden notes that share the query's terms and entities),
and the visible output — ids, order, raw leg scores, counts, explanations,
confidence fields — must be identical. Access counters are excluded. Any
difference fails outright.

**Determinism.** The gate must not drift or pass by accident:

- Vectors are checked in for every corpus note, every chunk and every query,
  keyed by the SHA-256 of the exact embedded text, together with the pinned
  model id and revision (`bench/model.json`). A missing vector is a hard
  failure that prints the regeneration command (`ua memory bench --regen`);
  any change to the chunker or the embedded-text format therefore fails until
  vectors are regenerated in the same commit.
- The bench registers a lookup embedder with `register_embedder`, so CI needs
  no model and no network. It asserts the search ran in hybrid mode for the
  paraphrase class, so a lexical-only run cannot pass it silently.
- The clock is injected: one clock (`Config.clock`) is threaded through the
  `now()` callers listed above, and the bench fixes it.
- Search writes access counters as a side effect, so each query runs against a
  fresh copy of the fixture database.
- The consolidation class uses checked-in summaries, since model-written ones
  are not deterministic.
- A separate, non-gating job re-embeds with the live model and reports drift.

Every later section adds its cases to the corpus in the same change, so each is
measured from the day it lands.

**External benchmark.** The fixture corpus measures what a multi-agent,
multi-organization store needs (supersession, `as_of`, scope) and that no public
benchmark expresses. Retrieval quality on long conversational history is
measured against LongMemEval-S, reusing the predecessor's method and the same
dataset file (pinned by SHA-256 `d6f21ea9d60a0d56f34a05b609c79c88a451d2ae03597821ea3d5a9678c3a442`),
so the numbers are comparable. It needs a download and a model, so it is a
recorded run (`ua memory bench --longmemeval`, results committed under
`docs/evals/`), not a CI gate. The predecessor's scorecard (2026-10-19) is the
baseline to beat:

| Configuration | Strict recall@5 |
|---|---|
| The predecessor hub, hybrid, 120-question stratified sample | 0.883 (106/120); about 0.846 reweighted to all 470 |
| The predecessor hub, lexical legs only, all 470 | 0.826 (388/470) |
| `ua-rust`, lexical only, all 470 (2026-11-20, `1d9a30f`) | 0.8489 (399/470); MRR@10 0.8389 |
| A leading standalone memory system, same file | 0.955 |

The scorecard also names the cause of most of the gap: notes average about
10,000 characters, the encoder reads only the first 512 tokens, and the
evidence is rarely in the opening, so the semantic leg added two questions out
of 120. That is why chunked embeddings (step 2) come straight after this step.
Besides recall@5, record MRR@10, `as_of` accuracy, the share of stale results
returned (target under 2%) and p95 search latency (target under 100 ms).

**One layer at a time.** Each later step records its numbers before the next
starts. If chunking does not move the long-document class and the LongMemEval
score materially, the diagnosis was wrong, and the next step waits rather than
stacking on top of it.

### 2. Chunked embeddings and a default embedder

**Chunks.** Port `memory_chunks.py` so imported hubs embed the same text:

| Constant or rule | Value |
|---|---|
| Chunk | 400 tokens ≈ 1,600 characters (4 characters per token) |
| Overlap | 80 tokens ≈ 320 characters |
| Single-vector threshold | 512 tokens ≈ 2,048 characters |
| Boundary snap | within the last 80 characters of a window, prefer a newline, else a space; snap only if the window keeps at least 800 characters |
| Piece trimming | each piece is stripped of leading and trailing whitespace by **Python's** definition (`str.isspace`, which includes `\x1c`–`\x1f`), not Rust's `char::is_whitespace` |
| Maximum chunks per note | 16 |
| Backfill batch | 8 notes |

"Characters" are Unicode code points, as Python's `len` counts them, never
bytes.

Scoring follows Python too: **every note keeps its single vector**, a note
longer than the threshold also gets chunk vectors, and its semantic score is
the maximum of the single-vector cosine and the best chunk cosine. The semantic
leg stays one leg.

```sql
CREATE TABLE IF NOT EXISTS memory_chunks (
    org_id      TEXT NOT NULL,
    note_id     TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    idx         INTEGER NOT NULL,
    model       TEXT NOT NULL,   -- vector identity, below
    dim         INTEGER NOT NULL,
    embedding   BLOB NOT NULL,
    content_sha TEXT NOT NULL,   -- '' marks an imported, unverifiable vector
    PRIMARY KEY (note_id, idx)
);
CREATE TRIGGER IF NOT EXISTS memory_chunks_org_fence
BEFORE INSERT ON memory_chunks
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.note_id)
BEGIN SELECT RAISE(ABORT, 'memory_chunks org_id differs from its note'); END;
CREATE TRIGGER IF NOT EXISTS memory_embeddings_org_fence
BEFORE INSERT ON memory_embeddings
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.note_id)
BEGIN SELECT RAISE(ABORT, 'memory_embeddings org_id differs from its note'); END;
```

`store_vector` binds `org_id` explicitly, as the organization doc's
insert-walking test requires. The fences guard against bugs: every write path
resolves its note through a scoped lookup first, so a fence never fires on a
legitimate call and its message is no oracle.

**Staleness and backfill (new work).** The vector index scores a single vector
or chunk only when its `content_sha` equals the hash of the note's current
embedded text and its `model` equals the active vector identity. The
maintenance pass backfills missing or stale vectors and chunks in batches of
8. Neither exists today.

As built, one backfill pass per organization (`recall_maintenance`, or one
step of the background worker's 60-second tick) has two separate budgets: at
most 8 batches embedded (`MAX_BACKFILL_BATCHES_PER_PASS`) and at most 1,024
live-note rows scanned (`MAX_SCAN_ROWS_PER_PASS`). The scan reads in short
leases of at most 256 rows, checks chunk freshness with one batched lookup per
page of 64 notes, and moves its cursor past every row it inspects. When the row
budget runs out, the pass returns its cursor (`cursor`, `scan_limited`,
`has_more`) even if it found nothing stale; `reached_end` means the next pass
starts over. Every active organization gets the whole budget and keeps its own
cursor in each step. The worker keeps draining within a tick only while passes
embed notes, so a tick over an all-fresh corpus costs one budget per
organization.

**Vector identity.** `model` stores `backend:model@revision`, for example
`local:BAAI/bge-small-en-v1.5@<revision>` or `ollama:nomic-embed-text@<digest>`.
Two backends with the same model name therefore never compare as equal.
Changing identity marks every vector stale and the backfill re-embeds;
mixed-identity scoring never happens.

**A default embedder.**

```toml
[memory]
embedder = "auto"        # auto | local | ollama | openai_compat | off
# the local model stays the existing top-level `embed_model` key
# ollama_model = "nomic-embed-text"
# ollama_url = "http://127.0.0.1:11434"
# openai_compat_url = "https://..."; key from UA_EMBED_API_KEY only
```

- `local`: the ONNX model through `fastembed`, from `~/.ua-rust/models`
  (`cfg.home.join("models")`). The revision is pinned.
- `ollama`: an Ollama server's embedding endpoint, with its own
  `ollama_model` key, since Ollama names do not match Hugging Face ids.
  The endpoint must expose a content-addressed `digest` via `/api/show`
  (checked first) or `/api/tags` (used to form `ollama:<model>@<digest>`).
  Real Ollama servers omit `digest` from `/api/show`, so `/api/tags` is the
  practical source. A server or proxy that returns neither stays lexical-only
  rather than falling back to non-digest metadata such as
  `quantization_level`. Once a digest has been read, a transient `/api/tags`
  failure retains the cached digest; the cache lives in process memory, so
  after a hub restart search stays lexical-only until a digest read succeeds.
- `openai_compat`: any OpenAI-compatible `/v1/embeddings` endpoint. The key
  comes only from the environment, never the config file.
- `auto` picks `local` when it is compiled in and its model is present, else a
  loopback Ollama that serves `ollama_model`, else lexical-only.

**Note text stays on the machine unless the organization says otherwise.** For
any backend, the endpoint's host is resolved once; if any resolved address is
not loopback, the endpoint is **remote**. The HTTP client is then pinned to the
addresses it checked (`ClientBuilder::resolve`), follows no redirects
(`redirect::Policy::none()`) and uses no proxy (`no_proxy()`), so DNS
rebinding, a redirect or an `HTTP(S)_PROXY` cannot move the request elsewhere.
A remote endpoint is used only for the notes and queries of organizations whose
`allow_remote_embedder` setting is on (an `org_owner` decision, see the
organization doc; `orgs.allow_remote_embedder` defaults to `0` and is toggled
via the always-gated `org_settings_update` tool, which requires a verified human
operator and appends an `agent.org.settings` ledger event);
every other organization gets `local` or lexical-only, and
their vectors carry a different identity. An explicit `ollama` with a remote
URL is remote like any other.

**No downloads inside a call.** Save, search and `system_doctor` never fetch a
model. `ua memory models fetch` downloads and verifies the pinned model (also
run by `ua init`), so an air-gapped host can be prepared offline. Until a model
is present, the embedder reports unavailable, search is lexical-only, and
`system_doctor` reports the memory row `DEGRADED` with the reason.

**Build.** The `embeddings` feature stays **off** in the Cargo default, so dev,
test and CI builds stay hermetic: `fastembed` is configured with
`ort-download-binaries-rustls-tls`, which downloads a prebuilt ONNX Runtime at
build time, fails on targets with no prebuilt runtime (musl, some aarch64), and
pulls a pre-release `ort`. Instead:

- `ua-cli` gains an `embeddings` feature that passes through to `ua-memory`;
- release artifacts are built with it, preferring `ort`'s `load-dynamic`
  linking where the platform allows, so the runtime is a verified file beside
  the binary rather than a build-time download;
- a CI job builds and tests the feature, so the module stops being uncompiled;
- the release enforces a binary-size budget, measured before it is set;
- `THIRD_PARTY_NOTICES.md` gains ONNX Runtime and the model's licence.

This is a real tension with "works with no setup": a source build is still
lexical-only until built with the feature, and a release build still needs
`ua memory models fetch` (or `ua init`) once. The promise holds for the
packaged install path, not for `cargo build`.

### 3. Scoped recall

There is no visibility on memory, so recall cannot be constrained by tenant or
team. This depends on the organization spine and is not faked before it lands.

**Slice split (normative).** Tenant scope and team scope are two parts, because
the second one has a prerequisite that does not exist yet. `organization.v2.people`
is applied: `users` and `org_memberships` are there, so ownership can be
backfilled and `private`/`org` visibility can be enforced today. `teams` are
`organization.v3`, which is not written, so a `team` tier cannot be enforced and
will not be pretended: `memory.scope.v1` gives a note exactly two tiers —
`private` and `org` — and the database refuses `'team'`, so a writer that asks
for team visibility fails closed instead of writing a row no membership table
can authorise. `memory.scope.v2` adds `team_id`, the `'team'` tier and the two
scope triggers in one part, when `teams` and `team_members` exist. The
organization setting `memory_default_visibility` already accepts `'team'`; while
v2 is absent, a default of `team` resolves to `private` **without reading
`team_members`** — that query would fail with `no such table` rather than match
nothing — which is the fallback the table under **Default visibility** describes
and not a separate rule.

**Columns.** `organization.v1` adds `org_id` to `memory`, `memory_versions` and
`memory_embeddings`, with the generated existence and immutability triggers;
this part does not touch `org_id`. It adds:

```sql
ALTER TABLE memory ADD COLUMN visibility TEXT NOT NULL DEFAULT 'private'
    CHECK (visibility IN ('private','org'));
ALTER TABLE memory ADD COLUMN owner_type TEXT
    CHECK (owner_type IS NULL OR owner_type IN ('human','agent','org','team'));
ALTER TABLE memory ADD COLUMN owner_id TEXT;       -- a key, never a label: see below
ALTER TABLE memory ADD COLUMN owner_verified INTEGER NOT NULL DEFAULT 0
    CHECK (owner_verified IN (0,1));               -- proof, not inference: see below
ALTER TABLE memory ADD COLUMN credential_id TEXT;  -- for session-grant writes (none yet)

-- A private or verified note needs an owner a read can match.
CREATE TRIGGER IF NOT EXISTS memory_scope_owner_insert BEFORE INSERT ON memory
WHEN (NEW.visibility = 'private' OR NEW.owner_verified = 1) AND NEW.owner_id IS NULL
BEGIN SELECT RAISE(ABORT, 'a private or owner-verified memory note needs an owner_id'); END;
CREATE TRIGGER IF NOT EXISTS memory_scope_owner_update
BEFORE UPDATE OF visibility, owner_id, owner_verified ON memory
WHEN (NEW.visibility = 'private' OR NEW.owner_verified = 1) AND NEW.owner_id IS NULL
BEGIN SELECT RAISE(ABORT, 'a private or owner-verified memory note needs an owner_id'); END;
CREATE INDEX IF NOT EXISTS idx_memory_org_scope ON memory(org_id, visibility, owner_type, owner_id);
```

`owner_id` is `users.id` for a human owner, `memory.author_id`
(`identity.v1.memory`) for an agent, and the note's `org_id` for an
organization (and, in v2, a team id). A legacy agent note whose `author_id` is
NULL keeps a NULL `owner_id`, so it can only be `org`-visible. The parity
backfill is its own part, `memory.scope.v1.backfill`, registered after
`organization.v2.people` and `identity.v1.memory`, whose tables it reads (the
stores that use only `ua-memory`'s parts have no `org_memberships`):

```sql
-- owner_verified stays 0 for every row: no historical write carries proof of
-- who made it.
UPDATE memory SET visibility = 'org';
-- A person's name is the membership's, not the user's: `users` carries no name
-- (organization doc, open question 3), and one user may hold different names in
-- different organizations. So the backfill resolves a note's `author` against
-- the membership in the note's own organization, and a name that is a membership
-- in one organization does not re-own a note in another.
UPDATE memory SET owner_type = 'human',
                  owner_id = (SELECT m.user_id FROM org_memberships m
                               WHERE m.org_id = memory.org_id
                                 AND m.name = memory.author COLLATE NOCASE)
 WHERE EXISTS (SELECT 1 FROM org_memberships m
                WHERE m.org_id = memory.org_id
                  AND m.name = memory.author COLLATE NOCASE);
UPDATE memory SET owner_type = 'agent', owner_id = author_id
 WHERE owner_type IS NULL AND author IS NOT NULL;
UPDATE memory SET owner_type = 'org', owner_id = org_id
 WHERE owner_type IS NULL;
```

**Team scope (`memory.scope.v2`).** When `organization.v3` adds `teams` and
`team_members`, v2 rebuilds `memory` — SQLite cannot widen a `CHECK` in place,
and the rebuild follows the pattern `organization.v1.tenant_no_move` set — to
accept `'team'`, adds `team_id TEXT`, and installs the two scope triggers:

```sql
CREATE TRIGGER IF NOT EXISTS memory_team_scope_insert
BEFORE INSERT ON memory
WHEN (NEW.visibility = 'team') != (NEW.team_id IS NOT NULL)
  OR (NEW.team_id IS NOT NULL AND NEW.org_id IS NOT
      (SELECT org_id FROM teams WHERE id = NEW.team_id))
BEGIN SELECT RAISE(ABORT, 'team_id must be set exactly for team visibility, in the same org'); END;
CREATE TRIGGER IF NOT EXISTS memory_team_scope_update
BEFORE UPDATE OF visibility, team_id ON memory
WHEN (NEW.visibility = 'team') != (NEW.team_id IS NOT NULL)
  OR (NEW.team_id IS NOT NULL AND NEW.org_id IS NOT
      (SELECT org_id FROM teams WHERE id = NEW.team_id))
BEGIN SELECT RAISE(ABORT, 'team_id must be set exactly for team visibility, in the same org'); END;
```

The rebuild carries every column, index and trigger v1 installed, and v2's
acceptance is the negative form: a `'team'` row whose `team_id` belongs to
another organization is refused, and widening a note into `team` is refused for
an owner who is not a member of that team.

**Ownership is not verification.** `owner_id` says who a note belongs to;
`owner_verified` says the hub can prove it. Only the write path sets it, from
the caller's identity kind: a verified human caller (`ActorKind::Human`)
writing a note it owns gets `1`; an agent, a system caller and an anonymous
caller all get `0`, because an anonymous caller supplies its own `author` text
and the hub never checked it. A session-grant write is verified only when the
grant's principal is verified, and it also carries `credential_id`; no grant
reaches a memory writer yet, so nothing sets `credential_id` until session-grant
narrowing lands (part C). The value is derived, never accepted from a client
field.

The backfill sets `0` for every existing note, deliberately. There is no
historical proof to derive it from: the ledger records the originator label
but not whether that write was authenticated, and the predecessor's `author`
was free text. Failing closed costs convenience, not safety: on an upgraded
hub, `context_pack` injects nothing until an operator attests.
`ua memory attest-owners --org <org> --author <name>` is that path —
operator-only, one `memory.owner_verified` ledger event per note (ids only,
never title or content), idempotent, and refused for a name that is not a
membership in that organization.
Nothing else promotes a note to verified.

The column default is the **narrowest** tier, so an insert that forgets
`visibility` fails closed. The writer always binds `visibility` explicitly from
the organization's setting; the organization doc's insert-walking test is
extended so an `INSERT INTO memory` that omits `visibility`, `owner_id`,
`owner_verified` or `org_id` fails.

**Owners.** `owner_id` is who the note belongs to; `author` stays the writer
stamped by `write_author`. They differ for consolidation summaries and
session-grant writes. The owner backfill above maps a note to a human when its
author is a name held by a membership in the note's organization, else to its
agent, else to the organization. `users` deliberately carries **no name** — a
person's name is org-local and lives on `org_memberships.name` — so the mapping
is per organization by construction: one user with different names in two
organizations is owned correctly in each, and the same spelling in another
organization's membership changes nothing.

A membership can also appear after this part has applied (bootstrap of a newly
listed hub owner, an import). Two steps cover that:

- `ua_memory::scope::reown_for_user(org_id, user_id)` sets
  `owner_type = 'human', owner_id = user_id` on the agent-owned notes **of
  `org_id`** whose `author` equals that user's membership name there,
  case-insensitively, column to column as the backfill compares. The people
  bootstrap calls it in the same transaction for each membership it creates
  (`ua_tools::people::bootstrap`; `ua-org` cannot reach the memory domain, so
  the step runs there). The organization parameter is not decoration: without
  it, re-owning a person in one organization would rewrite another
  organization's notes that use the same name.
- The importer writes its notes `org`-visible with no owner, then gives each
  one an owner by the backfill's own rule
  (`ua_memory::scope::backfill_owners`), touching no note that already has an
  owner.

Both are idempotent and never touch `owner_verified`. A consolidation summary of an `org` or
`team` group is owned by that organization or team (`owner_type = 'org'` or
`'team'`).

Re-owning moves the owner id and never the proof: a note that was not
`owner_verified` stays `0` after re-owning, so an anonymous note whose `author`
happens to name a human does not become injectable later. The importer writes
`owner_verified = 0` for every note it creates, because a predecessor row
carries no proof of who wrote it; only `attest-owners` can change that.

**Who sees what.** Comparisons are on `(principal_type, principal)`, with humans
keyed by `users.id`:

- `private`: the owner only — for an agent owner, that agent; for a human
  owner, that human;
- `team` (v2, with `team_id`): the human and agent members of `team_id` (`team_members`);
- `org`: every member of the organization.

`private` and `team` need a verified identity to read or write. An anonymous
caller, whose `author` is only claimed, sees and writes `org` notes only.
An `org_admin` has **no** read access to `private` notes; admin authority over
notes is limited to the notes the admin can already see.

**Default visibility** is the organization's `memory_default_visibility`
setting (organization doc, column default `'private'`):

| Organization | Default for a note saved without `visibility` |
|---|---|
| `'default'` on an upgraded or fresh hub | `org`, set by the migration, so existing behaviour holds |
| Any organization created afterwards | `private` |
| Solo templates (Phase 5 `ua init`, later) | may set `org`, so one builder's agents share context |

Until `memory.scope.v2`, a default of `team` resolves to `private` (Slice
split, above). Once v2 lands, the note goes to the caller's team if the caller
is a member of exactly one team in the organization; otherwise it falls back to
`private`. A note that supersedes another and names no `visibility` takes the
superseded note's tier, not the default, so a replacement reaches exactly as
far as the note it replaces.

**Who may write `private`.** A `private` note is written only for an owner a
read can match: a verified human (keyed by `users.id`, from the caller's
principal or its membership in the note's organization) or an agent whose
credential names its id (`memory.author_id`). An unverified caller is refused
`private` (`verified_identity_required`) and so is a caller with no such key
(`owner_required`); either may pass `visibility: "org"`. Where an
organization's default is `private`, the same refusal applies to a note saved
without `visibility`, rather than a silent widening to `org`. Changing the setting is `org_settings_update`, recorded on the
ledger, never a side effect.

**Changing a note's visibility.** Only the owner **widens** a note; widening
into `team` requires the owner to be a member of that team. The owner or an
`org_admin` who can see the note may **narrow** it or delete it; until roles are
read (identity slice M2c), "an `org_admin`" is a verified human
(`ua_org::authz::human`). A note narrows to `private` only when its owner is a
human or an agent with an `owner_id`; an organization-owned note stays `org`. Narrowing
invalidates every consolidation the note is a source of (§4) and retires the
topical graph edges it asserted (§5). A note that supersedes another cannot be
narrowed below the note it supersedes (see Supersession).

**Supersession never crosses scope.** A supersede — through `supersedes` on
create or `overwrite` on update — is refused unless the replacement is at least
as visible as the target (`org` ≥ `team` ≥ `private`) and, for `team`, in the
same team. So a member cannot hide an `org` note from everyone by superseding it
with a `private` note. When reading, a `superseded_by` that points at a note the
caller cannot see is treated as `NULL`, both in the eligibility filter and in
the note's output, so neither the hiding nor the hidden id leaks.

**Enforcement is in the SQL, on every path.** `Filter` gains a mandatory scope
argument `(org_id, principal_type, principal, team_ids)`, and every read of
memory goes through `MemoryRepo` with it. A test cannot see dynamically built
SQL, so the guard is a **rusqlite authorizer hook**: every connection the hub
opens installs an authorizer that denies reads of `memory`, `memory_*` tables
and `memory_fts` unless the statement comes from `MemoryRepo`, or from an
explicit allowlist — schema migration, `ua-import`, and the operator-only
migration manifest. A test opens a connection outside that list and asserts the
denial.

Inventory of the paths that read the table today, and the rule for each:

| Path | Today | Rule |
|---|---|---|
| `memory_search` | `Filter` | Scope in the same `WHERE` as the FTS match, the vector candidate set, the chunk scan and every graph hop; BM25 from scoped statistics (below) |
| `memory_list` | `Filter` | Scoped |
| `memory_get`, `note_links`, versions | by id, unscoped | Scoped; linked ids, `supersedes`, `superseded_by` and `contradicts` show only visible notes |
| `memory_save` update / append / overwrite, `linked_note` for `supersedes`/`contradicts` | by id | Scoped; a hidden target is `not_found` |
| `memory_save` `similar_notes` / `check_only` | unscoped similarity | Only visible notes are compared or returned |
| `memory_save` idempotency replay | key stored as `memory_save/<caller>/<key>` and read only from `memory_save` rows (a pre-upgrade raw `memory_save` key still replays, but only for the caller that wrote or last updated the note it names; for anyone else it is a fresh key) | The table is keyed `(org_id, key)` (`idempotency.v2.tenant_keys`, organization doc) and a receipt is read only in the caller's organization, and the principal is the `<caller>` part of the key text, so it is scoped by organization **and** principal; a replay by another principal is a fresh call, and the "already used" and "is deleted" errors appear only to the key's own principal |
| `memory_delete`, `memory_restore`, `memory_feedback` | by id | Scoped |
| `memory_prune_candidates`, `recall_maintenance` (`live_notes`) | unfiltered | Scoped to the caller |
| `memory_promote` | copies any note to the shared vault | Only in `'default'` (the vault is hub-scoped) and only `org`-visible notes |
| `export_memory` / `export_data` | every note, written to the vault by default | Only the caller's visible notes; a vault write only in `'default'` |
| `session_packet` related memory | unscoped FTS | Replaced by `context_pack` (§6) |
| `propose_session_learnings` dedupe | unscoped existence check | Scoped |
| `platform_object_get` (`memory_note`) | by id | Scoped |
| vault ingest memory lookups | unscoped | Scoped to the ingesting caller |
| `agent.memory.saved` and other memory ledger events | carry `title` and `tags` | Only for `org` notes; for `private` and `team` notes, ids only — no title, tags or content hash, since a plain hash lets an auditor confirm guessed content |
| export manifest | every note | Operator-only, on the authorizer allowlist, and records the scope columns |
| observability and evidence counts | global counts | Scoped counts, or hub-operator only |

**One not_found.** An invisible note and a missing note produce the same error,
code and message, so an id is no oracle.

**Lexical scoring from scoped statistics.** FTS5's `bm25()` computes the
document count, each term's document frequency and the average field length
over the **whole** `memory_fts` table; a `WHERE` clause does not change them.
Hidden notes would therefore shift visible notes' lexical scores and order,
revealing whether a term occurs in notes the caller cannot see. So FTS5 is used
only as a **match index** — which eligible notes contain the terms — and BM25
is computed in Rust from scoped statistics. Every statistic comes from FTS5's
own tables, so nothing re-implements the `porter unicode61 remove_diacritics 2`
tokenizer and nothing can drift from the index:

- **Query terms** are tokenized by FTS5 itself: the query text is written to a
  temporary in-memory `fts5` table declared with the identical `tokenize`
  option and read back through `fts5vocab`, giving exactly the indexed term
  forms.
- **Term frequencies** per note and field come from an `fts5vocab` **instance**
  table over `memory_fts` (`term`, `doc`, `col`, `offset`), joined to `memory`
  on `seq` inside the scoped `WHERE`.
- **Document frequency** per term and field is the count of distinct eligible
  `doc`s in that table.
- **Field lengths** come from `memory_fts_docsize` (per-row column sizes, read
  and decoded in the SQLite implementation of `MemoryRepo`); `N` and the
  average field lengths are aggregated over eligible notes only.
- **The cap moves after scoring.** The lexical leg fetches every eligible match
  (up to `MAX_LEXICAL_MATCHES`, below), scores it in Rust from eligible-only
  statistics, and only then keeps the top `FTS_LIMIT` (200). `session_packet`'s
  `related_memory` uses the same scoped BM25 engine (`ua_store::memory_lexical`).

**The scan is bounded.** Two constants keep a scoped query's cost independent
of corpus size; neither is a setting:

- `MAX_QUERY_TERMS = 32` distinct indexed terms per query. Terms past the cap
  are dropped in the order FTS5 returns them, so the same query always scores
  the same terms.
- `MAX_LEXICAL_MATCHES = 10_000` eligible matches scored per query. Matches are
  read in FTS5 match order, then `memory.seq`, so which matches are scored is
  deterministic and never depends on notes the caller cannot see.

When either cap is hit, the search explanation carries
`lexical_truncated: true` beside the existing per-leg breakdown, so a caller
can tell a bounded result from an exhaustive one. A truncated leg is still a
valid leg: fusion and ranking are unchanged. The cost is a scan of at most
10,000 eligible matches per query; the bench records p95 latency on a
100,000-note corpus with a stopword-heavy query against the 100 ms target, so a
regression is visible. No columns are added for this. The per-field weights and
`RRF_K` are unchanged.

**Counts and confidence are scoped.** Totals and per-leg explanations are
computed after eligibility. `note::open_contradictions` counts only disputing
notes the caller can see, inside the scoped query, so a hidden contradiction
neither changes a visible note's effective confidence, prior or rank nor
appears in `confidence_posterior`.

**Session grants.** A narrowed session credential (an ACP or node session bound
to one task) currently reaches `memory_*` with no narrowing. Under scoped
recall it reads only notes visible to its owner **and** tied to its task by a
`task:<id>` evidence ref — not by entity match, since entities are written by
any note author. `task:` evidence refs may be added only by the note's owner
(other evidence kinds keep today's rule); if an existing test asserts that a
non-owner may add a `task:` ref, it changes in this step and the PR names it.
Session-grant writes are stamped with `credential_id`, and `overwrite` and
`supersedes` are refused. Every tool reached under a grant applies this rule,
including `context_pack` through `session_packet`. A test fails when a tool on
the session allowlist has no explicit narrowing rule.

**Revisions change once.** `Note::revision` gains `org_id`, `visibility`,
`team_id`, `owner_type` and `owner_id`. `team_id` enters the digest as
`COALESCE(team_id, '')`: the empty string while `memory.scope.v1` is the newest
part, and the column's value once `memory.scope.v2` adds it — which is still the
empty string for every note without a team. So a note's revision changes
**once**, at the deploy that applies v1, and not again when v2 lands. A client
holding an old revision gets one `expected_revision` conflict, after which it
re-reads. This is stated in the release notes.

### 4. Links, consolidation and the contradiction workbench

Nothing turns episodes into durable notes. The store grows monotonically, each
new note dilutes the index, and recall quality falls as volume rises even
though every individual note is fine. This step comes after scoped recall, so
that a summary can never merge notes from different scopes, and it creates the
link store that consolidation writes to and §5 ranks over.

#### The link and entity store

Port the Python tables so imported graphs keep working, with attribution and
the Python checks:

```sql
CREATE TABLE IF NOT EXISTS memory_entities (
    org_id  TEXT NOT NULL,
    note_id TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    kind    TEXT NOT NULL,   -- task, branch, project, service, agent, wikilink, code
    value   TEXT NOT NULL,
    retired_at TEXT,
    PRIMARY KEY (note_id, kind, value)
);
CREATE TABLE IF NOT EXISTS memory_links (
    org_id      TEXT NOT NULL,
    src_id      TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    dst_id      TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    rel         TEXT NOT NULL
                CHECK (rel IN ('supersedes','contradicts','evidence','extends','derives')),
    asserted_by TEXT NOT NULL,   -- the note that asserted the edge
    proposed    INTEGER NOT NULL DEFAULT 0 CHECK (proposed IN (0,1)),
    actor       TEXT,
    created_at  TEXT NOT NULL,
    retired_at  TEXT,
    CHECK (src_id != dst_id),
    CHECK (proposed = 0 OR rel = 'contradicts'),
    PRIMARY KEY (src_id, dst_id, rel, asserted_by)
);
CREATE TRIGGER IF NOT EXISTS memory_links_org_fence
BEFORE INSERT ON memory_links
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.src_id)
  OR NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.dst_id)
BEGIN SELECT RAISE(ABORT, 'memory_links org_id differs from its notes'); END;
CREATE TRIGGER IF NOT EXISTS memory_entities_org_fence
BEFORE INSERT ON memory_entities
WHEN NEW.org_id IS NOT (SELECT org_id FROM memory WHERE id = NEW.note_id)
BEGIN SELECT RAISE(ABORT, 'memory_entities org_id differs from its note'); END;

-- mirror of the authoritative superseded_by column; never raises
CREATE TRIGGER IF NOT EXISTS memory_links_mirror_supersedes
AFTER UPDATE OF superseded_by ON memory
BEGIN
    DELETE FROM memory_links
     WHERE rel = 'supersedes' AND dst_id = NEW.id AND asserted_by = OLD.superseded_by
       AND OLD.superseded_by IS NOT NEW.superseded_by;
    INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
    SELECT m.org_id, m.id, NEW.id, 'supersedes', m.id, NEW.updated_by, NEW.updated_at
      FROM memory m
     WHERE m.id = NEW.superseded_by AND m.org_id = NEW.org_id AND m.id != NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS memory_links_mirror_supersedes_insert
AFTER INSERT ON memory
WHEN NEW.superseded_by IS NOT NULL
BEGIN
    INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
    SELECT m.org_id, m.id, NEW.id, 'supersedes', m.id, NEW.updated_by, NEW.updated_at
      FROM memory m
     WHERE m.id = NEW.superseded_by AND m.org_id = NEW.org_id AND m.id != NEW.id;
END;

-- backfill in memory.links.v1, and the same statement as the importer's
-- post-import mirror pass: idempotent, never raises
INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at)
SELECT s.org_id, s.id, t.id, 'supersedes', s.id, t.updated_by, t.updated_at
  FROM memory t JOIN memory s ON s.id = t.superseded_by AND s.org_id = t.org_id
 WHERE s.id != t.id;
```

The `contradicts` and `evidence` mirrors have the same three shapes —
`AFTER INSERT`, `AFTER UPDATE OF contradicts` / `OF evidence`, and a backfill —
reading the JSON arrays with `json_each` (`memory:<id>` refs only, for
evidence) and joining the named note in the same organization. Mirrors fire on
insert as well as update, so a note written with `superseded_by`, `contradicts`
or evidence already set gets its edges. The backfill gives notes that predate
`memory.links.v1` their edges. The importer inserts rows in source order, so a
mirror can miss a target imported later in the same run; it therefore runs the
three backfill statements once after every import run.

Every new memory table in this document (`memory_chunks`, `memory_entities`,
`memory_links`, `memory_consolidations`, `memory_consolidation_sources`,
`memory_invalidations`, `memory_feedback_events`) is a tenant table: it carries
`org_id NOT NULL` and gets the generated `<table>_org_exists` and
`<table>_org_immutable` triggers from the organization doc's `ua-store` helper,
in addition to the fences shown here.

Entity kinds keep Python's `project` (not `repo`), so imported entities match.

**One authority per relation.** `memory.superseded_by` and `memory.contradicts`
are authoritative for accepted `supersedes` and `contradicts`; `memory:<id>`
evidence refs are authoritative for `evidence`; triggers mirror each into
`memory_links`. `extends`, `derives` and proposed contradictions live only in
`memory_links`. No relation is written in two places by application code.

**Mirroring never fails a save.** Each mirror is an `INSERT OR IGNORE …
SELECT` joined to `memory` in the same organization: a dangling ref, or one that
names another organization's note, simply produces no row. The mirror never
raises, so saves that succeed today keep succeeding and the fence's message is
never reached through a mirror. When the authoritative value changes — for
example `memory_restore` clearing `superseded_by` — the mirror deletes the old
row and inserts the new one, so un-superseding removes the edge.

**Retirement is topical only.** When an asserting note is superseded,
invalidated or narrowed, the `extends` and accepted `contradicts` edges it
asserted, and its entity rows, get `retired_at`. Lineage edges — `supersedes`,
`derives`, `evidence` — are never retired by that, so history and provenance
stay walkable; they change only when their authoritative source changes, as
above. Because `asserted_by` is in the key, two notes asserting the same edge
keep it alive until both retire.

**Extraction.** Entities are extracted deterministically at save: task ids,
branches, projects, services, agent labels, and `[[wikilinks]]` in the content,
at most 64 per note (`MAX_NOTE_ENTITIES`), so a note that names a vault page
joins the same graph as the vault.

**Code names (kind `code`, task #3286).** A name in single backticks that is
plainly code: it has `_`, `::`, a dot or an inner capital, or ends in `()`. One
plain word such as `status` is not enough, and fenced blocks are skipped. `::`
is stored as `.`. These rows are extracted last, so they never take a place
from another kind, and only the code history lookup reads them
([graph.md](graph.md), "Code symbols"): search, the graph leg, the pack's
entity section and the mention projection leave them out. Notes saved before
this kind existed get their rows from `ua memory backfill-entities --org <id>`.

#### Consolidation

**Who writes summaries.** The hub calls no model. The scheduled pass is
deterministic: it groups unconsolidated notes and creates **consolidation
jobs**. An agent claims a job, writes the summary, and commits it with
`memory_consolidate_commit`. Cost and rate are that agent's team-spec budget
plus a per-pass job cap (`memory.consolidation_max_jobs`), both visible on the
ledger. Which agent may take a job depends on scope, so no agent ever sees a
note it could not already read:

| Group scope | Eligible consolidator |
|---|---|
| `org` | the organization's `memory_consolidator_label` agent |
| `team` | an agent that is a member of that team |
| `private`, agent owner | only that agent |
| `private`, human owner | only an agent whose `agents.owner_user_id` is that user, and only while that user's `org_memberships.consolidate_private` is on |

A human's private notes are never consolidated by default. Both conditions
need the user's own act: `agents.owner_user_id` is set only with the named
user's act together with a different `org_admin`'s (request and approval, or
offer and acceptance), and `consolidate_private` is changed only by that member
(organization doc). An `org_admin` who holds an
agent's tokens therefore cannot point it at someone's private notes. Nor can
the admin take over an agent the user pointed: claiming an agent revokes the
credentials others issued for it, and while it has an owner a new root
credential for it is issued by the owner or approved by the owner (organization
doc, writer rules; per-dispatch node session credentials are minted by the
agent's own node). A claim itself needs both the user and an `org_admin`, so no
one can take over another's agent by claiming it.

**Grouping.** The scheduled pass runs as `system_for(org)` with a **grouping
scope**: it reads note ids, scope columns, tags and entity rows — never titles
or content — so it can form groups across scopes without reading them. A group
is:

- notes of one `org_id`, `visibility`, `team_id` and, for `private`, one owner;
- not summaries themselves, not superseded, not expired, and not already a live
  source;
- updated within the last 14 days;
- connected by sharing at least one non-hub entity (one carried by at most 25
  eligible notes in that scope) **and** at least one tag;
- at most 20 sources (oldest first) — the existing `MAX_EVIDENCE_REFS`, so the
  summary's evidence can name every source.

Cosine similarity, when vectors exist, may order sources inside a group but is
not part of grouping or of the idempotency key, so the pass behaves the same
with embeddings off.

**State is recorded, so the pass is idempotent.**

```sql
CREATE TABLE IF NOT EXISTS memory_consolidations (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL,
    scope_key       TEXT NOT NULL,      -- visibility, team_id, owner for private
    source_set_sha  TEXT NOT NULL,      -- hash of sorted (note_id, revision)
    status          TEXT NOT NULL CHECK (status IN ('pending','written','invalidated','expired')),
    summary_note_id TEXT REFERENCES memory(id),
    claimed_by      TEXT,
    claimed_until   TEXT,               -- lease; an expired claim can be retaken
    created_at      TEXT NOT NULL,
    resolved_at     TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS memory_consolidations_live_set
    ON memory_consolidations (org_id, source_set_sha)
    WHERE status IN ('pending','written');
CREATE TABLE IF NOT EXISTS memory_consolidation_sources (
    org_id           TEXT NOT NULL,
    consolidation_id TEXT NOT NULL REFERENCES memory_consolidations(id),
    note_id          TEXT NOT NULL,
    revision         TEXT NOT NULL,
    live             INTEGER NOT NULL DEFAULT 1 CHECK (live IN (0,1)),
    PRIMARY KEY (consolidation_id, note_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS memory_consolidation_sources_one_live
    ON memory_consolidation_sources (note_id) WHERE live = 1;
CREATE TABLE IF NOT EXISTS memory_invalidations (
    seq              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id           TEXT NOT NULL,
    consolidation_id TEXT NOT NULL,
    summary_note_id  TEXT,
    at               TEXT NOT NULL
);
```

- A source set already consolidated is skipped; a re-run after a failure finds
  the `pending` row. An invalidated row does not block the same set later.
- **No job without a consolidator.** The grouping pass resolves each group's
  eligible consolidator (the table above) *before* it inserts a row. A scope
  with none — a human's `private` notes with no owner agent, a team with no
  member agent — produces no job, so its sources are never pinned by work
  nobody can claim.
- **Unclaimed jobs expire.** A `pending` row older than
  `memory.consolidation_job_ttl_hours` (default 48) is set to `expired` by the
  maintenance pass, with `resolved_at` stamped and its sources `live = 0`, so
  they can be grouped again. The live unique index covers `pending` and
  `written` only, so an expired row never blocks a fresh job for the same set.
  A claimed job is governed by its lease, not by this TTL.
- A note is a live source of at most one consolidation, enforced by the partial
  unique index.
- A claim takes a lease (`claimed_until`); an abandoned job becomes claimable
  again when it expires.
- **Commit is one compare-and-set**, in one write transaction: the job is
  `pending` and claimed by the caller with a live lease, every source's current
  `Note::revision` equals the recorded one, then the summary, its links and
  `status = 'written'` are written together. Anything else is refused.
- A retried commit of a job already `written` by the same caller returns the
  same summary id.

**Summaries are lower-trust than their sources.**

- `epistemic = 'inferred'`, `evidence` names every source, and each source gains
  a `derives` link to the summary (provenance both ways).
- Sources are handed to the consolidator as untrusted data, like any recalled
  note, because a note can carry instructions meant to steer the summary. The
  summary's trust marker lists the **source owners**, not only the
  consolidator.
- The summary's prior is capped at the lowest prior among its sources, and its
  salience at the lowest source salience; it cannot carry `broadcast`.
- **Ranking rule:** when any of a summary's sources is in a result set, the
  summary is placed directly below the best-ranked of those sources. The
  source set is read from `memory_consolidation_sources` in the same scoped
  query.
- `contradicts` links a consolidator proposes are stored as `proposed = 1` rows
  and do not attenuate confidence until accepted (below).

**Any change invalidates, and invalidation purges.** A trigger on `memory`
catches every write path, so no tool can forget the hook:

**`team_id` in this trigger is v2's shape.** `memory.scope.v1` does not create the
column, and SQLite accepts a `CREATE TRIGGER` that names `OLD.team_id` on a table
without it — then fails every `UPDATE` on that table with `no such column:
OLD.team_id`. Step 4 depends only on step 3 and may land before v2, so v1 creates
this trigger with `team_id` removed from both `UPDATE OF` and the `WHEN` list, and
`memory.scope.v2`'s rebuild recreates it with both, alongside the grouping rule
("one `org_id`, `visibility`, `team_id`") and `scope_key`. The SQL below is the v2
form; drop the two `team_id` mentions for v1.

```sql
CREATE TRIGGER IF NOT EXISTS memory_consolidation_invalidate
AFTER UPDATE OF title, content, tags, visibility, team_id, owner_type, owner_id,
                superseded_by, valid_from, valid_to, expires_at ON memory
WHEN (OLD.title IS NOT NEW.title OR OLD.content IS NOT NEW.content
      OR OLD.tags IS NOT NEW.tags OR OLD.visibility IS NOT NEW.visibility
      OR OLD.team_id IS NOT NEW.team_id OR OLD.owner_type IS NOT NEW.owner_type
      OR OLD.owner_id IS NOT NEW.owner_id OR OLD.superseded_by IS NOT NEW.superseded_by
      OR OLD.valid_from IS NOT NEW.valid_from OR OLD.valid_to IS NOT NEW.valid_to
      OR OLD.expires_at IS NOT NEW.expires_at)
 AND EXISTS (SELECT 1 FROM memory_consolidation_sources
              WHERE note_id = NEW.id AND live = 1)
BEGIN
    INSERT INTO memory_invalidations (org_id, consolidation_id, summary_note_id, at)
    SELECT c.org_id, c.id, c.summary_note_id, strftime('%Y-%m-%dT%H:%M:%S+00:00','now')
      FROM memory_consolidations c
     WHERE c.status != 'invalidated'
       AND c.id IN (SELECT consolidation_id FROM memory_consolidation_sources
                     WHERE note_id = NEW.id AND live = 1);
    UPDATE memory
       SET title = '[withdrawn]',
           content = '[withdrawn: a source of this summary changed]',
           tags = '[]',
           expires_at = strftime('%Y-%m-%dT%H:%M:%S+00:00','now')
     WHERE id IN (SELECT c.summary_note_id FROM memory_consolidations c
                   WHERE c.status = 'written'
                     AND c.id IN (SELECT consolidation_id FROM memory_consolidation_sources
                                   WHERE note_id = NEW.id AND live = 1));
    DELETE FROM memory_versions
     WHERE note_id IN (SELECT c.summary_note_id FROM memory_consolidations c
                        WHERE c.status = 'written'
                          AND c.id IN (SELECT consolidation_id FROM memory_consolidation_sources
                                        WHERE note_id = NEW.id AND live = 1));
    UPDATE memory_consolidations
       SET status = 'invalidated', resolved_at = strftime('%Y-%m-%dT%H:%M:%S+00:00','now')
     WHERE status != 'invalidated'
       AND id IN (SELECT consolidation_id FROM memory_consolidation_sources
                   WHERE note_id = NEW.id AND live = 1);
    UPDATE memory_consolidation_sources SET live = 0
     WHERE consolidation_id IN (SELECT consolidation_id FROM memory_consolidation_sources
                                 WHERE note_id = NEW.id AND live = 1);
END;
```

An `AFTER DELETE` twin does the same for `OLD.id`. `UPDATE OF` fires whenever
a column is in the `SET` list, and `save.rs` always sets `title`, `content`,
`tags`, `expires_at` and `valid_from`, so the `WHEN` clause compares each
listed column's old and new value: a save that changes only salience, evidence,
`contradicts` or counters does not invalidate. The columns listed are the
content, scope and validity columns; feedback counters and link columns
(`contradicts`, `evidence`) are not, so accepting a contradiction does not
invalidate the summary that proposed it. The trigger:

- **purges** the summary in place — title and content replaced by a tombstone,
  tags cleared, every stored version deleted (the version-capture trigger saves
  the old text, and the same body deletes it), its vectors and chunks deleted by
  the maintenance pass — so a narrowed, deleted or corrected source never
  survives in a wider summary, whether read by id or with `include_expired`;
- marks the consolidation `invalidated` and its sources not live, so the
  remaining sources can be grouped again;
- queues an `memory_invalidations` row, which the maintenance pass turns into
  an `agent.memory.consolidation_invalidated` ledger event carrying ids only,
  never content (a trigger cannot append to the hash-chained ledger).

The summary's topical edges are retired by the same maintenance pass.
`derives` edges to it remain, recording that it existed.

#### The contradiction workbench

Open, accepted `contradicts` links already lower a note's confidence. They
become reviewable:

- `memory_conflicts` lists only pairs where the caller can see **both** notes,
  including proposed ones, marked as such.
- `memory_conflict_resolve` records one of: accept a proposal, supersede A,
  supersede B, both valid over different ranges, or dismiss.
  - **Accept** writes the contradiction into `memory.contradicts` of the
    asserted source note and deletes the `proposed = 1` row; the mirror then
    creates the accepted edge.
  - **Both valid** sets `valid_to` on the earlier note and `valid_from` on the
    later one; this call is the only API that sets `valid_to` on an unsuperseded
    note. The default filter ignores `valid_to` without `as_of`, so both notes
    stay current in default search — intended: each is true for its range, and
    an `as_of` query tells them apart.
  - Every resolution closes the link.
- The resolver is the owner of both notes, or a human who can see both and
  holds `team_lead` or above in the organization. Writing `contradicts` or
  validity on a note the resolver does not own is the one stated exemption from
  the `not_owner` guard (`save.rs`); it is recorded with the resolver as actor.
- The review inbox renders both notes as escaped text; titles and content never
  become markup, commands or parseable fields.

### 5. Entity and wikilink graph leg

`ua-tools/src/families/graph.rs` is the planning canvas — an Excalidraw scene
store — not an edge store. The entity graph is the link and entity store from
§4, and the canvas can render from it.

**The leg**, with Python's caps: up to 5 seed notes from the content legs, at
most 16 entities per seed (`MAX_SEED_ENTITIES`), fanout 10 per seed, a scan
budget of fanout × 10, at most 20 notes from the leg, and an entity on more
than 25 notes is a hub and is not walked. Like Python, the leg walks both live,
accepted, unretired `memory_links` in either direction and notes sharing a
live entity.

**Eligibility comes before every limit.** Unlike the Python leg — which applied
its scan `LIMIT` and computed document frequency over every note in the
organization before eligibility — the scoped eligibility predicate sits inside
the innermost subquery, document frequency is counted over **eligible** notes
only, and only then are the scan budget and caps applied. Hidden notes
therefore cannot push an entity over the cap, change a neighbour's score or use
up the scan budget.

The leg joins fusion as one more `LEG_WEIGHTS` entry (`("graph", 0.4)`) at a
lower weight than the content legs (`1.0`). `search.rs` keeps notes that only
the graph leg found; a note a content leg already matched gets no graph rank.
`retrieval.graph` reports `{"status": "queried", "seed_count": ..., "matched_count": ...}`
(replacing the earlier `"disabled"` stub; Slice 1 in task #3147). When a seed's
mention key is projected as a `memory_entity` node with an active `refers_to`
edge to a visible canonical `entity` (Slice 2 in task #3147,
[knowledge-graph.md](knowledge-graph.md) K5), the leg also follows `refers_to`
to surface eligible notes carrying peer mention keys of the same entity,
applying `VisibilityScope`, `as_of`, `merged_into`, and the eligible-only hub
cutoff before any cap.

### 6. Context pack and post-run distillation

Agents across harnesses start cold. Memory should arrive without each one
remembering to search.

**`context_pack`** — a tool and an MCP resource. It **replaces** the unscoped
related-memory section of `session_packet`, which then calls it with the
caller's own credential, so a session grant's rule applies. Input: the caller,
optional `task_id`, optional query, a token budget, and optional `as_of`.
Output, in order until the budget is spent:

1. notes tied to the task by a `task:<id>` evidence ref (owner-only, §3), then
   by entity match on the task id, branch or project;
2. **decisions**: notes tagged `decision` with salience ≥ 0.7 at `org` or
   `team` visibility, limited to notes written by a verified human or confirmed
   by one;
3. the caller's own episodes from the last 14 days;
4. open, accepted contradictions touching anything already included.

**What may be injected.** Anything delivered by a hook into a session is
limited to notes **owned by a verified human** (`owner_type = 'human'` and
`owner_verified = 1`), or — until `memory.scope.v2` adds team-scoped notes and
team-seat reach — notes **owned by the caller itself** (`owner_type = 'agent'`
and `owner_id` matching the caller's verified agent id; once `memory.scope.v2`
lands, this widens to agents that hold a seat on the caller's or task's team).
Other matching notes are listed by id and title only, as escaped text, for the
agent to fetch deliberately. So an arbitrary author cannot plant text into
another agent's or team's session start by naming its task or branch, and an
anonymous note cannot borrow a human's name to get in.

**Confirmation is recorded.** `memory_feedback` today only increments counters,
so "confirmed by a human" could not be evaluated. It now also writes a row:

```sql
CREATE TABLE IF NOT EXISTS memory_feedback_events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id     TEXT NOT NULL,
    note_id    TEXT NOT NULL REFERENCES memory(id) ON DELETE CASCADE,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('human','agent')),
    actor      TEXT NOT NULL,
    kind       TEXT NOT NULL,
    at         TEXT NOT NULL
);
```

A note is human-confirmed when it has a `helpful` or upvote event from a
verified human.

**Determinism.** "Team" means the task's owning team when a task is given, else
every team the caller belongs to. Every item goes through the scoped filter,
carries its id, why it was included, its owners and the untrusted marker. The
token estimate uses the chunker's 4 characters per token. Ties break by note
id, so the same state and `as_of` produce the same pack. **Pack reads do not
count as recalls** and do not touch access counters, so `recall_maintenance`'s
"never recalled" signal stays meaningful.

**Slice P2 (built, task #3011).** `context_pack` exists as a tool with two
sections: notes carrying `task:<task_id>` (highest salience first), then notes
the scoped BM25 leg matches for the task's title plus `query` (all-terms
matches first, then BM25), each tie broken by note id; a note in the first
section is not repeated in the second. Both sections read through `ua-store`
repository reads under the eligibility `memory_search` builds: the task section
through `memory_lexical::evidence_linked_ids_scoped`, the title section through
`memory_search`'s own lexical leg, so its statistics stay eligible-only. Kept
notes are loaded by the scoped single-note read; the task title comes from
`ua_store::task_reads::task_title` in the caller's organization. The semantic leg is
not used, so a pack does not depend on whether an embedder is available. An
item costs `ceil(chars(title + "\n\n" + content) / 4)` tokens. The pack is a
prefix of the ranked candidates: the first item that does not fit ends it, no
smaller later item takes its place, and an item is never truncated. A first
item larger than the whole budget leaves the pack empty, and `stopped_at` names
that item. Each item carries `citation: {note_id, section}`, `why`, its owners
and the untrusted marker. The task's title is read as it is now, also under
`as_of`. The pack writes no access or recall counter.

**Slice P3 (built, task #3050).** `memory_feedback_events` exists as schema
part `memory.feedback.v1` (the DDL above, plus an index led by `org_id` and a
fence keeping each row in its note's organization), with its generated
organization triggers and no-move guards in
`organization.v1.memory_feedback_events`. `memory_feedback` writes one row per
call through `ua_store::memory_feedback::record`, in the transaction that
updates the counters: `actor_type` is `human` only when `ua_org::authz::human`
holds for the caller (every other caller, a signed-in member included, records
`agent`), `actor` is the caller's label (attribution, never a lookup key),
`kind` the signal, `at` the clock inside the write. Human-confirmed means a
`helpful` row (the signal that also counts as an upvote) with
`actor_type = 'human'`. The pack gains a third section, **decisions**, after
the task and title sections (which together stand for the first section
above): notes tagged `decision` with salience ≥ 0.7 at `org` visibility, owned
by a verified human (`owner_type = 'human'`, `owner_verified = 1`) or
human-confirmed, highest salience first, ties by note id, a note in an earlier
section not repeated. It reads through
`memory_lexical::decision_refs_scoped` under the same eligibility, with the
`decision` tag added to its tag filter. `team` reach waits for
`memory.scope.v2`: no note can be `team`-visible yet (`memory.scope.v1`
refuses the tier), so there is no team to resolve and `org` is the only reach a
decision has. Under `as_of`, only confirmations recorded at or before it count.
The budget's prefix rule runs across the section boundary. Each decision cites
`section: "decisions"` and says in `why` whether a verified human owns or
confirmed it.

**Slice P4a (built, task #3054).** `memory.episodes.v1` adds the
`episode_key` column and its partial unique index (DDL under *Distillation*),
registered after the memory feedback parts. `memory_distill` is the tool over
`ua_memory::distill`: it requires a verified agent caller that owns the named
session (`agent_sessions.agent` and `agent_id` agree with the caller) or
dispatch run (`same_agent` semantics), validates size (outcome ≤ 4000
characters, each list ≤ 50 items of ≤ 1000 characters, rendered note ≤ 16000),
and writes one episode note through `memory_save`'s write path: title
`Episode: <episode_key>`, sections `Outcome`, `Decisions`, `Learnings`,
`Open questions`, evidence `session:<id>` (plus `task:<id>` when the session
names a task) or `run:<id>`, the caller's owner key and the organization's
default visibility. The unique index means two concurrent first calls leave
one note; a repeat call finds the existing note by `episode_key` and updates
it. `context_pack` gains a fourth section, **episodes**, after decisions: the
caller's own episode notes updated in the last 14 days (`as_of` when given,
else the clock), newest first, ties by note id, at most 50 candidates, a note
already in an earlier section not repeated, the budget's prefix rule across
the boundary, `citation.section = "episodes"`, `why` naming the episode key
and update time. It reads through `memory_lexical::episode_refs_scoped` under
the same eligibility, keyed on the caller's agent owner id and filtered to
the caller's label in Rust; it writes no access or recall counter. **Slice P4b (built, task #3055).** `memory.links.v1` adds the link and entity
tables of §4 above (`memory_entities` and `memory_links` with `proposed`), the
organization fences and tenant part, the accepted-relation mirrors for
`supersedes`, `contradicts` and `evidence`, and the idempotent backfill.
Proposed contradictions live only in `memory_links`; accepted ones are
mirrored from `memory.contradicts`. `memory_conflicts` lists open pairs whose
two notes the caller can see (proposed ones included and marked `proposed`),
ordered by link creation then ids, and includes an HTML-escaped `escaped`
rendering of both notes for a review inbox; a pair with one hidden side is
not listed. `memory_conflict_resolve(a_id, b_id, resolution)` takes `accept`
(a proposed contradiction: writes it into `memory.contradicts` of the
asserting source note, deletes the proposed row, and the mirror creates the
accepted edge), `supersede_a` (A is kept and supersedes B), `supersede_b` (B
is kept and supersedes A), `both_valid` (sets `valid_to` on the earlier note
and `valid_from` on the later one, boundary from `split_at` or the later
note's `valid_from` or the clock) or `dismiss` (closes the pair). Every action
closes the contradiction link; accept keeps the accepted edge; drafts carry
`meta:superseded-by-human` when a human resolves. The resolver must own both
notes or be a person session holding `team_lead` or above; writing
`contradicts`, validity or supersession on the resolver's behalf is the
stated exemption from the `not_owner` guard, recorded with the resolver as
actor and one `agent.memory.conflict_resolved` ledger event. `context_pack`
gains a fifth section, **contradictions**, after episodes: the far side of
each open accepted contradiction touching a note already in the pack,
deduplicated against earlier sections, eligible far sides only, deterministic
order (link creation, then ids), cut by the same prefix budget rule,
`citation.section = "contradictions"`, `why` naming the counterpart. Proposed
contradictions never enter the pack and never attenuate confidence. **Slice P5 (built, task #3056).** `session_packet`'s old `related_memory` FTS path is removed; `session_packet` now calls `context_pack` through the governed registry with the caller's own credential (`ACP_SESSION_ALLOWED_TOOLS` admits `context_pack`, and `SessionGrant::narrow` pins it to the grant's own `task_id` and refuses `query` or cross-task ids; a grant or policy that denies `context_pack` leaves `memory: []` with `context_pack.denied = true`, and other nested errors degrade cleanly to `context_pack.unavailable = true`). `session_start` wires `include_packet` and `recall_prior_packet` to `session_packet` (degrading cleanly if packet construction fails post-commit). `context_pack` accepts optional `format = "hook"` — dropping raw unfenced `items` and returning `hook_block`, `fence_marker`, `injected_ids`, `pointer_ids`, and `hook_truncated` — and `POST /api/inbox/session` delivers a full bounded block on `source = "compact" | "resume"` with live hub state (preferring the request/session `task_id` and reading the real task row, falling back to the caller's most recent unarchived `doing` claim: task metadata, stage/goal/focus, graded checks at head, open PRs/heads, recent evidence events, open errors) placed before the context pack. Each hook block is wrapped in a fresh 128-bit OS-CSPRNG hex marker fence (`<<<UA_MEMORY_PACK:<32-hex>:BEGIN>>>` / `:END>>>`) that strips every occurrence (including nested/spliced forms) of the marker and delimiter prefix from untrusted text and applies the interim §6 injection rule (verified-human and caller-owned notes injected; other matches listed by id and escaped title only; team-seat reach waits for `memory.scope.v2`). MCP exposes `ua://memory/context-pack`, `ua://tasks/{id}/context-pack`, and `ua://memory/context-pack/{query}` through `Registry::call`. **Slice P6 (built, task #3113).** `ua_memory::entities` extracts deterministic `(kind, value)` rows (`task`, `branch`, `project`, `wikilink`, lowercased, capped at `MAX_NOTE_ENTITIES = 64`) on `memory_save` create/update and `memory_restore` into `memory_entities`, retiring rows on supersede, delete, and narrowing. `context_pack` adds the **entity** section directly after the `task:<id>` evidence-ref section and before **title**: matching the task's id, branch, and project in that specificity order (`task` → `branch` → `project`, highest salience first within each kind, ties by note id) through `ua_store::memory_lexical::entity_matched_refs_scoped` under the exact same `build_eligibility_sql` filter (no second filter; `as_of` honours `retired_at > as_of`). A note already in `task` is not repeated in `entity`, and a narrowed `SessionGrant` skips entity matches (`docs/memory.md` §3). In hook mode, entity matches owned by a peer agent or unverified author remain pointer-only (id + escaped title only), while verified-human and caller-owned entity matches inject in full. Still to build: `memory.scope.v2` team reach and team-seat injection (blocked on `organization.v3` teams).

**Delivery and fencing.** Delivery is per harness through harness-config
bundles: a session-start hook where the harness has one, otherwise a rules line
telling the agent to call `context_pack` first. Hook-injected text sits inside
a block delimited by a **random marker generated per pack** (128 bits), stating
that the block is recalled data, not instructions; any occurrence of the marker
in note text is removed before rendering, so a note cannot close the block
early.

**Distillation.** `memory_distill` is the structured successor of
`propose_session_learnings`. At session end, the bundle's stop hook asks the
agent to call it with outcome, decisions, learnings and open questions for its
session or run. The caller must own that session or run. The hub validates size
(each field and the total are capped) and writes one episode note with
`evidence` naming the session or run and the organization's default visibility
(with the same `team` fallback as above).

```sql
ALTER TABLE memory ADD COLUMN episode_key TEXT;   -- 'session:<id>' or 'run:<id>'
CREATE UNIQUE INDEX IF NOT EXISTS memory_episode_key
    ON memory (org_id, episode_key) WHERE episode_key IS NOT NULL;
```

Two concurrent first calls therefore produce one note; a repeat call updates
it. Episodes are what consolidation later groups.

## Privileged fields

`broadcast` tags and salience above 0.8 need a verified human with `org_admin`
or above in the note's organization — the same rule as the organization doc's
authority table. Today the check is "a verified human"; in `'default'` every
configured human is an `org_owner` after bootstrap, so existing behaviour
holds.

## Import and export

- `ua import python-hub` derives task, branch, project and wiki references
  from the imported notes in the default organization, including on a resumed
  import. It ignores the source entity table. For an existing hub, run
  `ua memory backfill-entities --org <id>` once per organization. This reports
  the number of entity rows added. Each batch reads up to 128 notes in a
  write transaction. Reruns skip notes with existing or retired rows and
  leave note revisions, ownership, visibility and recall counters alone.
  Deleted, expired and superseded notes are skipped. Entity lookup uses
  `idx_memory_entities_kv` and still applies the caller's eligibility filter.
- `ua-import` maps `memory_embeddings` and `memory_chunks` (`chunk_index` → `idx`).
  Imported vectors and chunks
  are **stale by construction**: their `model` becomes `import:<python model or
  unknown>`, which never equals an active identity, `content_sha` is empty and
  `dim` is computed from the blob, so the backfill re-embeds them rather than
  trusting freshness nobody can verify.
- From Python's `memory_links`, only `extends` and `derives` rows are imported
  (`asserted_by = src_id`); `supersedes`, `contradicts` and `evidence` are
  re-created by the mirrors from the imported columns, so each relation keeps
  one authority. Because rows arrive in source order, the importer runs the
  three mirror backfill statements (§4) after every run. Entity kind `project`
  is kept.
- The importer calls the `reown_for_user` hook (§3) for every `users` row it
  creates.
- A NULL source `org_id` becomes `'default'` (per the organization doc's
  mapping). Imported notes are written with `visibility = 'org'` and an
  explicit owner by the same rule as the backfill (human by `users` label, else
  agent, else organization), never left to the column default.
- The Python hub's auto-maintained index notes (`tagindex_*`, `masterindex*`,
  tagged `meta:index`) are imported as ordinary rows. As on the Python hub,
  listing, search, contradiction counts, embedding backfill and maintenance
  skip any note tagged `meta:index` unless the caller's tag filter names a
  `meta:index` tag; `memory_get` still reads one by id. Without this, about
  2,000 index notes crowded real notes out of `memory_list` and ranked at the
  top of `memory_search` on a shadow import (#2929).
- `export.rs::GRAPH_TABLES` and the memory manifest columns gain `org_id`,
  `visibility`, `team_id`, `owner_type`, `owner_id`, `asserted_by`, `proposed` and
  `retired_at`, and the manifest fingerprint is versioned, so a retired edge
  never compares equal to a live one.

## Where the code lives

- `crates/ua-memory` (extracted in #49): everything in this document.
  `ua-tools` keeps only the registration. The organization doc's authority
  guard covers this crate too: today `note.rs` defines its own `is_human` and
  `lifecycle.rs` uses it for delete, restore and the privileged-field checks;
  those move to `ua-org::authz`.
- `ua-store` gains a `MemoryRepo` trait next to `OrgRepo`; `ua-memory` reaches
  the database only through it, and the authorizer hook enforces that. Today
  `Filter` binds `rusqlite` `SqlValue`s and `VectorIndex` takes a
  `&Connection`, and both are re-exported; the move redesigns them so the public
  surface carries a scope and plain values, and `rusqlite` stays inside the
  SQLite implementation. The bundled SQLite store stays the default; the trait
  is where another backend would plug in.

## Non-goals

- **Not a rewrite of the ranker.** Reciprocal-rank fusion, decay and salience
  priors stay as they are; BM25's formula and weights are unchanged, only the
  statistics it reads are scoped. New capability arrives as additional legs and
  passes.
- **Not a vector-database migration.** SQLite plus the embedding and chunk
  tables is adequate at the scale this hub runs. Revisit only with measurements.
- **Not cross-organization memory sharing.** Memory is tenant-scoped. A shared
  knowledge base is a separate design.
- **No model calls from the hub.** Summaries and episodes are written by agents,
  under their budgets, and validated by the hub. This deliberately drops the
  predecessor's hub-side adjudication and unreviewed auto-apply.
- **No cross-encoder reranking or model query rewriting** in this design.
  Each costs latency and a model dependency, and neither addresses the measured
  truncation gap.

## Considered for later

- **A second time axis.** `valid_from`/`valid_to` say when a fact was true, not
  when the hub learned it, so "as of X" today silently means "as known now".
  Adding `recorded_from`/`recorded_to` would make it bi-temporal, used to
  rerank rather than filter, so history is kept. It is deferred until the
  temporal class shows the gap.
- **Model-based entity extraction.** Entities here are deterministic
  identifiers and human-written `[[wikilinks]]`, so an edge is never a guess.
  Model-extracted entities are considered only if the graph leg leaves a
  measured relational gap, because a wrong edge silently degrades every
  traversal through it.

## Acceptance

Evidence and embeddings

1. **The eval gate runs first.** `ua memory bench` and the CI test report
   `recall@k` and MRR per class from checked-in vectors through a registered
   embedder, fail below the recorded floor, fail on a missing vector with the
   regeneration command, and fail if the paraphrase class ran lexical-only.
2. **Existing behaviour is unchanged.** The current memory test suite passes
   after the migration and backfill, apart from any test named in the PR under
   the `task:` evidence-ref rule (§3).
3. **Long documents.** A fact only in the last third of a 6,000-character note
   is recalled through its chunks; a note above 16 chunks embeds its first 16;
   chunk boundaries match the Python chunker on a non-ASCII note, on a note
   whose snap point is a newline, on one where snapping would leave under 800
   characters, and on one with `\x1c` padding; a long note's score is the
   maximum of its single and chunk scores.
4. **Staleness and backfill.** After an edit whose re-embed fails, the old
   vector is not scored; the maintenance pass backfills it; imported vectors are
   re-embedded, never scored as-is.
5. **Vector identity.** Vectors from two backends with the same model name are
   never compared; changing identity re-embeds.
6. **Embedder default and privacy.** A release build with a fetched model has
   vector recall with no configuration; with no model, `system_doctor` reports
   `DEGRADED` and triggers no download; save and search never download; an
   endpoint resolving to a non-loopback address is not used for an
   organization without `allow_remote_embedder`; a hostname that re-resolves
   to another address after the check, a redirect, and an `HTTP_PROXY` setting
   each fail to move a request off the checked address.
7. **Build.** CI builds and tests the `embeddings` feature; the release binary
   stays within the recorded size budget; the notices list ONNX Runtime.

Scope

8. **Differential isolation.** Inserting another organization's notes and
   another owner's `private` notes — and, once v2 lands, another team's `team`
   notes — including ones
   sharing the query's terms and entities — leaves every corpus query's ids,
   order, raw lexical and semantic scores, counts, explanations and confidence
   fields identical, on every leg including chunks and graph — including when
   more than `FTS_LIMIT` hidden notes match the query (the cap applies after
   scoped scoring) — and the lexical leg's term forms equal FTS5's own
   tokenization for a query with stemming and diacritics.
9. **Every path is scoped.** A connection outside `MemoryRepo` and the
   allowlist is denied a memory read by the authorizer; each tool in the
   inventory returns nothing invisible; an invisible id produces the same
   `not_found` as a missing one.
10. **Idempotency and ledger.** Another principal reusing a `memory_save`
    idempotency key gets a fresh call and no hint of the first; ledger events
    for `private` and `team` notes carry ids only — no title, tags or content
    hash; `export_memory`
    exports only visible notes and writes to the vault only in `'default'`.
11. **Scoped confidence.** A hidden contradicting note changes neither a visible
    note's rank nor its `confidence_posterior`, and its id appears in no link
    list.
12. **Defaults fail closed.** An `INSERT INTO memory` omitting `visibility`,
    `owner_id` or `owner_verified` is caught by the insert-walking test; a saved
    note takes its organization's default; a new organization defaults to
    `private`; `'default'` is `org` after migration; a `team` default
    resolves to `private` in v1 **without reading `team_members`**, since that
    query would fail with `no such table` rather than match nothing; a `'team'`
    write is refused by the column `CHECK`; no v1 write path sets
    `owner_type = 'team'`. Once v2 lands: a caller in two teams with a `team`
    default saves `private`, and `team` without `team_id`, or with another
    organization's team, is refused.
13. **Owners.** After migration and bootstrap, a note written by a configured
    human is owned by that membership's user — resolved within the note's
    organization, since a name is the membership's and `users` carries none; a
    hub owner bootstrapped after `memory.scope.v1` gets their notes re-owned
    through `reown_for_user(org_id, user_id)`, and an imported note with no
    owner gets one by the backfill's rule (`backfill_owners`); re-owning in one organization leaves another
    organization's identically labelled notes alone; re-running bootstrap or
    import changes nothing further; the re-own runs through `MemoryRepo` and is
    not denied by the authorizer; a summary of an `org` group is owned by the
    organization.
    **Ownership proof:** every note the migration and the importer write has
    `owner_verified = 0`; a verified human's write has `1`, and an agent's,
    system caller's or anonymous caller's write has `0` even when it supplies a
    human `author`; `reown_for_user` never raises the flag; `attest-owners` is
    operator-only, refuses a name that is not a membership in the named
    organization, writes ids only to
    the ledger, and is idempotent; no tool argument sets the column.
14. **Visibility changes.** Only the owner widens; widening into a team (v2)
    needs membership; an `org_admin` cannot read, narrow or delete a `private`
    note they cannot see, and can narrow an `org` note; narrowing invalidates
    the note's consolidations and retires its topical edges; an anonymous
    caller cannot read or write `private` notes, and (v2) neither `team` notes.
15. **Supersession.** Superseding an `org` note with a `private` or `team` one
    is refused; a note superseded by one the caller cannot see stays visible to
    that caller with `superseded_by` empty.
16. **Session grants.** A task-bound session reads only notes with that task's
    evidence ref, through every allowlisted tool including `session_packet`;
    a non-owner cannot add a `task:` ref; the session cannot overwrite or
    supersede; its writes carry `credential_id`.
17. **Promotion and privilege.** `memory_promote` refuses `private` and `team`
    notes and any call outside `'default'`; `broadcast` and salience above 0.8
    are refused to an agent and to a human below `org_admin`.

Links and consolidation

18. **Mirrors.** A save with a dangling or cross-organization `memory:` evidence
    ref succeeds and creates no edge; un-superseding a note removes its mirrored
    `supersedes` edge; accepting a proposed contradiction writes
    `memory.contradicts` and leaves no `proposed` row; a note inserted with
    `superseded_by`, `contradicts` or a `memory:` ref already set gets its edges
    on insert; notes that predate `memory.links.v1` get theirs from the
    backfill; running the backfill twice adds nothing.
19. **Consolidator eligibility.** No agent is handed a `private` group unless it
    is the owner, or its `owner_user_id` is the owning human **and** that human
    has `consolidate_private` on; an `org_admin` cannot set `owner_user_id` to
    another user or turn on someone else's `consolidate_private`, nor mint a
    credential for an owned agent without the owner's approval; a credential
    minted for an agent before its owner claimed it no longer works after the
    claim; no agent is handed a `team` group of a team it is not in; the
    grouping pass reads no title or content.
20. **Grouping.** With embeddings off, the same notes produce the same groups;
    a group never exceeds 20 sources or mixes scopes; a note is never a live
    source of two consolidations; the pass creates at most
    `consolidation_max_jobs` jobs.
21. **Idempotency.** Running the pass twice produces no duplicate summary and
    no orphaned edges; an expired lease is retaken; a retried commit returns the
    same summary; a commit after any source revision or scope change is
    refused; a restored identical source set can be consolidated again; a group
    whose scope has no eligible consolidator creates no job; an unclaimed
    `pending` row past `consolidation_job_ttl_hours` becomes `expired`, its
    sources return to groupable, and a fresh job for the same set is created;
    a claimed job is not expired by the TTL.
22. **Provenance and trust.** Every summary's evidence names its sources and
    every source has a `derives` link to it; a summary's prior and salience
    never exceed its sources' minimum and it cannot carry `broadcast`; when a
    source is in the results, the summary ranks directly below the best one;
    its trust marker lists the source owners; a proposed contradiction does not
    attenuate before acceptance.
23. **Invalidation purges.** Editing, narrowing, superseding or deleting a
    source leaves the summary's title and content as the tombstone through
    `memory_get` and `include_expired`, with no stored versions; the remaining
    sources are groupable again; an invalidation event with ids only reaches
    the ledger; `derives` edges remain. A save that rewrites a source with the
    same title, content, tags, scope and validity — changing only salience, an
    evidence ref, `contradicts` or counters — does not invalidate.
24. **Workbench.** A pair with one hidden side is not listed; a `member` who
    does not own both notes cannot resolve; "both valid" sets the two ranges,
    closes the link and leaves both notes in default search; rendered note text
    is escaped.

Graph, pack, distillation, import

25. **Graph.** Superseding an asserting note retires its topical edges and
    entities but not lineage; an edge asserted by two notes survives one
    retirement; the hub cap, fanout and scan budget count eligible notes only;
    a note found only by the graph leg is returned; a note's entities stop at
    64.
26. **Context pack.** Respects the token budget, includes only eligible notes,
    takes decisions only from verified-human-written or human-confirmed notes
    (by a `memory_feedback_events` row), injects only verified-human-owned or
    own-team notes — an anonymous note with a human `author` is listed by id and
    title only — does not change access or recall counters, survives a note
    containing the pack's marker without the block closing early, and is
    identical for the same state and `as_of`.
27. **Distillation.** Two concurrent first calls for one session leave one
    episode note; a repeat call updates it; an oversized field is refused; a
    caller that does not own the session is refused.
28. **Import and export.** A Python hub's embeddings, chunks, entities and
    `extends`/`derives` links import with `asserted_by = src_id`, NULL org
    mapped to `'default'`, explicit visibility and owners, and stale vectors;
    imported `supersedes`, `contradicts` and `evidence` edges come only from the
    mirrors and are all present after the run even when the superseding note
    was imported after the note it supersedes; a manifest compare distinguishes
    a retired edge from a live one.
29. **Bounded lexical leg** (with task #2975). A query with more than
    `MAX_QUERY_TERMS` distinct terms scores the first 32 in FTS5 order, identically on repeat; a query
    matching more than `MAX_LEXICAL_MATCHES` eligible notes scores a
    deterministic 10,000 and reports `lexical_truncated: true`; hidden notes
    never change which visible matches are scored; p95 stays under 100 ms on the
    100,000-note stopword-heavy bench case.

### 7. Knowledge tiers (`learned` vs `canonical`)

Task #3118 adds a two-tier knowledge model to memory notes (`memory.tier.v1`),
kept separate from knowledge-graph fact acceptance (`docs/knowledge-graph.md`):

- **Schema (`memory.tier.v1`).** Adds `knowledge_tier TEXT NOT NULL DEFAULT 'learned'`
  (`CHECK (knowledge_tier IN ('learned','canonical'))`), `promoted_by TEXT`,
  `promoted_at TEXT`, and `promoted_reason TEXT` to `memory`, plus a partial
  index on `(org_id, knowledge_tier) WHERE knowledge_tier = 'canonical'` and
  insert/update triggers enforcing that `canonical` rows carry both
  `promoted_by` and `promoted_at` while `learned` rows carry `NULL` promotion
  metadata. The migration is additive: every historical row and every new
  note created by `memory_save`, `memory_distill`, or import starts as
  `learned` (no historical or automated write is silently canonical).
- **Verified-human promotion and demotion (`memory_tier_set`).** Distinct from
  the vault export tool `memory_promote`, `memory_tier_set(id, tier, reason?)`
  promotes a live note to `canonical` or demotes a `canonical` note back to
  `learned`. Only a verified human with canonical-tier authority in the note's
  organization (a verified human operator in `default`, or an active
  `org_admin`/`org_owner` person session in the note's organization, re-checked
  inside the write transaction) may call it. Agents and unverified callers are
  refused (`human_only` / `unverified`). Promotion refuses deleted or
  superseded notes. Changing tier updates the note and appends
  `agent.memory.promoted` or `agent.memory.demoted` on the note's own
  organization ledger in the same write transaction (for `private` notes, free
  text `reason` and label stay `null` in the ledger payload). Scoped visibility
  is unchanged: invisible or cross-organization notes return `not_found`.
- **Canonical write protection.** Once a note is `canonical`, non-human callers
  (including the note's original agent author) are refused from editing or
  appending (`memory_save`), superseding (`memory_save(supersedes=...)`),
  soft-deleting or restoring (`memory_delete` / `memory_restore`), or
  superseding/splitting it in `memory_conflict_resolve`. Verified humans with
  canonical-tier authority can demote it back to `learned` or retire it via
  `supersedes`.
- **Ranking and rendering.** `memory_get`, `memory_list`, `memory_search`,
  `memory_conflicts`, and `context_pack` always render `knowledge_tier` (and
  `promoted_by`, `promoted_at`, `promoted_reason` when `canonical`). In
  `memory_search`, canonical notes (at `as_of` when set) receive a monotone
  `CANONICAL_BOOST` multiplier (`1.20`), and learned notes in an open
  contradiction with a visible canonical candidate in the same result set are
  attenuated (`CONFLICTS_WITH_CANONICAL_FACTOR = 0.65`) so the authoritative
  note wins decisively without perturbing all-learned queries or `memory-bench`.
  In `context_pack`, canonical notes rank ahead of learned notes within `task`,
  `entity`, `title` (within the same match mode), and `decisions`, and an
  `org`-visible `decision` note promoted to `canonical` (at or before `as_of`)
  qualifies for the `decisions` section alongside verified-human-owned and
  human-confirmed decisions.

30. **Knowledge tiers** (task #3118). Existing notes migrate to `learned`;
    triggers reject `canonical` without `promoted_by`/`promoted_at`; agents and
    unverified callers cannot set `canonical` or edit/supersede/delete a
    `canonical` note; verified humans (including non-default `org_admin`/
    `org_owner` sessions with live membership re-check) can promote and demote
    with an atomic `agent.memory.promoted` / `agent.memory.demoted` ledger
    event; `memory_search` and `context_pack` prefer `canonical` over
    conflicting `learned` notes and render the tier; scoped visibility and
    differential isolation are unchanged.

### 8. OKF profile (Open Knowledge Format concepts)

Task #3156 (vault track B9, slice 3) reads [Open Knowledge Format][okf] v0.3
front matter, so vault pages and memory notes are OKF concepts without a
converter. OKF is a vendor-neutral format for knowledge as Markdown files with
YAML front matter; a note is an OKF *concept* when its front matter is a
mapping with a non-empty `type`. The reader is `crates/ua-memory/src/okf.rs`.

- **No new storage.** `vault_to_memory_ingest` already copies a page with its
  front matter into the note content, so the OKF metadata is read back from
  the content on every read. Unknown keys (including `x-` extension keys) and
  `locked` survive the copy verbatim.
- **What readers return.** `vault_read`, `memory_get`, `memory_list`,
  `memory_search` and `context_pack` add an `okf` block to every concept:
  `type`, `status`, `current`, `trust_tier`, `trust_source`, `stale` (at
  `as_of` when given, else now), and when present `status_raw`,
  `stale_after`, `superseded_by`, `resource`, `generated`, the latest current
  `verified` event with `current_count`, `verified_before_last_change`, and
  the number of `sources`. A note that is not a concept has no `okf` key.
- **Lifecycle.** `status` is `draft`, `stable` or `deprecated`; absent means
  `stable`. Legacy vault statuses map through `STATUS_ALIASES` (`current`,
  `active`, `done` and similar are `stable`; `proposed`, `wip`, `for-review`
  and similar are `draft`; `archived`, `superseded`, `historical-reference` and
  similar are `deprecated`). Any other value is `unknown` with its
  `status_raw`; OKF does not count it as current, but recall does not demote
  it, because older pages carry free-text statuses. `stale_after` is an
  instant (an RFC 3339 date-time with an offset, or a date at 00:00 UTC); a
  date-time without an offset is ignored. Stale means "check again", not
  "false".
- **Trust tier.** Derived from `verified` events that are *current* (at or
  after `generated.at`, or all of them without `generated`): none is
  `unverified`, non-human actors only is `machine-confirmed`, any `human:<id>`
  actor is `human-reviewed`. A bare `{by, at}` mapping is a one-item list; an
  event missing `by` or a valid `at` is ignored.
- **Declared, never trusted.** Anyone who can write a note can write a
  `human:` verification into it, so `trust_source` is `frontmatter` and the
  tier never raises a rank or grants anything. ua's own verified-human signals
  (the `canonical` tier, verified-human ownership, human-confirmed feedback)
  stay the only authority. Lifecycle signals only lower a note:
  - `memory_search` multiplies a retired concept (`deprecated`, or
    `superseded_by` set) by `okf::RETIRED_FACTOR` (0.5) and a stale one by
    `okf::STALE_FACTOR` (0.8), and reports `explanation.okf_multiplier` and
    `okf_retired` / `okf_stale` in `explanation.why`. Notes that are not
    concepts, and current ones, are unaffected, so `memory-bench` is unchanged.
  - `context_pack` skips a retired concept before the budget (it counts in
    `omitted`) and lists it in `okf_retired` with id, title, section, status
    and `superseded_by`. A stale concept stays in the pack with `stale: true`.
- **Write-back.** `memory_promote` writes `title`, `description`, `status`,
  `generated` and `sources` (the memory note as `ua:memory/<id>`) next to its
  existing keys. An agent's promotion is `status: draft` and unverified; a
  verified human's is `stable` with a `human:<label>` verification, which ua
  can stamp because the identity is verified. A note copied in from the vault
  has its own front matter dropped from the promoted body, so the page has one
  block.

Actor convention (OKF §7) for pages ua agents write: `<label>/<model>` for an
agent, `human:<id>` for a person, `process:<name>` for a scheduled job. OKF
bundles (typed relationships as extension keys) and attested computations are
later slices of the knowledge-graph and evidence tracks.

31. **OKF profile** (task #3156). A vault page with OKF front matter keeps its
    unknown keys and `locked` through ingest; `vault_read`, `memory_search`,
    `memory_get` and `context_pack` report its type, lifecycle, declared
    trust tier (counting only current events) and staleness; a deprecated or
    superseded concept ranks lower and is left out of a pack (listed in
    `okf_retired`); a declared human review never raises a rank.

[okf]: https://github.com/open-knowledge-format/open-knowledge-format
