import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { UnifiedAgentClient } from "../src/client.ts";
import { HubValidationError } from "../src/errors.ts";
import type { FetchLike } from "../src/hub.ts";

function mockHub(
  handlers: Record<string, (args: Record<string, unknown>) => unknown>,
): FetchLike {
  return async (_url, init) => {
    const body = init?.body ? JSON.parse(init.body) : {};
    if (body.method === "initialize") {
      return {
        ok: true,
        status: 200,
        headers: {
          get: (name: string) =>
            name.toLowerCase() === "mcp-session-id" ? "sess-kg" : null,
        },
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { protocolVersion: "2025-11-25" },
          }),
      };
    }
    if (body.method === "notifications/initialized") {
      return {
        ok: true,
        status: 202,
        headers: { get: () => null },
        text: async () => "",
      };
    }
    if (body.method === "tools/call") {
      const name = body.params.name as string;
      const args = (body.params.arguments || {}) as Record<string, unknown>;
      const handler = handlers[name];
      if (!handler) throw new Error(`no handler for ${name}`);
      const payload = handler(args);
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { structuredContent: payload },
          }),
      };
    }
    throw new Error(`unexpected ${body.method}`);
  };
}

const SAMPLE_ENTITY = {
  id: "ent-1",
  external_id: "Service:01J00000000000000000000001",
  class: "Service",
  label: "Billing",
  aliases: [{ id: "al-1", name: "billing-api", kind: "alias" }],
  keys: [{ id: "ky-1", name: "svc:billing", kind: "key" }],
  visibility: "org",
  asserted_by: "builder-1",
  asserted_by_kind: "agent",
  created_at: "2026-12-20T00:00:00Z",
};

const SAMPLE_FACT = {
  id: "fact-1",
  kind: "edge",
  subject_id: "ent-1",
  object_id: "ent-2",
  predicate: "depends_on_service",
  predicate_id: "core:depends_on_service",
  state: "active",
  world_from: "2026-01-01T00:00:00Z",
  world_to: null,
  valid_from: "2026-12-20T00:00:00Z",
  valid_to: null,
  confidence: 0.95,
  asserted_by: "builder-1",
  asserted_by_kind: "agent",
  sources: [
    {
      id: "src-1",
      episode_id: "ep-1",
      span: { quote: "Billing depends on Ledger" },
      extractor: "structural",
      extractor_version: "1",
      confidence: 0.95,
    },
  ],
};

describe("UnifiedAgentClient knowledge graph methods", () => {
  it("routes all 18 kg_* tools with typed args and validates responses", async () => {
    const calls: Array<{ name: string; args: Record<string, unknown> }> = [];
    const rec = <T>(name: string, payload: T) => (args: Record<string, unknown>) => {
      calls.push({ name, args });
      return payload;
    };

    const client = new UnifiedAgentClient({
      url: "http://hub.invalid/mcp",
      bearerToken: "fixture-token",
      fetch: mockHub({
        kg_ontology_get: rec("kg_ontology_get", {
          classes: [
            {
              id: "core:Service",
              name: "Service",
              parent: "Thing",
              description: "A running service",
              source: "core",
              state: "published",
              revision: 1,
            },
          ],
          predicates: [
            {
              id: "core:owns",
              name: "owns",
              inverse_name: "owned_by",
              domain: "Actor",
              range_class: "Thing",
              range_datatype: null,
              cardinality: "many",
              temporal: true,
              symmetric: false,
              lifecycle: "topical",
              auto_accept: false,
              description: "Ownership",
              source: "core",
              state: "published",
              revision: 1,
            },
          ],
        }),
        kg_ontology_propose: rec("kg_ontology_propose", {
          class: {
            id: "cls-1",
            name: "Cluster",
            parent: "Service",
            description: "Compute cluster",
            source: "org",
            state: "draft",
            revision: 1,
          },
        }),
        kg_ontology_publish: rec("kg_ontology_publish", {
          class: {
            id: "cls-1",
            name: "Cluster",
            parent: "Service",
            description: "Compute cluster",
            source: "org",
            state: "published",
            revision: 1,
          },
        }),
        kg_entity_get: rec("kg_entity_get", {
          entity: SAMPLE_ENTITY,
          class_ancestry: ["Service", "Thing"],
        }),
        kg_entity_upsert: rec("kg_entity_upsert", {
          entity: SAMPLE_ENTITY,
          tier: "created",
          created: true,
          names_added: 0,
        }),
        kg_entity_merge: rec("kg_entity_merge", {
          merge_id: "m-1",
          survivor_id: "ent-1",
          merged_id: "ent-2",
          names_moved: 1,
          facts_moved: 2,
          literals_moved: 0,
          facts_closed: 0,
          collapsed: 0,
        }),
        kg_entity_unmerge: rec("kg_entity_unmerge", {
          merge_id: "m-1",
          entity_id: "ent-2",
          survivor_id: "ent-1",
          names_restored: 1,
          facts_restored: 2,
          literals_restored: 0,
          facts_kept_closed: 0,
          redirects_restored: 0,
        }),
        kg_fact_assert: rec("kg_fact_assert", {
          fact: SAMPLE_FACT,
        }),
        kg_fact_review: rec("kg_fact_review", {
          decision: "accepted",
          fact: SAMPLE_FACT,
          accepted_from: "fact-0",
        }),
        kg_facts: rec("kg_facts", {
          facts: [SAMPLE_FACT],
        }),
        kg_ingest: rec("kg_ingest", {
          episodes_processed: 1,
          episodes_skipped_unchanged: 0,
          entities_resolved: 2,
          entities_created: 1,
          facts_asserted: 1,
          facts_attached: 0,
          facts_skipped: 0,
          sources_closed: 0,
          vault_sync_ran: false,
          results: [
            {
              source_kind: "memory_note",
              source_id: "note-1",
              episode_id: "ep-1",
              content_hash: "abc123",
              skipped_unchanged: false,
              entities_resolved: 2,
              entities_created: 1,
              facts_asserted: 1,
              facts_attached: 0,
              facts_skipped: 0,
              sources_closed: 0,
              forced: false,
              failsafe_overridden: false,
              truncated: {},
            },
          ],
        }),
        kg_search: rec("kg_search", {
          query: "billing",
          mode: "local",
          results: [
            {
              entity: SAMPLE_ENTITY,
              score: 0.42,
              legs: ["lexical"],
              facts: [
                {
                  id: "fact-1",
                  kind: "edge",
                  direction: "out",
                  predicate: "depends_on_service",
                  counterparty_id: "ent-2",
                  counterparty_label: "Ledger",
                  world_from: "2026-01-01T00:00:00Z",
                  world_to: null,
                  confidence: 0.95,
                  evidence_count: 1,
                  sentence: "Billing depends_on_service Ledger",
                },
              ],
            },
          ],
          total_candidates: 1,
          legs: {
            lexical_entities: 1,
            lexical_facts: 1,
            semantic_candidates: 0,
            graph_candidates: 0,
            community_leg: "skipped_local",
          },
        }),
        kg_path: rec("kg_path", {
          found: true,
          from: SAMPLE_ENTITY,
          to: { ...SAMPLE_ENTITY, id: "ent-2", label: "Ledger" },
          hops: 1,
          path: [
            {
              fact_id: "fact-1",
              direction: "out",
              subject_id: "ent-1",
              subject_external_id: SAMPLE_ENTITY.external_id,
              subject_label: "Billing",
              predicate: "depends_on_service",
              object_id: "ent-2",
              object_external_id: "Service:01J00000000000000000000002",
              object_label: "Ledger",
              state: "active",
              world_from: "2026-01-01T00:00:00Z",
              world_to: null,
              valid_from: "2026-12-20T00:00:00Z",
              confidence: 0.95,
              evidence_count: 1,
              evidence: [],
            },
          ],
          fenced_evidence: "<<<UA_KG_EVIDENCE:abc>>>\n...\n<<<END_UA_KG_EVIDENCE:abc>>>",
          fence_marker: "abc",
          truncated: false,
        }),
        kg_entity_timeline: rec("kg_entity_timeline", {
          entity: SAMPLE_ENTITY,
          timeline: [
            {
              direction: "out",
              fact: SAMPLE_FACT,
              counterparty_external_id: "Service:01J00000000000000000000002",
              counterparty_label: "Ledger",
            },
          ],
          count: 1,
          truncated: false,
        }),
        kg_export: rec("kg_export", {
          format: "jsonld",
          content_type: "application/ld+json",
          document: { "@context": {}, "@graph": [] },
          counts: { classes: 1, predicates: 1, entities: 1, facts: 1 },
          truncated: false,
        }),
        kg_import: rec("kg_import", {
          dry_run: true,
          format: "jsonld",
          created: { classes: 0, predicates: 0, entities: 1, aliases: 0, facts: 1, total: 2 },
          merged: { classes: 0, predicates: 0, entities: 0, aliases: 0, facts: 0, total: 0 },
          dropped: [],
        }),
        kg_review_queue: rec("kg_review_queue", {
          proposed_facts: [SAMPLE_FACT],
          proposed_merges: [],
          proposed_contradictions: [],
        }),
        kg_model_extract: rec("kg_model_extract", {
          episode_id: "ep-1",
          extractor: "model",
          extractor_version: "openai-compat/example",
          effective_accept_threshold: 0.85,
          dry_run: true,
          entities_extracted: 1,
          entities_created: 0,
          proposed_merges: [],
          facts_written: 0,
          facts_active: 0,
          facts_proposed: 0,
          facts_duplicate: 0,
          dropped: [],
          truncation: {},
        }),
      }),
    });

    const ont = await client.kgOntologyGet({ include_drafts: true });
    assert.equal(ont.classes[0]?.name, "Service");

    const prop = await client.kgOntologyPropose({
      class: { name: "Cluster", parent: "Service", description: "Compute cluster" },
    });
    assert.equal(prop.class?.state, "draft");

    const pub = await client.kgOntologyPublish({ kind: "class", name: "Cluster" });
    assert.equal(pub.class?.state, "published");

    const ent = await client.kgEntityGet({ id: "ent-1" });
    assert.deepEqual(ent.class_ancestry, ["Service", "Thing"]);

    const up = await client.kgEntityUpsert({
      class: "Service",
      label: "Billing",
      aliases: ["billing-api"],
      keys: ["svc:billing"],
      visibility: "org",
    });
    assert.equal(up.created, true);

    const merged = await client.kgEntityMerge({ survivor: "ent-1", merged: "ent-2" });
    assert.equal(merged.facts_moved, 2);

    const unmerged = await client.kgEntityUnmerge({ entity: "ent-2" });
    assert.equal(unmerged.facts_restored, 2);

    const asserted = await client.kgFactAssert({
      subject: "ent-1",
      predicate: "depends_on_service",
      object: "ent-2",
      confidence: 0.95,
    });
    assert.equal(asserted.fact.predicate, "depends_on_service");

    const reviewed = await client.kgFactReview({ fact_id: "fact-0", decision: "accept" });
    assert.equal(reviewed.decision, "accepted");

    const facts = await client.kgFacts({ subject: "ent-1", include_proposed: true });
    assert.equal(facts.facts.length, 1);

    const ingested = await client.kgIngest({ source: "memory", limit: 4 });
    assert.equal(ingested.episodes_processed, 1);

    const search = await client.kgSearch({
      query: "billing",
      classes: ["Service"],
      mode: "local",
      explain: true,
    });
    assert.equal(search.results[0]?.entity.label, "Billing");

    const path = await client.kgPath({ from: "ent-1", to: "ent-2", max_hops: 3 });
    assert.equal(path.found, true);
    assert.equal(path.hops, 1);

    const timeline = await client.kgEntityTimeline({ entity: "ent-1", limit: 20 });
    assert.equal(timeline.count, 1);

    const exported = await client.kgExport({ format: "jsonld", max_entities: 100 });
    assert.equal(exported.counts.entities, 1);

    const imported = await client.kgImport({
      format: "jsonld",
      data: { "@context": {}, "@graph": [] },
      dry_run: true,
    });
    assert.equal(imported.dry_run, true);
    assert.equal(imported.created.total, 2);

    const queue = await client.kgReviewQueue({ limit: 10 });
    assert.equal(queue.proposed_facts.length, 1);

    const extracted = await client.kgModelExtract({
      episode_id: "ep-1",
      content: "Billing depends on Ledger",
      dry_run: true,
    });
    assert.equal(extracted.dry_run, true);

    assert.deepEqual(
      calls.map((c) => c.name),
      [
        "kg_ontology_get",
        "kg_ontology_propose",
        "kg_ontology_publish",
        "kg_entity_get",
        "kg_entity_upsert",
        "kg_entity_merge",
        "kg_entity_unmerge",
        "kg_fact_assert",
        "kg_fact_review",
        "kg_facts",
        "kg_ingest",
        "kg_search",
        "kg_path",
        "kg_entity_timeline",
        "kg_export",
        "kg_import",
        "kg_review_queue",
        "kg_model_extract",
      ],
    );
  });

  it("throws HubValidationError on malformed kg_search response and allows opt-out with validate: false", async () => {
    const fetch = mockHub({
      kg_search: () => ({ broken: true }),
    });
    const strict = new UnifiedAgentClient({
      url: "http://hub.invalid/mcp",
      bearerToken: "fixture-token",
      fetch,
    });
    await assert.rejects(
      () => strict.kgSearch({ query: "billing" }),
      (err: unknown) => err instanceof HubValidationError && err.message.includes("kg_search"),
    );

    const unvalidated = new UnifiedAgentClient({
      url: "http://hub.invalid/mcp",
      bearerToken: "fixture-token",
      fetch,
      validate: false,
    });
    const raw = await unvalidated.kgSearch({ query: "billing" });
    assert.equal((raw as unknown as { broken: boolean }).broken, true);
  });
});
