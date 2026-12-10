import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { UnifiedAgentClient } from "../src/client.ts";
import type { FetchLike } from "../src/hub.ts";

function mockHub(handlers: Record<string, (args: Record<string, unknown>) => unknown>): FetchLike {
  let session = false;
  return async (_url, init) => {
    const body = init?.body ? JSON.parse(init.body) : {};
    if (body.method === "initialize") {
      session = true;
      return {
        ok: true,
        status: 200,
        headers: {
          get: (name: string) =>
            name.toLowerCase() === "mcp-session-id" ? "sess-client" : null,
        },
        text: async () =>
          JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-06-18" } }),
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
    if (body.method === "tools/list") {
      assert.equal(session, true);
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        text: async () =>
          JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { tools: [] } }),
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

describe("UnifiedAgentClient", () => {
  it("forwards event channel prefixes and channels together without rewriting them", async () => {
    const seen: Record<string, unknown>[] = [];
    const client = new UnifiedAgentClient({
      url: "http://hub.invalid/mcp",
      bearerToken: "fixture-token",
      fetch: mockHub({
        event_log_query: (args) => {
          seen.push(args);
          return { events: [], count: 0, cursor: null, source_event_count: 0, last_event_at: null };
        },
      }),
    });
    await client.eventLogQuery({
      channel_prefix: "agent.approval",
      channels: ["agent.task.*"],
      limit: 10,
    });
    await client.eventLogQuery();
    assert.deepEqual(seen, [
      { channel_prefix: "agent.approval", channels: ["agent.task.*"], limit: 10 },
      {},
    ]);
  });

  it("lists and updates tasks through the hub (mutations included)", async () => {
    const seen: Array<{ name: string; args: Record<string, unknown> }> = [];
    const client = new UnifiedAgentClient({
      url: "http://hub/mcp",
      bearerToken: "tok",
      fetch: mockHub({
        task_list: (args) => {
          seen.push({ name: "task_list", args });
          return {
            tasks: [
              {
                id: 559,
                title: "Slack chat",
                status: "doing",
                priority: "high",
                project: "unified-agent",
                created_at: "2026-08-24T00:00:00Z",
                updated_at: "2026-08-24T00:00:00Z",
              },
            ],
          };
        },
        task_update: (args) => {
          seen.push({ name: "task_update", args });
          return { id: args.id, status: args.status };
        },
        memory_save: (args) => {
          seen.push({ name: "memory_save", args });
          return { id: "abc", saved: true };
        },
        delegate: (args) => {
          seen.push({ name: "delegate", args });
          return { delegation_id: 9, task_id: 100 };
        },
        approval_resolve: (args) => {
          seen.push({ name: "approval_resolve", args });
          return { id: args.id, status: "approved" };
        },
      }),
    });

    await client.ping();
    const tasks = await client.taskList({ status: "doing" });
    assert.equal(tasks[0]?.id, 559);

    await client.taskUpdate({
      id: 559,
      status: "waiting_review",
      append_note: "[waiting-for: review]",
    });
    await client.memorySave({
      content: "client can mutate via hub",
      author: "builder-1",
      tags: ["fact", "project:unified-agent"],
    });
    await client.delegate({
      task_spec: "### Objective\nShip client",
      from_agent: "builder-1",
      to_agent: "builder-2",
      callback: "none",
    });
    await client.approvalResolve({
      id: 3,
      decision: "approve",
      resolved_by: "operator",
    });

    assert.deepEqual(
      seen.map((s) => s.name),
      ["task_list", "task_update", "memory_save", "delegate", "approval_resolve"],
    );
    assert.equal(seen[1]?.args.append_note, "[waiting-for: review]");
    assert.equal("claimed_by" in (seen[1]?.args ?? {}), false);
  });

  it("validates memory search hits as snippets returned by the hub", async () => {
    const client = new UnifiedAgentClient({
      url: "http://hub/mcp",
      bearerToken: "tok",
      fetch: mockHub({
        memory_search: () => ({
          results: [
            {
              id: "memory-1",
              title: "Protocol decision",
              tags: ["decision"],
              author: "builder-2",
              updated_at: "2026-08-25T00:00:00Z",
              salience: 0.8,
              confidence: null,
              last_accessed: null,
              access_count: 1,
              superseded_by: null,
              source_host: "example-host.local",
              expires_at: null,
              feedback_helpful: 0,
              feedback_not_helpful: 0,
              feedback_stale: 0,
              feedback_wrong: 0,
              snippet: "The TypeScript protocol stays at the product boundary.",
              score: -0.5,
              similarity: null,
              combined_score: 1.2,
              recency: 1,
              explanation: {
                why: ["lexical"],
                lexical: 0.5,
                semantic: null,
                recency: 1,
                salience: 0.8,
                access: 0.2,
                feedback: 0,
                entity: 0,
                host: "example-host.local",
                superseded: false,
                expired: false,
                entity_matches: [],
                matched_tags: ["decision"],
              },
            },
          ],
        }),
      }),
    });

    const hits = await client.memorySearch({ query: "TypeScript protocol" });
    assert.equal(hits[0]?.snippet, "The TypeScript protocol stays at the product boundary.");
    assert.equal(hits[0]?.explanation.matched_tags[0], "decision");
  });

  it("reads a dispatch delivery receipt as a typed object", async () => {
    const seen: Array<{ name: string; args: Record<string, unknown> }> = [];
    const client = new UnifiedAgentClient({
      url: "http://hub/mcp",
      bearerToken: "tok",
      fetch: mockHub({
        dispatch_delivery_receipt: (args) => {
          seen.push({ name: "dispatch_delivery_receipt", args });
          return {
            schema_version: "1.0",
            task_id: 944,
            run_id: "run-abc",
            delegation_id: 12,
            executor_identity: "builder-4",
            lease: { owner: "builder-4", expires_at: "2026-09-21T12:00:00+00:00", active: false },
            retry_count: 1,
            event_cursor: "01J9AAAAAAAAAAAAAAAAAAAAAA",
            policy_outcome: "approved",
            approval_outcome: "approved",
            evidence_ref: "https://example.com/pulls/15",
            final_task_state: "done",
            run_state: "finished",
            terminal: true,
            transitions: [
              {
                ulid: "01J9AAAAAAAAAAAAAAAAAAAAAA",
                state: "finished",
                timestamp: "2026-09-21T11:00:00+00:00",
                actor: "builder-4",
                failure_reason: null,
                evidence_ref: "sha:deadbeef",
                retry_count: 1,
              },
            ],
            executor_auth: {
              status: "LIVE",
              authenticated: true,
              probe_process: "separate",
            },
          };
        },
      }),
    });

    const receipt = await client.dispatchDeliveryReceipt({ run_id: "run-abc" });
    assert.equal(seen[0]?.args.run_id, "run-abc");
    assert.equal(receipt.run_id, "run-abc");
    assert.equal(receipt.terminal, true);
    assert.equal(receipt.executor_auth?.authenticated, true);
    assert.equal(receipt.transitions[0]?.state, "finished");
    assert.equal(receipt.lease.owner, "builder-4");
  });

  it("exposes callTool for the rest of the hub surface", async () => {
    const client = new UnifiedAgentClient({
      url: "http://hub/mcp",
      bearerToken: "tok",
      fetch: mockHub({
        vault_journal: (args) => ({ written: true, agent: args.agent }),
      }),
    });
    const result = await client.callTool("vault_journal", {
      entry: "client scaffold",
      agent: "builder-1",
    });
    assert.equal(result.written, true);
  });

  it("accepts ua-rust memorySearch hits without entity fields, nullable capabilityCatalog clis, and contested taskClaim (#2945)", async () => {
    const client = new UnifiedAgentClient({
      url: "http://hub/mcp",
      bearerToken: "tok",
      fetch: mockHub({
        memory_search: () => ({
          results: [
            {
              id: "note-1",
              title: "Release notes",
              tags: ["ops"],
              author: "builder-1",
              updated_at: "2026-12-10T00:00:00+00:00",
              salience: 0.8,
              confidence: 0.9,
              last_accessed: null,
              access_count: 1,
              superseded_by: null,
              source_host: "host-a",
              expires_at: null,
              feedback_helpful: 0,
              feedback_not_helpful: 0,
              feedback_stale: 0,
              feedback_wrong: 0,
              snippet: "release checklist",
              score: 1.5,
              similarity: 0.72,
              combined_score: 0.85,
              recency: 1.0,
              explanation: {
                why: ["lexical", "semantic"],
                lexical: 1.5,
                semantic: 0.72,
                recency: 1.0,
                salience: 0.8,
                access: 0.1,
                feedback: 0.0,
                host: "host-a",
                superseded: false,
                expired: false,
                matched_tags: [],
              },
            },
          ],
        }),
        capability_catalog: () => ({
          read_only: true,
          install_is_explicit: true,
          approval_gated: true,
          versions: { hub: "0.1.0" },
          agents: [],
          mcp_tools: ["task_list"],
          mcp_client_matrix: {},
          clis: null,
          skills: [],
          workflows: [],
          health: { ok: true },
          boundaries: {},
          prerequisites: null,
        }),
        task_claim: () => ({
          id: 42,
          claimed: false,
          safe_wait: {
            owner: "builder-2",
            waiting_on: "CI",
            until: "2026-12-10T01:00:00+00:00",
            generation: 3,
            claimed_by: "builder-2",
          },
        }),
      }),
    });

    const hits = await client.memorySearch({ query: "release" });
    assert.equal(hits.length, 1);
    assert.equal(hits[0]?.id, "note-1");

    const catalog = await client.capabilityCatalog();
    assert.equal(catalog.clis, null);

    const claim = await client.taskClaim({ id: 42, agent: "builder-1" });
    assert.equal("claimed" in claim && claim.claimed, false);
    if ("claimed" in claim && claim.claimed === false) {
      assert.equal(claim.safe_wait.claimed_by, "builder-2");
    }
  });
});
