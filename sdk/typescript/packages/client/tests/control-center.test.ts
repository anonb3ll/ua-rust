import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { z } from "zod";

import { ControlCenterClient } from "../src/control-center.ts";
import type { FetchLike } from "../src/hub.ts";
import {
  HubApprovalRequiredError,
  HubAuthError,
  HubTransportError,
  HubValidationError,
} from "../src/errors.ts";

function jsonResponse(status: number, payload: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    text: async () => JSON.stringify(payload),
  };
}

describe("ControlCenterClient", () => {
  const manifest = {
    schema_version: "1",
    product: "unified-agent",
    object_types: [
      {
        kind: "task",
        uri: "unified-agent://tasks/{id}",
        name: "task",
        title: "Task",
        description: "A task",
        mime_type: "application/json",
        collection: false,
        served: true,
        table: "tasks",
        id_param: "id",
        id_pattern: "[0-9]+",
        profile_tool: "task_list",
        lifecycle: ["open", "done"],
        terminal_states: ["done"],
        event_kinds: ["agent.task.updated"],
      },
    ],
  };

  const catalog = {
    available: true,
    manifest,
    catalog: {
      schema_version: "1",
      families: [{ id: "governance" }],
      items: [
        {
          id: "audit",
          consumer: "operator",
          connection_state: "unknown",
          entry_point: { kind: "mcp-tool", ref: "profile_status", note: "live check" },
          evidence: [{ type: "code", ref: "src/tools/profiles" }],
        },
      ],
      queue_coverage: [],
      traceable_paths: [],
    },
    meta: {
      as_of: "2026-09-18T00:00:00Z",
      source_baseline_sha: "abc",
      origin_main_sha: "def",
      live_hub_checked_at: "2026-09-18T00:00:00Z",
      total_items: 1,
      pilot_families: [],
      counts_by_state: { unknown: 1 },
      counts_by_implementation: { shipped: 1 },
      source: "catalog.json",
    },
    status: 200,
  };

  it("discovers the manifest and static capability evidence through read-only GETs", async () => {
    const calls: string[] = [];
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (url) => {
        calls.push(url);
        return jsonResponse(200, url.endsWith("manifest") ? manifest : catalog);
      },
    });
    assert.equal((await client.platformManifest()).object_types[0]?.kind, "task");
    const capabilityCatalog = await client.capabilityCatalog();
    assert.equal(capabilityCatalog.catalog?.items[0]?.id, "audit");
    assert.deepEqual(capabilityCatalog.manifest, manifest);
    assert.deepEqual(calls, ["http://hub/api/platform/manifest", "http://hub/api/capability-catalog"]);
  });

  it("rejects malformed discovery payloads", async () => {
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () => jsonResponse(200, { available: true }),
    });
    await assert.rejects(() => client.capabilityCatalog());
  });

  it("distinguishes forbidden and unavailable discovery", async () => {
    const forbidden = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () => jsonResponse(403, { error: "forbidden" }),
    });
    await assert.rejects(() => forbidden.platformManifest(), HubAuthError);
    const unavailable = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () => jsonResponse(503, { error: "offline" }),
    });
    await assert.rejects(() => unavailable.capabilityCatalog(), /HTTP 503/);
  });

  it("follows a task ref to its authenticated platform object on the hub origin", async () => {
    const calls: Array<{ url: string; headers?: Record<string, string> }> = [];
    const taskEnvelope = z.object({
      uri: z.literal("unified-agent://tasks/41"),
      task: z.object({ id: z.number(), title: z.string() }).passthrough(),
    });
    const fetchMock: FetchLike = async (url, init) => {
      calls.push({ url, headers: init?.headers });
      return jsonResponse(200, { uri: "unified-agent://tasks/41", task: { id: 41, title: "open" } });
    };
    const client = new ControlCenterClient({ baseUrl: "http://hub", bearerToken: "tok", fetch: fetchMock });
    const ref = { kind: "task", id: "41", uri: "https://attacker.example/object/41" };
    const detail = await client.platformObject(ref, taskEnvelope);

    assert.equal(detail.task.id, 41);
    assert.deepEqual(calls, [
      { url: "http://hub/api/platform/objects/task/41", headers: { Accept: "application/json", Authorization: "Bearer tok" } },
    ]);
  });

  it("encodes platform object IDs and rejects unsafe segments", async () => {
    const calls: string[] = [];
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (url) => {
        calls.push(url);
        return jsonResponse(200, { ok: true });
      },
    });
    const schema = z.object({ ok: z.boolean() });
    await client.platformObject({ kind: "evidence_event", id: "a/b", uri: "https://attacker.example/" }, schema);
    assert.equal(calls[0], "http://hub/api/platform/objects/evidence_event/a%2Fb");
    for (const bad of ["", " ", ".", "..", "bad\nvalue"]) {
      await assert.rejects(
        () => client.platformObject({ kind: bad, id: "41", uri: "https://attacker.example/" }, schema),
        HubValidationError,
      );
    }
  });

  it("fails closed for platform object HTTP and schema errors", async () => {
    const ref = { kind: "task", id: "41", uri: "https://attacker.example/" };
    for (const [status, error] of [[401, HubAuthError], [403, HubAuthError], [404, HubTransportError]] as const) {
      const client = new ControlCenterClient({ baseUrl: "http://hub", bearerToken: "tok", fetch: async () => jsonResponse(status, {}) });
      await assert.rejects(() => client.platformObject(ref, z.unknown()), error);
    }
    const malformed = new ControlCenterClient({ baseUrl: "http://hub", bearerToken: "tok", fetch: async () => ({ ok: true, status: 200, headers: { get: () => "application/json" }, text: async () => "not-json" }) });
    await assert.rejects(() => malformed.platformObject(ref, z.unknown()), HubTransportError);
    const invalid = new ControlCenterClient({ baseUrl: "http://hub", bearerToken: "tok", fetch: async () => jsonResponse(200, { wrong: true }) });
    await assert.rejects(() => invalid.platformObject(ref, z.object({ ok: z.boolean() })), HubValidationError);
    const runtimeInvalid = new ControlCenterClient({ baseUrl: "http://hub", bearerToken: "tok", fetch: async () => jsonResponse(200, {}) });
    await assert.rejects(() => runtimeInvalid.platformObject({ kind: 1, id: "41", uri: "https://attacker.example/" } as never, z.unknown()), HubValidationError);
  });

  it("fails closed when a read-only endpoint rejects the bearer token", async () => {
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "bad",
      fetch: async () => jsonResponse(401, { error: "authentication required" }),
    });

    await assert.rejects(() => client.platformManifest(), HubAuthError);
  });

  it("writes tasks through authenticated routes without caller-supplied identity", async () => {
    const calls: Array<{ url: string; method?: string; headers?: Record<string, string>; body?: string }> = [];
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (url, init) => {
        calls.push({ url, method: init?.method, headers: init?.headers, body: init?.body });
        return jsonResponse(201, url.endsWith("/api/tasks") ? { id: 51 } : { id: 51, status: "doing" });
      },
    });

    assert.deepEqual(await client.createTask({ title: "SDK task", project: "unified-agent" }), { id: 51 });
    assert.deepEqual(await client.updateTask({ id: 51, status: "doing" }), { id: 51, status: "doing" });
    assert.deepEqual(calls.map(({ url, method }) => [url, method]), [
      ["http://hub/api/tasks", "POST"],
      ["http://hub/api/action/task", "POST"],
    ]);
    assert.equal(JSON.parse(calls[0].body ?? "{}").priority, "med");
    for (const call of calls) {
      assert.equal(call.headers?.Authorization, "Bearer tok");
      assert.equal(call.headers?.["Content-Type"], "application/json");
      assert.equal("actor" in JSON.parse(call.body ?? "{}"), false);
      assert.equal("identity" in JSON.parse(call.body ?? "{}"), false);
    }
  });

  it("rejects whitespace-only task titles before sending a write", async () => {
    const calls: string[] = [];
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (url) => {
        calls.push(url);
        return jsonResponse(200, { id: 52 });
      },
    });

    await assert.rejects(
      () => client.updateTask({ id: 52, title: " \t " }),
      HubValidationError,
    );
    await assert.rejects(() => client.createTask({ title: " \t " }), HubValidationError);
    assert.deepEqual(calls, []);
  });

  it("submits and releases work products through the hub with approval-bound inputs", async () => {
    const calls: Array<{ url: string; body?: string; authorization?: string }> = [];
    const pending = { status: "pending", approval_id: 18, work_product_id: 27 };
    const released = {
      id: 27,
      title: "Synthetic memo",
      content_sha256: "a".repeat(64),
      source_path: "/workspace/drafts/memo.md",
      size_bytes: 18,
      mime_type: "text/markdown",
      producing_agent: "reviewer-1",
      producing_model: "synthetic-model",
      template_pack: "example",
      tags: { topic: "example" },
      status: "released",
      previous_version_id: null,
      approval_id: 18,
      released_path: "/workspace/released/27-memo.md",
      released_sha256: "a".repeat(64),
      reject_reason: null,
      submitted_by: "reviewer-1",
      resolved_by: "operator",
      resolved_at: "2026-09-23T11:00:00Z",
      released_at: "2026-09-23T11:01:00Z",
      created_at: "2026-09-23T10:59:00Z",
      updated_at: "2026-09-23T11:01:00Z",
    };
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (url, init) => {
        calls.push({ url, body: init?.body, authorization: init?.headers?.Authorization });
        return url.endsWith("/release") ? jsonResponse(200, released) : jsonResponse(202, pending);
      },
    });
    assert.deepEqual(await client.submitWorkProduct({
      source_path: "/workspace/drafts/memo.md",
      title: "Synthetic memo",
      template_pack: "example",
      tags: { topic: "example" },
      model: "synthetic-model",
    }), pending);
    assert.deepEqual(await client.releaseWorkProduct(27), released);
    assert.deepEqual(calls.map(({ url }) => url), [
      "http://hub/api/work-products",
      "http://hub/api/work-products/27/release",
    ]);
    assert.deepEqual(JSON.parse(calls[1]?.body ?? "null"), {});
    assert.equal(calls[0]?.authorization, "Bearer tok");
    assert.equal(calls[1]?.authorization, "Bearer tok");
  });

  it("rejects a malformed released document hash from the hub", async () => {
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () => jsonResponse(200, {
        id: 27,
        title: "Synthetic memo",
        content_sha256: "a".repeat(64),
        source_path: "/workspace/drafts/memo.md",
        size_bytes: 18,
        mime_type: "text/markdown",
        producing_agent: "reviewer-1",
        producing_model: null,
        template_pack: "example",
        tags: {},
        status: "released",
        previous_version_id: null,
        approval_id: 18,
        released_path: "/workspace/released/27-memo.md",
        released_sha256: "malformed",
        reject_reason: null,
        submitted_by: "reviewer-1",
        resolved_by: "operator",
        resolved_at: "2026-09-23T11:00:00Z",
        released_at: "2026-09-23T11:01:00Z",
        created_at: "2026-09-23T10:59:00Z",
        updated_at: "2026-09-23T11:01:00Z",
      }),
    });
    await assert.rejects(() => client.releaseWorkProduct(27), HubValidationError);
  });

  it("rejects forged work-product identity and release inputs before sending", async () => {
    const calls: string[] = [];
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (url) => { calls.push(url); return jsonResponse(202, { status: "pending", approval_id: 18, work_product_id: 27 }); },
    });
    await assert.rejects(() => client.submitWorkProduct({
      source_path: "/workspace/x", title: "Memo", template_pack: "example", producing_agent: "operator",
    } as never), HubValidationError);
    await assert.rejects(() => client.submitWorkProduct({
      source_path: "/workspace/x", title: " \t ", template_pack: "example",
    }), HubValidationError);
    await assert.rejects(() => client.releaseWorkProduct(0), HubValidationError);
    assert.deepEqual(calls, []);
  });

  it("queues approval requests without resolving or executing them", async () => {
    let request: Record<string, unknown> | undefined;
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (_url, init) => {
        request = JSON.parse(init?.body ?? "{}") as Record<string, unknown>;
        return jsonResponse(202, { approval_id: 7, status: "pending", tool: "task_update", payload: { id: 51 } });
      },
    });

    const pending = await client.requestApproval({ tool: "task_update", payload: { id: 51 } });
    assert.deepEqual(pending, { approval_id: 7, status: "pending", tool: "task_update", payload: { id: 51 } });
    assert.equal(request?.decision, undefined);
    assert.equal(request?.resolved_by, undefined);
  });

  it("returns a typed pending approval when a task or evidence write is gated", async () => {
    const pending = { approval_id: 7, status: "pending", tool: "task_add", payload: { title: "SDK task" } };
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () => jsonResponse(202, pending),
    });
    assert.deepEqual(await client.createTask({ title: "SDK task" }), pending);
    assert.deepEqual(await client.createEvidence({ channel: "sdk.task", payload: {} }), pending);
  });

  it("resolves approvals with an explicit human decision and appends attributable evidence", async () => {
    const calls: Array<{ url: string; body?: string }> = [];
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (url, init) => {
        calls.push({ url, body: init?.body });
        if (url.endsWith("/api/action/approval")) return jsonResponse(200, { id: 7, status: "approved" });
        return jsonResponse(201, { event_ulid: "01JTEST", inserted: true });
      },
    });

    assert.deepEqual(await client.resolveApproval({ id: 7, decision: "approve", reason: "reviewed" }), { id: 7, status: "approved" });
    assert.deepEqual(await client.createEvidence({ channel: "sdk.task", payload: { task_id: 51 } }), { event_ulid: "01JTEST", inserted: true });
    assert.deepEqual(calls.map(({ url }) => url), ["http://hub/api/action/approval", "http://hub/api/evidence"]);
    for (const call of calls) {
      const body = JSON.parse(call.body ?? "{}") as Record<string, unknown>;
      assert.equal(body.originator, undefined);
      assert.equal(body.actor, undefined);
      assert.equal(body.resolved_by, undefined);
    }
  });

  it("rejects caller identity fields and surfaces forbidden write routes", async () => {
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () => jsonResponse(403, { error: "forbidden" }),
    });

    await assert.rejects(
      () => client.createTask({ title: "bad", actor: "operator" } as never),
      HubValidationError,
    );
    await assert.rejects(
      () => client.createEvidence({ channel: "sdk.task", payload: {}, originator: "operator" } as never),
      HubValidationError,
    );
    await assert.rejects(() => client.createEvidence({ channel: "task", payload: {} }), HubValidationError);
    await assert.rejects(() => client.resolveApproval({ id: 7, decision: "approve" }), HubAuthError);
  });

  it("lists nodes and starts/cancels node sessions", async () => {
    const calls: Array<{ url: string; method?: string; body?: string }> = [];
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (url, init) => {
        calls.push({ url, method: init?.method, body: init?.body as string | undefined });
        if (String(url).endsWith("/api/nodes")) {
          return jsonResponse(200, {
            nodes: [
              {
                node: "node-1",
                agent: "builder-3",
                backends: ["codex"],
                harnesses: {},
                worktree_roots: ["/tmp/repo"],
              },
            ],
            recent_items: [],
          });
        }
        if (String(url).endsWith("/api/action/node-session")) {
          const body = JSON.parse(String(init?.body ?? "{}")) as { action?: string; item_id?: string };
          if (body.action === "cancel") {
            return jsonResponse(200, { item_id: body.item_id, cancel_requested: true });
          }
          if (body.action === "restart") {
            return jsonResponse(202, {
              approval_id: 91,
              code: "approval_required",
              status: "pending",
              tool: "node_dispatch",
            });
          }
          return jsonResponse(201, { item_id: "nd-abc12345", node: "node-1", status: "queued" });
        }
        if (String(url).includes("/api/sessions")) {
          return jsonResponse(200, { sessions: [], open: 0, total: 0 });
        }
        return jsonResponse(404, {});
      },
    });

    const nodes = await client.listNodes();
    assert.equal(nodes.nodes[0]?.node, "node-1");
    const started = await client.startNodeSession({
      node: "node-1",
      prompt: "hi",
      cwd: "/tmp/repo",
      backend: "codex",
    });
    assert.equal(started.item_id, "nd-abc12345");
    const cancelled = await client.cancelNodeSession("nd-abc12345");
    assert.equal(cancelled.cancel_requested, true);
    const restarted = await client.restartNodeSession("nd-abc12345");
    assert.equal(restarted.approval_id, 91);
    assert.equal(restarted.status, "pending");
    const sessions = await client.listSessions({ status: "open" });
    assert.deepEqual(sessions.sessions, []);
    assert.deepEqual(
      calls.map(({ url, method, body }) => ({
        url,
        method,
        body: body === undefined ? undefined : JSON.parse(body),
      })),
      [
        { url: "http://hub/api/nodes", method: "GET", body: undefined },
        {
          url: "http://hub/api/action/node-session",
          method: "POST",
          body: { action: "start", node: "node-1", prompt: "hi", cwd: "/tmp/repo", backend: "codex" },
        },
        {
          url: "http://hub/api/action/node-session",
          method: "POST",
          body: { action: "cancel", item_id: "nd-abc12345" },
        },
        {
          url: "http://hub/api/action/node-session",
          method: "POST",
          body: { action: "restart", item_id: "nd-abc12345" },
        },
        { url: "http://hub/api/sessions?status=open", method: "GET", body: undefined },
      ],
    );
  });

  it("lists runs with filters and a cursor, and reads one run", async () => {
    const calls: string[] = [];
    const listed = runRow({ failure_reason: "disk" });
    const fetched = runRow({
      run_id: "01SESSION",
      kind: "session",
      task_id: null,
      session_kind: "acp",
      links: {
        self: { kind: "session", id: "01SESSION", uri: "unified-agent://sessions/01SESSION" },
        task: null,
        dispatch_run: null,
        evidence: [],
      },
    });
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (url) => {
        calls.push(url);
        const path = new URL(url).pathname;
        if (path === "/api/runs") {
          return jsonResponse(200, {
            runs: [listed],
            next_cursor: "2026-10-19T00:00:00+00:00|run-1-aa",
            count: 1,
            truncated: true,
            limit: 2,
          });
        }
        if (path === "/api/runs/01SESSION") {
          return jsonResponse(200, { run: fetched });
        }
        return jsonResponse(404, { error: "unknown run" });
      },
    });

    const page = await client.listRuns({
      kind: "dispatch",
      agent: "worker",
      task_id: 41,
      limit: 2,
      cursor: "2026-10-19T00:00:00+00:00|run-0-aa",
    });
    assert.equal(page.runs.length, 1);
    assert.equal(page.runs[0]?.run_id, "run-1-aa");
    assert.equal(page.runs[0]?.failure_reason, "disk");
    assert.equal(page.next_cursor, "2026-10-19T00:00:00+00:00|run-1-aa");
    assert.equal(page.truncated, true);
    const listedUrl = new URL(calls[0] ?? "");
    assert.equal(listedUrl.pathname, "/api/runs");
    assert.equal(listedUrl.searchParams.get("kind"), "dispatch");
    assert.equal(listedUrl.searchParams.get("agent"), "worker");
    assert.equal(listedUrl.searchParams.get("task_id"), "41");
    assert.equal(listedUrl.searchParams.get("limit"), "2");
    assert.equal(listedUrl.searchParams.get("cursor"), "2026-10-19T00:00:00+00:00|run-0-aa");

    const run = await client.getRun("01SESSION");
    assert.equal(run.kind, "session");
    assert.equal(run.task_id, null);
    assert.equal(run.session_kind, "acp");
    assert.equal(calls[1], "http://hub/api/runs/01SESSION");
  });

  it("maps an unknown run to the transport not-found error", async () => {
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () => jsonResponse(404, { error: "unknown run" }),
    });
    await assert.rejects(
      () => client.getRun("missing-run"),
      (err: unknown) => {
        assert.ok(err instanceof HubTransportError);
        assert.equal(err.status, 404);
        assert.equal(err.message, "control center HTTP 404");
        return true;
      },
    );
  });

  it("reads queue health with optional stale_days and validates query and response", async () => {
    const calls: string[] = [];
    const payload = {
      as_of: "2026-12-08T10:30:00+00:00",
      stale_days: 7,
      open: 3,
      active: 5,
      by_status: { open: 3, doing: 1, waiting_review: 1, blocked: 0 },
      parked: 2,
      parked_folded: 1,
      stale: 1,
      stale_actionable: 1,
      milestones_review_ready_unjudged: 0,
      milestones: {
        review_ready: 0,
        review_ready_unjudged: 0,
        unjudged_ids: [],
        milestones: [],
      },
      ready_unowned: 1,
    };
    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (url) => {
        calls.push(url);
        return jsonResponse(200, payload);
      },
    });

    const health = await client.queueHealth({ stale_days: 7 });
    assert.deepEqual(health, payload);
    assert.equal(calls[0], "http://hub/api/queue-health?stale_days=7");

    await client.queueHealth();
    assert.equal(calls[1], "http://hub/api/queue-health");

    await client.queueHealth({ stale_days: 36_500 });
    assert.equal(calls[2], "http://hub/api/queue-health?stale_days=36500");

    await assert.rejects(() => client.queueHealth({ stale_days: 0 }), HubValidationError);
    await assert.rejects(() => client.queueHealth({ stale_days: 36_501 }), HubValidationError);
    await assert.rejects(
      () => client.queueHealth({ extra: 1 } as never),
      HubValidationError,
    );
    assert.equal(calls.length, 3);

    const badClient = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () => jsonResponse(200, { open: "not-a-number" }),
    });
    await assert.rejects(() => badClient.queueHealth(), HubValidationError);
  });

  it("aborts hanging GET and POST requests after timeoutMs with HubTransportError", async () => {
    const hangingFetch: FetchLike = (_url, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(init.signal!.reason);
        });
      });

    const client = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      timeoutMs: 25,
      fetch: hangingFetch,
    });

    await assert.rejects(
      () => client.platformManifest(),
      (err: unknown) => {
        assert.ok(err instanceof HubTransportError);
        assert.match(err.message, /timed out after 25ms/);
        assert.equal(err.status, undefined);
        return true;
      },
    );

    await assert.rejects(
      () => client.createTask({ title: "slow post" }),
      (err: unknown) => {
        assert.ok(err instanceof HubTransportError);
        assert.match(err.message, /timed out after 25ms/);
        assert.equal(err.status, undefined);
        return true;
      },
    );

    // A fetch implementation that throws a generic AbortError on timeout is
    // still mapped to a timeout HubTransportError.
    const genericAbortClient = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      timeoutMs: 20,
      fetch: (_url, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new DOMException("aborted", "AbortError"));
          });
        }),
    });
    await assert.rejects(
      () => genericAbortClient.listNodes(),
      (err: unknown) => {
        assert.ok(err instanceof HubTransportError);
        assert.match(err.message, /timed out after 20ms/);
        assert.equal(err.status, undefined);
        return true;
      },
    );
  });

  it("disables timeout when timeoutMs is <= 0 or Infinity and rejects NaN", async () => {
    for (const disabled of [0, -1, Infinity]) {
      let seenSignal: AbortSignal | undefined = new AbortController().signal;
      const client = new ControlCenterClient({
        baseUrl: "http://hub",
        bearerToken: "tok",
        timeoutMs: disabled,
        fetch: async (_url, init) => {
          seenSignal = init?.signal;
          return jsonResponse(200, manifest);
        },
      });
      await client.platformManifest();
      assert.equal(seenSignal, undefined, `expected no signal for timeoutMs=${disabled}`);
    }

    assert.throws(
      () =>
        new ControlCenterClient({
          baseUrl: "http://hub",
          bearerToken: "tok",
          timeoutMs: Number.NaN,
        }),
      HubValidationError,
    );
  });

  it("cancels unread response bodies on auth and non-OK errors in GET and POST", async () => {
    const cases: Array<{
      name: string;
      status: number;
      run: (client: ControlCenterClient) => Promise<unknown>;
      errorType: typeof HubAuthError | typeof HubTransportError;
      cancelRejects?: boolean;
    }> = [
      {
        name: "GET 401",
        status: 401,
        run: (c) => c.platformManifest(),
        errorType: HubAuthError,
      },
      {
        name: "GET 403",
        status: 403,
        run: (c) => c.platformManifest(),
        errorType: HubAuthError,
      },
      {
        name: "GET 503",
        status: 503,
        run: (c) => c.platformManifest(),
        errorType: HubTransportError,
      },
      {
        name: "POST 401",
        status: 401,
        run: (c) => c.createTask({ title: "denied" }),
        errorType: HubAuthError,
      },
      {
        name: "POST 403 with rejecting cancel",
        status: 403,
        run: (c) => c.createTask({ title: "forbidden" }),
        errorType: HubAuthError,
        cancelRejects: true,
      },
    ];

    for (const tc of cases) {
      let cancelled = 0;
      const client = new ControlCenterClient({
        baseUrl: "http://hub",
        bearerToken: "tok",
        fetch: async () => ({
          ...jsonResponse(tc.status, { error: "nope" }),
          body: {
            cancel: async () => {
              cancelled += 1;
              if (tc.cancelRejects) {
                throw new Error("stream already closed");
              }
            },
          },
        }),
      });
      await assert.rejects(() => tc.run(client), tc.errorType, tc.name);
      assert.equal(cancelled, 1, `expected body.cancel() once for ${tc.name}`);
    }
  });

  it("surfaces HTTP 202 pending approvals on GET routes as HubApprovalRequiredError", async () => {
    const pendingBody = {
      approval_id: 42,
      code: "approval_required",
      status: "pending",
      tool: "coordination_manage",
      payload: { action: "queue_health", params: {} },
    };
    const gatedClient = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () => jsonResponse(202, pendingBody),
    });

    for (const run of [
      () => gatedClient.queueHealth(),
      () => gatedClient.listRuns(),
      () => gatedClient.getRun("run-1"),
      () => gatedClient.listNodes(),
      () => gatedClient.listSessions(),
    ]) {
      await assert.rejects(run, (err: unknown) => {
        assert.ok(err instanceof HubApprovalRequiredError);
        assert.equal(err.code, "approval_required");
        assert.equal(err.status, 202);
        assert.equal(err.approvalId, 42);
        assert.equal(err.tool, "coordination_manage");
        assert.deepEqual(err.payload, { action: "queue_health", params: {} });
        return true;
      });
    }

    const malformed202 = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () => jsonResponse(202, { status: "weird" }),
    });
    await assert.rejects(() => malformed202.queueHealth(), HubValidationError);
  });

  it("clears the request timeout timer on fast GET and POST responses and failures", async () => {
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    const scheduled: unknown[] = [];
    const cleared: unknown[] = [];
    globalThis.setTimeout = ((...args: Parameters<typeof setTimeout>) => {
      const handle = origSetTimeout(...args);
      scheduled.push(handle);
      return handle;
    }) as typeof setTimeout;
    globalThis.clearTimeout = ((handle: Parameters<typeof clearTimeout>[0]) => {
      cleared.push(handle);
      return origClearTimeout(handle);
    }) as typeof clearTimeout;

    try {
      const okClient = new ControlCenterClient({
        baseUrl: "http://hub",
        bearerToken: "tok",
        timeoutMs: 30_000,
        fetch: async (url) =>
          url.endsWith("/api/tasks")
            ? jsonResponse(201, { id: 91 })
            : jsonResponse(200, manifest),
      });
      await okClient.platformManifest();
      await okClient.createTask({ title: "cleanup check" });

      const errClient = new ControlCenterClient({
        baseUrl: "http://hub",
        bearerToken: "tok",
        timeoutMs: 30_000,
        fetch: async () => jsonResponse(500, { error: "boom" }),
      });
      await assert.rejects(() => errClient.platformManifest(), HubTransportError);
      await assert.rejects(() => errClient.createTask({ title: "err cleanup" }), HubTransportError);

      assert.equal(scheduled.length, 4, "expected one timeout timer per request");
      // Compare by identity and report indices: deepEqual on live Timeout
      // handles walks Node internals and exhausts memory when it fails.
      const uncleared = scheduled.flatMap((handle, i) => (cleared.includes(handle) ? [] : [i]));
      assert.deepEqual(uncleared, [], "every scheduled timer must be cleared in finally");
      assert.equal(cleared.length, scheduled.length, "each timer is cleared exactly once");
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
      for (const handle of scheduled) {
        origClearTimeout(handle as ReturnType<typeof setTimeout>);
      }
    }
  });

  it("handles HTTP 202 pending approvals per POST route", async () => {
    const gatedCancel = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () =>
        jsonResponse(202, {
          approval_id: 55,
          code: "approval_required",
          status: "pending",
          tool: "node_item_cancel",
        }),
    });
    await assert.rejects(() => gatedCancel.cancelNodeSession("nd-abc12345"), (err: unknown) => {
      assert.ok(err instanceof HubApprovalRequiredError);
      assert.equal(err.status, 202);
      assert.equal(err.approvalId, 55);
      assert.equal(err.tool, "node_item_cancel");
      assert.deepEqual(err.payload, {});
      return true;
    });

    const gatedResolve = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () =>
        jsonResponse(202, {
          approval_id: 56,
          code: "approval_required",
          status: "pending",
          tool: "approval_resolve",
          payload: { id: 7, decision: "approve" },
        }),
    });
    await assert.rejects(() => gatedResolve.resolveApproval({ id: 7, decision: "approve" }), (err: unknown) => {
      assert.ok(err instanceof HubApprovalRequiredError);
      assert.equal(err.status, 202);
      assert.equal(err.approvalId, 56);
      assert.equal(err.tool, "approval_resolve");
      assert.deepEqual(err.payload, { id: 7, decision: "approve" });
      return true;
    });

    const malformedPost202 = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async () => jsonResponse(202, { status: "weird" }),
    });
    await assert.rejects(() => malformedPost202.cancelNodeSession("nd-abc12345"), HubValidationError);

    // POST routes whose schemas already model a pending approval return it as
    // a typed value on HTTP 202 (even when the hub includes `code`).
    const writePending = new ControlCenterClient({
      baseUrl: "http://hub",
      bearerToken: "tok",
      fetch: async (url) => {
        if (url.endsWith("/api/tasks")) {
          return jsonResponse(202, {
            approval_id: 61,
            code: "approval_required",
            status: "pending",
            tool: "task_add",
            payload: { title: "gated" },
          });
        }
        if (url.endsWith("/api/action/task")) {
          return jsonResponse(202, {
            approval_id: 62,
            code: "approval_required",
            status: "pending",
            tool: "task_update",
            payload: { id: 1, status: "doing" },
          });
        }
        if (url.endsWith("/api/action/node-session")) {
          return jsonResponse(202, {
            approval_id: 63,
            code: "approval_required",
            status: "pending",
            tool: "node_dispatch",
          });
        }
        return jsonResponse(202, {
          approval_id: 64,
          status: "pending",
          tool: "task_update",
          payload: { id: 1 },
        });
      },
    });
    assert.deepEqual(await writePending.createTask({ title: "gated" }), {
      approval_id: 61,
      status: "pending",
      tool: "task_add",
      payload: { title: "gated" },
    });
    assert.deepEqual(await writePending.updateTask({ id: 1, status: "doing" }), {
      approval_id: 62,
      status: "pending",
      tool: "task_update",
      payload: { id: 1, status: "doing" },
    });
    const started = await writePending.startNodeSession({
      node: "node-1",
      prompt: "hi",
      cwd: "/tmp/repo",
      backend: "codex",
    });
    assert.equal(started.approval_id, 63);
    assert.equal(started.status, "pending");
    const requested = await writePending.requestApproval({ tool: "task_update", payload: { id: 1 } });
    assert.equal(requested.approval_id, 64);
    assert.equal(requested.status, "pending");
  });
});

function runRow(overrides: Record<string, unknown> = {}) {
  return {
    run_id: "run-1-aa",
    kind: "dispatch",
    task_id: 1,
    agent: "worker",
    status: "running",
    outcome: null,
    started_at: "2026-10-19T00:00:00+00:00",
    ended_at: null,
    lease_expires_at: null,
    abandoned: false,
    abandon_reason: null,
    links: {
      self: { kind: "run", id: "run-1-aa", uri: "unified-agent://runs/run-1-aa" },
      task: { kind: "task", id: "1", uri: "unified-agent://tasks/1" },
      delegation: null,
      evidence: [],
    },
    ...overrides,
  };
}
