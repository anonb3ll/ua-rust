import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  HubTransport,
  decodeRpc,
  unwrapToolResult,
  type FetchLike,
} from "../src/hub.ts";
import { HubAuthError, HubRpcError, HubTransportError } from "../src/errors.ts";

describe("HubTransport helpers", () => {
  it("decodes SSE-framed JSON-RPC", () => {
    const message = decodeRpc(
      { get: () => "text/event-stream" },
      'event: message\ndata: {"jsonrpc":"2.0","id":2,"result":{"ok":true}}\n\n',
    );
    assert.deepEqual(message.result, { ok: true });
  });

  it("decodes multi-frame SSE and surfaces tool-error text", () => {
    const message = decodeRpc(
      { get: () => "text/event-stream" },
      [
        'event: message',
        'data: {"jsonrpc":"2.0","id":2,"result":{"ok":true}}',
        "",
      ].join("\n"),
    );
    assert.deepEqual(message.result, { ok: true });

    assert.throws(
      () =>
        unwrapToolResult({
          isError: true,
          content: [{ type: "text", text: "denied by policy" }],
        }),
      (err: unknown) => {
        assert.ok(err instanceof HubRpcError);
        assert.equal(err.message, "denied by policy");
        return true;
      },
    );
  });

  it("unwraps structuredContent and text JSON blocks", () => {
    assert.deepEqual(unwrapToolResult({ structuredContent: { tasks: [] } }), {
      tasks: [],
    });
    assert.deepEqual(
      unwrapToolResult({
        content: [{ type: "text", text: '{"id":1}' }],
      }),
      { id: 1 },
    );
  });

  it("handshakes then calls tools with session + bearer headers", async () => {
    const calls: Array<{ body?: string; headers?: Record<string, string> }> = [];
    const fetchMock: FetchLike = async (_url, init) => {
      calls.push({ body: init?.body, headers: init?.headers });
      const body = init?.body ? JSON.parse(init.body) : {};
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: {
            get: (name: string) =>
              name.toLowerCase() === "mcp-session-id" ? "sess-test-1" : null,
          },
          text: async () =>
            JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: { protocolVersion: "2025-06-18" },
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
        assert.equal(init?.headers?.["mcp-session-id"], "sess-test-1");
        assert.equal(init?.headers?.Authorization, "Bearer tok-secret");
        return {
          ok: true,
          status: 200,
          headers: { get: () => "application/json" },
          text: async () =>
            JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: {
                structuredContent: { tasks: [{ id: 1, title: "x", status: "open" }] },
              },
            }),
        };
      }
      throw new Error(`unexpected method ${body.method}`);
    };

    const transport = new HubTransport({
      url: "http://127.0.0.1:8765/mcp",
      bearerToken: "tok-secret",
      fetch: fetchMock,
    });
    const result = await transport.callTool("task_list", { status: "open" });
    assert.deepEqual(result, { tasks: [{ id: 1, title: "x", status: "open" }] });
    assert.equal(transport.mcpSessionId, "sess-test-1");
    assert.ok(calls.some((c) => c.body?.includes("initialize")));
  });

  it("surfaces 401 as HubAuthError without falling back", async () => {
    const transport = new HubTransport({
      url: "http://127.0.0.1:8765/mcp",
      bearerToken: "bad",
      fetch: async () => ({
        ok: false,
        status: 401,
        headers: { get: () => null },
        text: async () => "unauthorized",
      }),
    });
    await assert.rejects(() => transport.ensureSession(), HubAuthError);
  });

  it("cancels an in-flight request with an idempotent MCP notification", async () => {
    const methods: string[] = [];
    const fetchMock: FetchLike = async (_url, init) => {
      const body = init?.body ? JSON.parse(init.body) : {};
      methods.push(body.method);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: { get: (name: string) => name.toLowerCase() === "mcp-session-id" ? "sess-1" : null },
          text: async () => JSON.stringify({ result: { protocolVersion: "2025-06-18" } }),
        };
      }
      if (body.method === "notifications/initialized" || body.method === "notifications/cancelled") {
        return { ok: true, status: 202, headers: { get: () => null }, text: async () => "" };
      }
      throw new Error(`unexpected method ${body.method}`);
    };
    const transport = new HubTransport({ url: "http://127.0.0.1:8765/mcp", bearerToken: "tok", fetch: fetchMock });
    await transport.cancel(7);
    await transport.cancel(7);
    assert.deepEqual(methods, ["initialize", "notifications/initialized", "notifications/cancelled", "notifications/cancelled"]);
    await assert.rejects(() => transport.cancel(0), HubTransportError);
  });

  it("blocks concurrent callers until notifications/initialized completes (#2945)", async () => {
    const order: string[] = [];
    let releaseInitialized!: () => void;
    const initializedGate = new Promise<void>((resolve) => {
      releaseInitialized = resolve;
    });

    const fetchMock: FetchLike = async (_url, init) => {
      const body = init?.body ? JSON.parse(init.body) : {};
      const sid = init?.headers?.["mcp-session-id"];
      order.push(`${body.method}:${sid ?? "none"}`);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: { get: (n: string) => (n.toLowerCase() === "mcp-session-id" ? "sess-init" : null) },
          text: async () => JSON.stringify({ result: { protocolVersion: "2025-06-18" } }),
        };
      }
      if (body.method === "notifications/initialized") {
        await initializedGate;
        return { ok: true, status: 202, headers: { get: () => null }, text: async () => "" };
      }
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] },
          }),
      };
    };

    const transport = new HubTransport({ url: "http://127.0.0.1:8765/mcp", bearerToken: "tok", fetch: fetchMock });
    const p1 = transport.callTool("task_list", {});
    // Wait a tick so initialize has completed and notifications/initialized is in flight.
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(transport.mcpSessionId, null, "sessionId must stay null while notifications/initialized is pending");
    const p2 = transport.callTool("task_list", {});
    await new Promise((r) => setTimeout(r, 15));
    assert.deepEqual(order, ["initialize:none", "notifications/initialized:sess-init"]);

    releaseInitialized();
    await Promise.all([p1, p2]);
    assert.equal(transport.mcpSessionId, "sess-init");
    assert.deepEqual(order, [
      "initialize:none",
      "notifications/initialized:sess-init",
      "tools/call:sess-init",
      "tools/call:sess-init",
    ]);
  });

  it("does not clobber a freshly recovered session when a second stale-session 404 arrives (#2945)", async () => {
    let initCount = 0;
    let releaseSecond404!: () => void;
    const second404Gate = new Promise<void>((resolve) => {
      releaseSecond404 = resolve;
    });
    let s1Calls = 0;

    const fetchMock: FetchLike = async (_url, init) => {
      const body = init?.body ? JSON.parse(init.body) : {};
      const sid = init?.headers?.["mcp-session-id"];
      if (body.method === "initialize") {
        initCount += 1;
        const nextSid = `sess-${initCount}`;
        return {
          ok: true,
          status: 200,
          headers: { get: (n: string) => (n.toLowerCase() === "mcp-session-id" ? nextSid : null) },
          text: async () => JSON.stringify({ result: { protocolVersion: "2025-06-18" } }),
        };
      }
      if (body.method === "notifications/initialized") {
        return { ok: true, status: 202, headers: { get: () => null }, text: async () => "" };
      }
      if (sid === "sess-1") {
        s1Calls += 1;
        if (s1Calls === 2) {
          await second404Gate;
        }
        return { ok: false, status: 404, headers: { get: () => null }, text: async () => "expired" };
      }
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ sid }) }] },
          }),
      };
    };

    const transport = new HubTransport({ url: "http://127.0.0.1:8765/mcp", bearerToken: "tok", fetch: fetchMock });
    await transport.ensureSession();
    assert.equal(transport.mcpSessionId, "sess-1");

    const p1 = transport.callTool("task_list", {});
    const p2 = transport.callTool("task_list", {});
    const r1 = await p1;
    assert.deepEqual(r1, { sid: "sess-2" });
    assert.equal(transport.mcpSessionId, "sess-2");

    // Now the delayed 404 for sess-1 arrives: it must reuse sess-2 instead of clobbering it.
    releaseSecond404();
    const r2 = await p2;
    assert.deepEqual(r2, { sid: "sess-2" });
    assert.equal(transport.mcpSessionId, "sess-2");
    assert.equal(initCount, 2, "must not open a third session");
  });

  it("wraps mid-body response.text() errors and generic AbortError timeouts as retryable HubTransportError (#2945)", async () => {
    let toolCalls = 0;
    const fetchMock: FetchLike = async (_url, init) => {
      const body = init?.body ? JSON.parse(init.body) : {};
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: { get: (n: string) => (n.toLowerCase() === "mcp-session-id" ? "sess-t" : null) },
          text: async () => JSON.stringify({ result: { protocolVersion: "2025-06-18" } }),
        };
      }
      if (body.method === "notifications/initialized") {
        return { ok: true, status: 202, headers: { get: () => null }, text: async () => "" };
      }
      toolCalls += 1;
      if (toolCalls === 1) {
        // Mid-body disconnect throws a raw TypeError from response.text().
        return {
          ok: true,
          status: 200,
          headers: { get: () => "application/json" },
          text: async () => {
            throw new TypeError("body stream terminated");
          },
        };
      }
      if (toolCalls === 2) {
        // Fetch that rejects with a generic DOMException("AbortError") on timeout.
        return await new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new DOMException("The operation was aborted.", "AbortError"));
          });
        });
      }
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ ok: true, attempt: toolCalls }) }] },
          }),
      };
    };

    const transport = new HubTransport({
      url: "http://127.0.0.1:8765/mcp",
      bearerToken: "tok",
      fetch: fetchMock,
      requestTimeoutMs: 25,
    });
    const res = await transport.callTool("task_list", {}, { retryable: true, maxAttempts: 3, retryBaseMs: 5 });
    assert.deepEqual(res, { ok: true, attempt: 3 });
    assert.equal(toolCalls, 3);
  });
});
