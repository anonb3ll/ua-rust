/**
 * Streaming SSE reads: `notifications/progress` reaches `onProgress` as each
 * frame arrives, not after the whole response body. Covers the incremental
 * parser (split UTF-8, split CRLF, multi-line data, comments, EOF without a
 * closing blank line), progress-token matching, reader release on success,
 * error and cancellation, the request timeout during body reads, 404 session
 * recovery, and the buffered fallback for injected fetches without a body.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { HubTransportError } from "../src/errors.ts";
import {
  HubTransport,
  MCP_PROTOCOL_VERSION,
  SseFrameParser,
  decodeSseFrames,
  type FetchBodyReader,
  type FetchLike,
  type HubProgressEvent,
} from "../src/hub.ts";

type JsonRpcBody = {
  method?: string;
  id?: number;
  params?: Record<string, unknown>;
};

type FetchResult = Awaited<ReturnType<FetchLike>>;

const encoder = new TextEncoder();

function frame(message: unknown): string {
  return `data: ${JSON.stringify(message)}\n\n`;
}

function progress(token: unknown, value: number, message?: string): string {
  const params: Record<string, unknown> = { progressToken: token, progress: value, total: 3 };
  if (message !== undefined) params.message = message;
  return frame({ jsonrpc: "2.0", method: "notifications/progress", params });
}

function result(id: unknown, structured: Record<string, unknown>): string {
  return frame({ jsonrpc: "2.0", id, result: { structuredContent: structured } });
}

function tokenOf(body: JsonRpcBody): unknown {
  return (body.params?._meta as { progressToken?: unknown } | undefined)?.progressToken;
}

/** A readable byte stream the test feeds by hand, recording cancellation. */
function pushStream() {
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  const cancelled: unknown[] = [];
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      controller = c;
    },
    cancel(reason) {
      cancelled.push(reason);
    },
  });
  return {
    stream,
    cancelled,
    send(chunk: string | Uint8Array) {
      controller.enqueue(typeof chunk === "string" ? encoder.encode(chunk) : chunk);
    },
    close() {
      controller.close();
    },
  };
}

/** An SSE response whose `text()` must not be used: the body is streamed. */
function streamingResponse(stream: ReadableStream<Uint8Array>): FetchResult {
  return {
    ok: true,
    status: 200,
    headers: {
      get: (name: string) => (name.toLowerCase() === "content-type" ? "text/event-stream" : null),
    },
    text: async () => {
      throw new Error("text() must not be called when the body is readable");
    },
    body: stream,
  };
}

/** A buffered SSE response, as an injected fetch without a body returns. */
function bufferedResponse(text: string, extra: Partial<FetchResult> = {}): FetchResult {
  return {
    ok: true,
    status: 200,
    headers: {
      get: (name: string) => (name.toLowerCase() === "content-type" ? "text/event-stream" : null),
    },
    text: async () => text,
    ...extra,
  };
}

/**
 * A hub fake: answers the handshake (a fresh session id per initialize) and
 * cancellation notifications, and hands `tools/call` to the test.
 */
function hubFetch(
  onToolCall: (body: JsonRpcBody, sessionId: string | undefined) => Promise<FetchResult>,
  log: string[] = [],
): FetchLike {
  let sessions = 0;
  return async (_url, init) => {
    const body = (init?.body ? JSON.parse(init.body) : {}) as JsonRpcBody;
    log.push(body.method ?? "?");
    if (body.method === "initialize") {
      sessions += 1;
      const sid = `sess-${sessions}`;
      return {
        ok: true,
        status: 200,
        headers: { get: (n: string) => (n.toLowerCase() === "mcp-session-id" ? sid : null) },
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {} },
          }),
      };
    }
    if (body.method === "notifications/initialized" || body.method === "notifications/cancelled") {
      return { ok: true, status: 202, headers: { get: () => null }, text: async () => "" };
    }
    if (body.method === "tools/call") {
      return onToolCall(body, init?.headers?.["mcp-session-id"]);
    }
    throw new Error(`unexpected ${body.method}`);
  };
}

function transportWith(fetch: FetchLike, requestTimeoutMs?: number): HubTransport {
  return new HubTransport({
    url: "http://hub/mcp",
    bearerToken: "tok",
    fetch,
    ...(requestTimeoutMs !== undefined ? { requestTimeoutMs } : {}),
  });
}

/** Resolves on the next progress event, so a test can wait for one. */
function progressRecorder() {
  const events: HubProgressEvent[] = [];
  let waiters: Array<() => void> = [];
  return {
    events,
    onProgress: (event: HubProgressEvent) => {
      events.push(event);
      const pending = waiters;
      waiters = [];
      for (const w of pending) w();
    },
    next(): Promise<void> {
      return new Promise((resolve) => waiters.push(resolve));
    },
  };
}

describe("SSE progress streaming", () => {
  it("fires onProgress before the final response arrives", { timeout: 5000 }, async () => {
    const s = pushStream();
    let callId: unknown;
    let token: unknown;
    const transport = transportWith(
      hubFetch(async (body) => {
        callId = body.id;
        token = tokenOf(body);
        s.send(progress(token, 1, "step 1"));
        // A native Response, as the global fetch returns it.
        return new Response(s.stream, {
          status: 200,
          headers: { "content-type": "text/event-stream" },
        }) as unknown as FetchResult;
      }),
    );
    const rec = progressRecorder();
    let settled = false;
    const firstProgress = rec.next();
    const call = transport
      .callTool("long_running_tool", {}, { onProgress: rec.onProgress })
      .finally(() => {
        settled = true;
      });

    await firstProgress;
    assert.equal(settled, false, "the call must still be pending when progress fires");
    assert.deepEqual(rec.events, [{ progress: 1, total: 3, message: "step 1" }]);

    const secondProgress = rec.next();
    s.send(progress(token, 2));
    await secondProgress;
    assert.equal(settled, false);

    s.send(result(callId, { done: true }));
    s.close();
    assert.deepEqual(await call, { done: true });
    assert.equal(rec.events.length, 2);
    assert.equal(s.stream.locked, false, "the reader lock is released on completion");
    assert.deepEqual(s.cancelled, [], "a fully read body is not cancelled");
  });

  it("decodes a multibyte UTF-8 message split across chunks", async () => {
    const message = "café — ✓ 🚀 ok";
    let token: unknown;
    const transport = transportWith(
      hubFetch(async (body) => {
        token = tokenOf(body);
        const bytes = encoder.encode(progress(token, 1, message) + result(body.id, { ok: true }));
        const s = pushStream();
        // One byte per chunk splits every multibyte sequence.
        for (const byte of bytes) s.send(new Uint8Array([byte]));
        s.close();
        return streamingResponse(s.stream);
      }),
    );
    const rec = progressRecorder();
    assert.deepEqual(await transport.callTool("t", {}, { onProgress: rec.onProgress }), { ok: true });
    assert.deepEqual(rec.events, [{ progress: 1, total: 3, message }]);
  });

  it("handles CRLF line endings split between chunks", async () => {
    const transport = transportWith(
      hubFetch(async (body) => {
        const text = (progress(tokenOf(body), 1, "crlf") + result(body.id, { ok: true })).replace(
          /\n/g,
          "\r\n",
        );
        const s = pushStream();
        // Cut right after every \r, so each \r\n straddles a chunk boundary.
        for (const part of text.split(/(?<=\r)/)) s.send(part);
        s.close();
        return streamingResponse(s.stream);
      }),
    );
    const rec = progressRecorder();
    assert.deepEqual(await transport.callTool("t", {}, { onProgress: rec.onProgress }), { ok: true });
    assert.deepEqual(rec.events, [{ progress: 1, total: 3, message: "crlf" }]);
  });

  it("joins multi-line data, ignores comments and other fields, and reads a final frame without a closing blank line", async () => {
    const transport = transportWith(
      hubFetch(async (body) => {
        const token = JSON.stringify(tokenOf(body));
        const s = pushStream();
        s.send(": keepalive\r\n");
        s.send("event: message\nid: 7\nretry: 1000\n");
        s.send('data: {"jsonrpc":"2.0",\n');
        s.send('data: "method":"notifications/progress",\n');
        s.send(`data:"params":{"progressToken":${token},"progress":1,"message":"multi"}}\n`);
        s.send("\n: another comment\n\n");
        // The response frame ends at EOF with no trailing newline at all.
        s.send(`data: {"jsonrpc":"2.0","id":${body.id},"result":{"structuredContent":{"ok":true}}}`);
        s.close();
        return streamingResponse(s.stream);
      }),
    );
    const rec = progressRecorder();
    assert.deepEqual(await transport.callTool("t", {}, { onProgress: rec.onProgress }), { ok: true });
    assert.deepEqual(rec.events, [{ progress: 1, total: null, message: "multi" }]);
  });

  it("rejects a malformed frame, cancels the reader and releases it, even if the stream stays open", { timeout: 5000 }, async () => {
    const s = pushStream();
    const transport = transportWith(
      hubFetch(async (body) => {
        s.send(progress(tokenOf(body), 1, "before"));
        s.send("data: {not json\n\n");
        // The stream is never closed.
        return streamingResponse(s.stream);
      }),
    );
    const rec = progressRecorder();
    await assert.rejects(
      () => transport.callTool("t", {}, { onProgress: rec.onProgress }),
      (err: unknown) => {
        assert.ok(err instanceof HubTransportError);
        assert.match(err.message, /malformed JSON-RPC/);
        assert.equal(err.status, 200);
        assert.ok(err.cause instanceof SyntaxError);
        return true;
      },
    );
    assert.deepEqual(rec.events, [{ progress: 1, total: 3, message: "before" }]);
    assert.equal(s.cancelled.length, 1, "the reader is cancelled");
    assert.equal(s.stream.locked, false, "the reader lock is released");
  });

  it("drops progress frames naming another request's token", async () => {
    const transport = transportWith(
      hubFetch(async (body) => {
        const token = tokenOf(body);
        const s = pushStream();
        s.send(progress(9999, 1, "other numeric token"));
        s.send(progress("other-request", 1, "other string token"));
        s.send(
          frame({
            jsonrpc: "2.0",
            method: "notifications/progress",
            params: { progress: 2, message: "no token, same stream" },
          }),
        );
        s.send(progress(token, 3, "mine"));
        s.send(frame({ jsonrpc: "2.0", method: "notifications/message", params: { data: "log" } }));
        s.send(result(body.id, { ok: true }));
        s.close();
        return streamingResponse(s.stream);
      }),
    );
    const rec = progressRecorder();
    assert.deepEqual(await transport.callTool("t", {}, { onProgress: rec.onProgress }), { ok: true });
    assert.deepEqual(rec.events, [
      { progress: 2, total: null, message: "no token, same stream" },
      { progress: 3, total: 3, message: "mine" },
    ]);
  });

  it("rejects a stream that ends with no data frame", async () => {
    const transport = transportWith(
      hubFetch(async () => {
        const s = pushStream();
        s.send(": only a comment\n\n");
        s.close();
        return streamingResponse(s.stream);
      }),
    );
    await assert.rejects(
      () => transport.callTool("t"),
      (err: unknown) => {
        assert.ok(err instanceof HubTransportError);
        assert.match(err.message, /malformed JSON-RPC/);
        assert.match(String((err.cause as Error | undefined)?.message), /no data frame/);
        return true;
      },
    );
  });

  it("treats a progress-only stream (no final result) exactly as the buffered path does", async () => {
    const bodyFor = (body: JsonRpcBody) =>
      progress(tokenOf(body), 1, "a") + progress(tokenOf(body), 2, "b");
    const streamed = transportWith(
      hubFetch(async (body) => {
        const s = pushStream();
        s.send(bodyFor(body));
        s.close();
        return streamingResponse(s.stream);
      }),
    );
    const buffered = transportWith(hubFetch(async (body) => bufferedResponse(bodyFor(body))));
    const streamedRec = progressRecorder();
    const bufferedRec = progressRecorder();
    const streamedResult = await streamed.callTool("t", {}, { onProgress: streamedRec.onProgress });
    const bufferedResult = await buffered.callTool("t", {}, { onProgress: bufferedRec.onProgress });
    assert.deepEqual(streamedResult, bufferedResult);
    assert.deepEqual(streamedRec.events, bufferedRec.events);
    assert.equal(streamedRec.events.length, 2);
  });

  it("caller cancellation mid-stream cancels and releases the reader and notifies the hub", { timeout: 5000 }, async () => {
    const s = pushStream();
    const log: string[] = [];
    const transport = transportWith(
      hubFetch(async (body) => {
        s.send(progress(tokenOf(body), 1, "working"));
        // No more data: the read stays pending until the caller aborts.
        return streamingResponse(s.stream);
      }, log),
    );
    const rec = progressRecorder();
    const controller = new AbortController();
    const firstProgress = rec.next();
    const call = transport.callTool("t", {}, { onProgress: rec.onProgress, signal: controller.signal });
    await firstProgress;
    controller.abort();
    await assert.rejects(call, (err: unknown) => {
      assert.equal((err as { name?: string }).name, "AbortError");
      return true;
    });
    assert.equal(s.cancelled.length, 1, "the reader is cancelled");
    assert.equal(s.stream.locked, false, "the reader lock is released");
    // The cancellation notification is sent asynchronously.
    await new Promise((resolve) => setImmediate(resolve));
    assert.ok(log.includes("notifications/cancelled"), `log: ${log.join(",")}`);
  });

  it("the request timeout bounds a stalled body read", { timeout: 5000 }, async () => {
    const s = pushStream();
    let toolCalls = 0;
    const transport = transportWith(
      hubFetch(async (body) => {
        toolCalls += 1;
        s.send(progress(tokenOf(body), 1, "then silence"));
        return streamingResponse(s.stream);
      }),
      50,
    );
    const rec = progressRecorder();
    await assert.rejects(
      () => transport.callTool("t", {}, { onProgress: rec.onProgress }),
      (err: unknown) => {
        assert.ok(err instanceof HubTransportError);
        assert.match(err.message, /timed out after 50ms/);
        assert.equal(err.status, undefined);
        return true;
      },
    );
    assert.equal(rec.events.length, 1);
    assert.equal(toolCalls, 1, "a call without an idempotency key is not retried");
    assert.equal(s.cancelled.length, 1);
    assert.equal(s.stream.locked, false);
  });

  it("recovers an expired session (404) and streams the retried call", async () => {
    const log: string[] = [];
    const sessionsSeen: Array<string | undefined> = [];
    let toolCalls = 0;
    const transport = transportWith(
      hubFetch(async (body, sessionId) => {
        toolCalls += 1;
        sessionsSeen.push(sessionId);
        if (toolCalls === 1) {
          return { ok: false, status: 404, headers: { get: () => null }, text: async () => "expired" };
        }
        const s = pushStream();
        s.send(progress(tokenOf(body), 1, "after recovery"));
        s.send(result(body.id, { ok: true }));
        s.close();
        return streamingResponse(s.stream);
      }, log),
    );
    const rec = progressRecorder();
    assert.deepEqual(await transport.callTool("t", {}, { onProgress: rec.onProgress }), { ok: true });
    assert.deepEqual(sessionsSeen, ["sess-1", "sess-2"]);
    assert.equal(log.filter((m) => m === "initialize").length, 2);
    assert.deepEqual(rec.events, [{ progress: 1, total: 3, message: "after recovery" }]);
  });

  it("falls back to text() for an injected fetch without a readable body", async () => {
    for (const extra of [{}, { body: null }, { body: { cancel: () => undefined } }]) {
      const transport = transportWith(
        hubFetch(async (body) =>
          bufferedResponse(progress(tokenOf(body), 1, "buffered") + result(body.id, { ok: true }), extra),
        ),
      );
      const rec = progressRecorder();
      assert.deepEqual(await transport.callTool("t", {}, { onProgress: rec.onProgress }), { ok: true });
      assert.deepEqual(rec.events, [{ progress: 1, total: 3, message: "buffered" }]);
    }
  });

  it("reads a structural reader and releases it without cancelling at end of stream", async () => {
    let released = 0;
    let cancelled = 0;
    const transport = transportWith(
      hubFetch(async (body) => {
        const chunks = [progress(tokenOf(body), 1, "custom"), result(body.id, { ok: true })].map((c) =>
          encoder.encode(c),
        );
        const reader: FetchBodyReader = {
          read: async () => {
            const value = chunks.shift();
            return value ? { done: false, value } : { done: true };
          },
          cancel: async () => {
            cancelled += 1;
          },
          releaseLock: () => {
            released += 1;
          },
        };
        return { ...streamingResponse(new ReadableStream()), body: { getReader: () => reader } };
      }),
    );
    const rec = progressRecorder();
    assert.deepEqual(await transport.callTool("t", {}, { onProgress: rec.onProgress }), { ok: true });
    assert.deepEqual(rec.events, [{ progress: 1, total: 3, message: "custom" }]);
    assert.equal(released, 1);
    assert.equal(cancelled, 0);
  });

  it("keeps the JSON response path unchanged when a body is readable", async () => {
    const transport = transportWith(
      hubFetch(async (body) => ({
        ok: true,
        status: 200,
        headers: { get: (n: string) => (n.toLowerCase() === "content-type" ? "application/json" : null) },
        text: async () =>
          JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { structuredContent: { json: true } } }),
        body: {
          getReader: () => {
            throw new Error("a JSON response must not be streamed");
          },
        },
      })),
    );
    assert.deepEqual(await transport.callTool("t"), { json: true });
  });
});

describe("SSE abort and onProgress errors", () => {
  /** Rejects with the AbortError a bare `controller.abort()` produces. */
  const isAbort = (err: unknown) => {
    assert.equal((err as { name?: string }).name, "AbortError");
    return true;
  };

  /** A structural reader over fixed chunks, counting reads, cancels and releases. */
  function countingReader(chunks: string[]) {
    const queue = chunks.map((c) => encoder.encode(c));
    const counts = { reads: 0, cancelled: 0, released: 0 };
    const reader: FetchBodyReader = {
      read: async () => {
        counts.reads += 1;
        const value = queue.shift();
        return value ? { done: false, value } : { done: true };
      },
      cancel: async () => {
        counts.cancelled += 1;
      },
      releaseLock: () => {
        counts.released += 1;
      },
    };
    return { reader, counts };
  }

  it("abort() inside onProgress stops delivery and rejects, though more chunks and EOF are queued", { timeout: 5000 }, async () => {
    const s = pushStream();
    const controller = new AbortController();
    const transport = transportWith(
      hubFetch(async (body) => {
        const token = tokenOf(body);
        // Everything is queued before the body is read: two frames in one
        // chunk, another chunk, the result, and end of stream.
        s.send(progress(token, 1, "first") + progress(token, 2, "same chunk"));
        s.send(progress(token, 3, "next chunk"));
        s.send(result(body.id, { ok: true }));
        s.close();
        return streamingResponse(s.stream);
      }),
    );
    const events: HubProgressEvent[] = [];
    await assert.rejects(
      transport.callTool(
        "t",
        {},
        {
          signal: controller.signal,
          onProgress: (event) => {
            events.push(event);
            controller.abort();
          },
        },
      ),
      isAbort,
    );
    assert.deepEqual(events, [{ progress: 1, total: 3, message: "first" }]);
    assert.equal(s.cancelled.length, 1, "the reader is cancelled");
    assert.equal(s.stream.locked, false, "the reader lock is released");
  });

  it("abort() inside onProgress rejects on the buffered path too", async () => {
    const controller = new AbortController();
    const transport = transportWith(
      hubFetch(async (body) =>
        bufferedResponse(
          progress(tokenOf(body), 1, "first") +
            progress(tokenOf(body), 2, "second") +
            result(body.id, { ok: true }),
        ),
      ),
    );
    const events: HubProgressEvent[] = [];
    await assert.rejects(
      transport.callTool(
        "t",
        {},
        {
          signal: controller.signal,
          onProgress: (event) => {
            events.push(event);
            controller.abort();
          },
        },
      ),
      isAbort,
    );
    assert.equal(events.length, 1);
  });

  it("a timeout that fired before the body is read fails the call, though the whole body is queued", { timeout: 5000 }, async () => {
    let counts!: ReturnType<typeof countingReader>["counts"];
    const transport = transportWith(
      hubFetch(async (body) => {
        // The fake ignores the signal and answers after the timeout.
        await new Promise((resolve) => setTimeout(resolve, 80));
        const r = countingReader([progress(tokenOf(body), 1, "late"), result(body.id, { ok: true })]);
        counts = r.counts;
        return { ...streamingResponse(new ReadableStream()), body: { getReader: () => r.reader } };
      }),
      20,
    );
    const rec = progressRecorder();
    await assert.rejects(
      () => transport.callTool("t", {}, { onProgress: rec.onProgress }),
      (err: unknown) => {
        assert.ok(err instanceof HubTransportError);
        assert.match(err.message, /timed out after 20ms/);
        return true;
      },
    );
    assert.deepEqual(rec.events, []);
    assert.equal(counts.reads, 0, "no chunk is read after the timeout");
    assert.equal(counts.cancelled, 1);
    assert.equal(counts.released, 1);
  });

  it("a caller abort before the body is read fails the call, though the stream has ended", async () => {
    const s = pushStream();
    const controller = new AbortController();
    const transport = transportWith(
      hubFetch(async (body) => {
        s.send(progress(tokenOf(body), 1, "queued"));
        s.send(result(body.id, { ok: true }));
        s.close();
        controller.abort();
        return streamingResponse(s.stream);
      }),
    );
    const rec = progressRecorder();
    await assert.rejects(
      transport.callTool("t", {}, { onProgress: rec.onProgress, signal: controller.signal }),
      isAbort,
    );
    assert.deepEqual(rec.events, []);
    assert.equal(s.stream.locked, false);
  });

  it("an error thrown by onProgress reaches the caller unchanged and cancels the reader", { timeout: 5000 }, async () => {
    const boom = new Error("caller bug");
    const s = pushStream();
    const transport = transportWith(
      hubFetch(async (body) => {
        s.send(progress(tokenOf(body), 1, "first"));
        s.send(progress(tokenOf(body), 2, "second"));
        // The stream stays open.
        return streamingResponse(s.stream);
      }),
    );
    let calls = 0;
    await assert.rejects(
      transport.callTool(
        "t",
        {},
        {
          onProgress: () => {
            calls += 1;
            throw boom;
          },
        },
      ),
      (err: unknown) => {
        assert.equal(err, boom);
        return true;
      },
    );
    assert.equal(calls, 1);
    assert.equal(s.cancelled.length, 1, "the reader is cancelled");
    assert.equal(s.stream.locked, false, "the reader lock is released");

    const buffered = transportWith(
      hubFetch(async (body) =>
        bufferedResponse(progress(tokenOf(body), 1, "x") + result(body.id, { ok: true })),
      ),
    );
    const throwBoom = () => {
      throw boom;
    };
    await assert.rejects(
      buffered.callTool("t", {}, { onProgress: throwBoom }),
      (err: unknown) => {
        assert.equal(err, boom);
        return true;
      },
    );
  });
});

describe("SseFrameParser", () => {
  it("yields the same frames as decodeSseFrames for every chunk size", () => {
    const text = [
      ": comment\r\n",
      "event: message\r\n",
      'data: {"jsonrpc":"2.0","method":"notifications/progress",\r\n',
      'data: "params":{"progress":1,"message":"é ✓"}}\r\n',
      "\r\n",
      "\n",
      'data:{"jsonrpc":"2.0","id":3,"result":{"ok":true}}\n',
      "\n",
      'data: {"jsonrpc":"2.0","id":4,"result":{"last":true}}',
    ].join("");
    const whole = decodeSseFrames(text);
    assert.equal(whole.length, 3);
    for (let size = 1; size <= text.length; size++) {
      const frames: unknown[] = [];
      const parser = new SseFrameParser((f) => frames.push(f));
      for (let i = 0; i < text.length; i += size) parser.push(text.slice(i, i + size));
      parser.end();
      assert.deepEqual(frames, whole, `chunk size ${size}`);
    }
  });

  it("resumes after a throwing onFrame without emitting earlier frames again", () => {
    const a = 'data: {"id":1,"result":"a"}\n\n';
    const b = 'data: {"id":2,"result":"b"}\n\n';
    const c = 'data: {"id":3,"result":"c"}\n\n';
    const seen: unknown[] = [];
    const parser = new SseFrameParser((f) => {
      seen.push(f.id);
      if (f.id === 1) throw new Error("callback failed");
    });
    assert.throws(() => parser.push(a + b), /callback failed/);
    parser.push(c);
    parser.end();
    assert.deepEqual(seen, [1, 2, 3]);
  });
});
