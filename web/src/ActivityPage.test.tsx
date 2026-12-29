import { QueryClientProvider } from "@tanstack/react-query";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  ACTIVITY_CHANNEL_PRESETS,
  connectActivityStream,
  formatActivityOriginator,
  parseActivitySearch,
  SseParser,
  validateActivitySearch,
} from "./activity";
import { ActivityPage } from "./ActivityPage";
import { createQueryClient } from "./router";

interface RecordedToolCall {
  tool: string;
  args: Record<string, unknown>;
}

interface RecordedStreamReq {
  url: string;
  lastEventId: string | null;
}

class ControllableSseStream {
  private controller: ReadableStreamDefaultController<Uint8Array> | null = null;
  private encoder = new TextEncoder();
  readonly body: ReadableStream<Uint8Array>;

  constructor() {
    this.body = new ReadableStream<Uint8Array>({
      start: (c) => {
        this.controller = c;
      },
    });
  }

  push(text: string) {
    this.controller?.enqueue(this.encoder.encode(text));
  }

  close() {
    this.controller?.close();
  }
}

let toolCalls: RecordedToolCall[];
let streamReqs: RecordedStreamReq[];
let activeStreams: ControllableSseStream[];
let backfillResp: () => [number, unknown];
let verifyResp: () => [number, unknown];
let streamHandler: (url: string, headers: Headers) => Response;

beforeEach(() => {
  toolCalls = [];
  streamReqs = [];
  activeStreams = [];

  backfillResp = () => [
    200,
    {
      events: [
        {
          seq: 10,
          channel: "agent.task.created",
          originator: "builder-1",
          created_at: "2026-12-27T10:00:00Z",
          payload: { task_id: 1, api_key: "super-secret-value" },
        },
        {
          seq: 11,
          channel: "agent.task.updated",
          originator: "builder-1",
          created_at: "2026-12-27T10:01:00Z",
          payload: { task_id: 1, status: "doing" },
        },
      ],
      seq_cursor: 11,
    },
  ];
  verifyResp = () => [200, { ok: true, checked: 42 }];
  streamHandler = () => {
    const sse = new ControllableSseStream();
    activeStreams.push(sse);
    return new Response(sse.body, {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    });
  };

  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") {
      return Response.json({
        identity: "operator",
        kind: "human",
        verified: true,
        auth: "cookie",
        csrf_token: "csrf-act-1",
      });
    }
    if (url.startsWith("/api/tools/")) {
      const tool = decodeURIComponent(url.replace("/api/tools/", ""));
      const args = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      toolCalls.push({ tool, args });
      if (tool === "event_log_query") {
        const [status, body] = backfillResp();
        return Response.json(body, { status });
      }
      if (tool === "event_log_verify") {
        const [status, body] = verifyResp();
        return Response.json(body, { status });
      }
      return Response.json({ message: `unexpected ${tool}` }, { status: 404 });
    }
    if (url.startsWith("/api/events/stream")) {
      const headers = new Headers(init?.headers);
      streamReqs.push({ url, lastEventId: headers.get("last-event-id") });
      return streamHandler(url, headers);
    }
    return Response.json({ message: "not found" }, { status: 404 });
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function renderActivity(initialPath = "/activity") {
  const client = createQueryClient({ retry: false });
  const root = createRootRoute({ component: () => <Outlet /> });
  const route = createRoute({
    getParentRoute: () => root,
    path: "/activity",
    validateSearch: (raw: Record<string, unknown>) => validateActivitySearch(raw),
    component: function Activity() {
      const navigate = route.useNavigate();
      const search = parseActivitySearch(route.useSearch() as Record<string, unknown>);
      return (
        <ActivityPage
          search={search}
          onSearch={(next) =>
            void navigate({
              search: parseActivitySearch(next as unknown as Record<string, unknown>),
            })
          }
        />
      );
    },
  });
  const approvalRoute = createRoute({
    getParentRoute: () => root,
    path: "/approvals/$id",
    component: () => <div>Approval detail</div>,
  });
  const router = createRouter({
    routeTree: root.addChildren([route, approvalRoute]),
    history: createMemoryHistory({ initialEntries: [initialPath] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { client, router };
}

it("parses SSE frames across arbitrary chunk boundaries and CRLF endings", () => {
  const parser = new SseParser();
  expect(parser.feed(": keep-alive\r\nevent: sdk.custom")).toEqual([]);
  expect(parser.feed(".ping\r\nid: 77\r\ndata: {\"seq\":77}\r")).toEqual([]);
  expect(parser.feed("\n\r\n")).toEqual([
    { event: "sdk.custom.ping", id: "77", data: '{"seq":77}' },
  ]);
});

it("backfills newest page without after_seq, streams dynamic channels with dedup, sdk trust badge, and gap banner", async () => {
  renderActivity("/activity");

  // Backfill renders newest-first (#11 before #10) and redacts secret payload keys.
  const row11 = await waitFor(() => {
    const el = document.getElementById("ev-11");
    expect(el).not.toBeNull();
    return el!;
  });
  const row10 = document.getElementById("ev-10")!;
  expect(row11.compareDocumentPosition(row10) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(row10.textContent).toContain("[redacted]");
  expect(row10.textContent).not.toContain("super-secret-value");

  // Initial event_log_query MUST NOT pass after_seq, and event_log_verify MUST NOT run on mount.
  expect(toolCalls).toEqual([{ tool: "event_log_query", args: { limit: 500 } }]);
  expect(toolCalls.some((c) => c.tool === "event_log_verify")).toBe(false);

  // Datalist presets match classic activity.rs.
  const datalist = document.getElementById("channel-presets")!;
  const options = Array.from(datalist.querySelectorAll("option")).map((o) => o.getAttribute("value"));
  expect(options).toEqual([...ACTIVITY_CHANNEL_PRESETS]);

  // Live stream opened with after_seq=11.
  await waitFor(() => expect(streamReqs.length).toBe(1));
  expect(streamReqs[0]!.url).toBe("/api/events/stream?after_seq=11");

  const sse = activeStreams[0]!;
  await act(async () => {
    // Duplicate seq 11 should be deduplicated.
    sse.push(
      `event: agent.task.updated\nid: 11\ndata: ${JSON.stringify({
        seq: 11,
        channel: "agent.task.updated",
        originator: "builder-1",
        created_at: "2026-12-27T10:01:00Z",
        payload: { dup: true },
      })}\n\n`,
    );
    // Dynamic approval channel event.
    sse.push(
      `event: agent.approval.requested\nid: 12\ndata: ${JSON.stringify({
        seq: 12,
        channel: "agent.approval.requested",
        originator: "builder-2",
        created_at: "2026-12-27T10:02:00Z",
        payload: { approval_id: 5 },
      })}\n\n`,
    );
    // Arbitrary sdk.* channel with trust envelope.
    sse.push(
      `event: sdk.browser.click\nid: 13\ndata: ${JSON.stringify({
        seq: 13,
        channel: "sdk.browser.click",
        originator: "ext-client",
        created_at: "2026-12-27T10:03:00Z",
        payload: { target: "btn" },
        trust: { level: "untrusted", source: "client_evidence", note: "Untrusted data" },
      })}\n\n`,
    );
    // Gap event renders inline warning banner.
    sse.push(
      `event: gap\ndata: ${JSON.stringify({
        gap: true,
        after_seq: 13,
        until_seq: 20,
        reason: "backfill_limit",
      })}\n\n`,
    );
  });

  await waitFor(() => expect(document.getElementById("ev-13")).not.toBeNull());
  expect(document.querySelectorAll("#ev-11")).toHaveLength(1);
  expect(document.getElementById("ev-12")!.textContent).toContain("agent.approval.requested");
  const row13 = document.getElementById("ev-13")!;
  expect(row13.textContent).toContain("sdk.browser.click");
  expect(row13.textContent).toContain("untrusted data");
  // Newest row (#13) appears before #12 and #11.
  expect(
    row13.compareDocumentPosition(document.getElementById("ev-12")!) &
      Node.DOCUMENT_POSITION_FOLLOWING,
  ).toBeTruthy();

  expect(screen.getByText(/Some events #14 to #19 could not be loaded/)).toBeTruthy();
});

it("clears query cache and stops reconnecting permanently on event: auth_revoked (#3387)", async () => {
  const { client } = renderActivity("/activity");
  client.setQueryData(["memory", "note", "sensitive-note"], { id: "sensitive-note" });

  await waitFor(() => expect(activeStreams.length).toBe(1));
  const sse = activeStreams[0]!;
  await act(async () => {
    sse.push('event: auth_revoked\ndata: {"auth_revoked":true,"reason":"credential_invalid"}\n\n');
    sse.close();
  });

  await waitFor(() => {
    expect(client.getQueryData(["memory", "note", "sensitive-note"])).toBeUndefined();
    expect(client.getQueryData(["session"])).toBeNull();
  });
  expect(await screen.findByText("Signed out")).toBeTruthy();
  // Must NOT reconnect after auth_revoked.
  expect(streamReqs).toHaveLength(1);
});

it("clears query cache and stops reconnecting on HTTP 401 from /api/events/stream (#3387)", async () => {
  streamHandler = () => Response.json({ message: "sign in required" }, { status: 401 });

  const { client } = renderActivity("/activity");
  client.setQueryData(["runs", "detail", "cached-run"], { run: { run_id: "cached-run" } });

  await waitFor(() => {
    expect(client.getQueryData(["runs", "detail", "cached-run"])).toBeUndefined();
    expect(client.getQueryData(["session"])).toBeNull();
  });
  expect(streamReqs).toHaveLength(1);
});

it("tracks Last-Event-ID across bounded reconnects", async () => {
  vi.useFakeTimers();
  let callCount = 0;
  streamHandler = () => {
    callCount += 1;
    const sse = new ControllableSseStream();
    activeStreams.push(sse);
    return new Response(sse.body, {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    });
  };

  const events: number[] = [];
  const states: string[] = [];
  const stop = connectActivityStream({
    channelPrefix: "agent.task.",
    initialAfterSeq: 5,
    onEvent: (row) => events.push(row.seq),
    onGap: () => {},
    onState: (s) => states.push(s),
    onUnauthorized: () => {},
    maxReconnects: 1,
    baseDelayMs: 50,
  });

  await vi.waitFor(() => expect(activeStreams.length).toBe(1));
  activeStreams[0]!.push(
    'event: agent.task.updated\nid: 9\ndata: {"seq":9,"channel":"agent.task.updated","payload":{}}\n\n',
  );
  activeStreams[0]!.close();

  await vi.advanceTimersByTimeAsync(100);
  await vi.waitFor(() => expect(callCount).toBe(2));
  expect(streamReqs[1]!.lastEventId).toBe("9");
  expect(streamReqs[1]!.url).toBe("/api/events/stream?after_seq=9&channel_prefix=agent.task.");
  expect(events).toEqual([9]);

  // Closing again exceeds maxReconnects (1) and transitions to offline without further requests.
  activeStreams[1]!.close();
  await vi.advanceTimersByTimeAsync(500);
  expect(callCount).toBe(2);
  expect(states.at(-1)).toBe("offline");
  stop();
});

it("runs event_log_verify only on explicit click and handles ok, broken chain, and 403 without blocking the feed", async () => {
  renderActivity("/activity");
  await waitFor(() => expect(document.getElementById("ev-11")).not.toBeNull());
  expect(toolCalls.some((c) => c.tool === "event_log_verify")).toBe(false);

  // Filter change must NOT trigger event_log_verify.
  fireEvent.change(screen.getByLabelText("Channel prefix"), { target: { value: "agent.task." } });
  fireEvent.click(screen.getByRole("button", { name: "Filter" }));
  await waitFor(() =>
    expect(
      toolCalls.some((c) => c.tool === "event_log_query" && c.args.channel_prefix === "agent.task."),
    ).toBe(true),
  );
  expect(toolCalls.some((c) => c.tool === "event_log_verify")).toBe(false);

  // 1. Verified ok.
  verifyResp = () => [200, { ok: true, checked: 42 }];
  fireEvent.click(screen.getByRole("button", { name: "Verify the hash chain" }));
  expect(await screen.findByText("Ledger hash chain verified: 42 events checked.")).toBeTruthy();

  // 2. Broken chain.
  verifyResp = () => [200, { ok: false, first_bad_seq: 17, reason: "hash mismatch" }];
  fireEvent.click(screen.getByRole("button", { name: "Verify the hash chain" }));
  const broken = await screen.findByRole("alert");
  expect(broken.textContent).toContain("Ledger hash chain broken at sequence 17: hash mismatch");

  // 3. 403 refusal renders inline alert without blocking the feed.
  verifyResp = () => [403, { message: "profile denied event_log_verify" }];
  fireEvent.click(screen.getByRole("button", { name: "Verify the hash chain" }));
  const denied = await screen.findByText(/Ledger check unavailable: profile denied event_log_verify/);
  expect(denied.getAttribute("role")).toBe("alert");
  expect(document.getElementById("ev-11")).not.toBeNull();
});

it("sends after_seq=0 after empty backfill, survives disconnect before first row, and delivers the first matching event", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  backfillResp = () => [200, { events: [], seq_cursor: null }];

  renderActivity("/activity?channel_prefix=agent.memory.");

  // Initial stream after empty backfill must send after_seq=0.
  await waitFor(() => expect(streamReqs.length).toBe(1));
  expect(streamReqs[0]!.url).toBe("/api/events/stream?after_seq=0&channel_prefix=agent.memory.");

  // Disconnect before any event arrives; reconnect must ALSO send after_seq=0.
  await act(async () => {
    activeStreams[0]!.close();
    await vi.advanceTimersByTimeAsync(1100);
  });
  await waitFor(() => expect(streamReqs.length).toBe(2));
  expect(streamReqs[1]!.url).toBe("/api/events/stream?after_seq=0&channel_prefix=agent.memory.");

  // First matching event committed during the disconnect is replayed and rendered.
  await act(async () => {
    activeStreams[1]!.push(
      `event: agent.memory.saved\nid: 42\ndata: ${JSON.stringify({
        seq: 42,
        channel: "agent.memory.saved",
        originator: "builder-1",
        created_at: "2026-12-27T11:00:00Z",
        payload: { note_id: "n-42" },
      })}\n\n`,
    );
  });
  await waitFor(() => expect(document.getElementById("ev-42")).not.toBeNull());
  expect(document.getElementById("ev-42")!.textContent).toContain("agent.memory.saved");
});

it("stops on HTTP 202 stream admission, shows approval link, and only reports live for text/event-stream", async () => {
  // 1. HTTP 202 parks stream admission: must stop permanently, never show Live, and link to approval.
  streamHandler = () =>
    Response.json({ approval_id: 777, status: "pending", message: "approval needed" }, { status: 202 });

  renderActivity("/activity");
  const banner = await screen.findByRole("status", { name: "Approval required" });
  expect(banner.textContent).toContain("approval #777 is pending");
  expect(screen.getByRole("link", { name: "Open approval #777" }).getAttribute("href")).toBe(
    "/approvals/777",
  );
  expect(screen.queryByText("Live")).toBeNull();
  expect(streamReqs).toHaveLength(1);

  // 2. Non-SSE 200 response (e.g. text/plain or application/json) must never report "live".
  cleanup();
  vi.useFakeTimers();
  streamReqs = [];
  const states: string[] = [];
  streamHandler = () =>
    new Response("not an event stream", {
      status: 200,
      headers: { "content-type": "text/plain" },
    });
  const stop = connectActivityStream({
    initialAfterSeq: 1,
    onEvent: () => {},
    onGap: () => {},
    onState: (s) => states.push(s),
    onUnauthorized: () => {},
    maxReconnects: 1,
    baseDelayMs: 50,
  });
  await vi.advanceTimersByTimeAsync(200);
  expect(states).not.toContain("live");
  expect(states.at(-1)).toBe("offline");
  stop();
});

it("resets reconnect counter after a quiet connection stays open for stableResetMs", async () => {
  vi.useFakeTimers();
  let callCount = 0;
  streamHandler = () => {
    callCount += 1;
    const sse = new ControllableSseStream();
    activeStreams.push(sse);
    return new Response(sse.body, {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    });
  };

  const states: string[] = [];
  const stop = connectActivityStream({
    initialAfterSeq: 10,
    onEvent: () => {},
    onGap: () => {},
    onState: (s) => states.push(s),
    onUnauthorized: () => {},
    maxReconnects: 1,
    baseDelayMs: 50,
    stableResetMs: 500,
  });

  // 1st connection drops quickly (uses attempt 1 of 1).
  await vi.waitFor(() => expect(callCount).toBe(1));
  activeStreams[0]!.close();
  await vi.advanceTimersByTimeAsync(60);
  await vi.waitFor(() => expect(callCount).toBe(2));

  // 2nd connection stays open quietly past stableResetMs -> attempts resets to 0.
  await vi.advanceTimersByTimeAsync(600);
  activeStreams[1]!.close();
  await vi.advanceTimersByTimeAsync(60);

  // 3rd connection still opens instead of getting stuck in offline!
  await vi.waitFor(() => expect(callCount).toBe(3));
  expect(states.at(-1)).toBe("live");
  stop();
});

it("never opens a second stream or shows rows when auth_revoked arrives on an open stream (20 repeats)", async () => {
  for (let i = 0; i < 20; i += 1) {
    toolCalls = [];
    streamReqs = [];
    activeStreams = [];
    streamHandler = () => {
      const sse = new ControllableSseStream();
      activeStreams.push(sse);
      return new Response(sse.body, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      });
    };

    const { client } = renderActivity("/activity");
    client.setQueryData(["memory", "note", `secret-${i}`], { id: `secret-${i}` });

    await waitFor(() => expect(activeStreams.length).toBe(1));
    await act(async () => {
      activeStreams[0]!.push(
        'event: auth_revoked\ndata: {"auth_revoked":true,"reason":"credential_invalid"}\n\n',
      );
      activeStreams[0]!.close();
    });

    // Wait past the backfill/reconnect window so any buggy stale refetch or second stream fires.
    await act(async () => {
      await new Promise((r) => setTimeout(r, 200));
    });

    expect(client.getQueryData(["session"])).toBeNull();
    expect(client.getQueryData(["memory", "note", `secret-${i}`])).toBeUndefined();
    expect(screen.getByText("Signed out")).toBeTruthy();
    expect(streamReqs).toHaveLength(1);
    expect(document.querySelectorAll("li[id^='ev-']")).toHaveLength(0);
    expect(screen.queryByText("Live")).toBeNull();
    cleanup();
  }
}, 20_000);

it("prefixes foreign-organization originators in backfill and live SSE without Classic view link", async () => {
  expect(formatActivityOriginator("default", "default", "worker-2")).toBe("worker-2");
  expect(formatActivityOriginator("default", "org-b", "worker-2")).toBe("org-b/worker-2");
  expect(formatActivityOriginator("default", "org-b", "")).toBe("org-b");
  expect(formatActivityOriginator("org-b", "org-b", "worker-2")).toBe("worker-2");
  expect(formatActivityOriginator("org-b", "default", "worker-2")).toBe("default/worker-2");

  backfillResp = () => [
    200,
    {
      events: [
        {
          seq: 20,
          org_id: "default",
          channel: "agent.agent.registered",
          originator: "worker-2",
          created_at: "2026-12-29T10:00:00Z",
          payload: { label: "worker-2" },
        },
        {
          seq: 21,
          org_id: "org-b",
          channel: "agent.agent.registered",
          originator: "worker-2",
          created_at: "2026-12-29T10:01:00Z",
          payload: { label: "worker-2" },
        },
        {
          seq: 22,
          org_id: "org-b",
          channel: "agent.org.event",
          originator: "",
          created_at: "2026-12-29T10:02:00Z",
          payload: {},
        },
      ],
      seq_cursor: 22,
    },
  ];

  renderActivity("/activity");

  await waitFor(() => expect(document.getElementById("ev-22")).not.toBeNull());
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();

  const row20 = document.getElementById("ev-20")!;
  const row21 = document.getElementById("ev-21")!;
  const row22 = document.getElementById("ev-22")!;
  expect(row20.textContent).toContain("by worker-2 ");
  expect(row20.textContent).not.toContain("by default/worker-2");
  expect(row21.textContent).toContain("by org-b/worker-2 ");
  expect(row22.textContent).toContain("by org-b ");

  await waitFor(() => expect(activeStreams.length).toBe(1));
  await act(async () => {
    activeStreams[0]!.push(
      `event: agent.agent.registered\nid: 23\ndata: ${JSON.stringify({
        seq: 23,
        org_id: "org-c",
        channel: "agent.agent.registered",
        originator: "worker-3",
        created_at: "2026-12-29T10:03:00Z",
        payload: {},
      })}\n\n`,
    );
  });

  await waitFor(() => expect(document.getElementById("ev-23")).not.toBeNull());
  expect(document.getElementById("ev-23")!.textContent).toContain("by org-c/worker-3 ");
});
