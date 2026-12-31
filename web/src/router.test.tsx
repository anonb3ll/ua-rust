import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { resetApprovalsCache } from "./approvals";
import { createAppRouter, createQueryClient } from "./router";

class FakeEventSource extends EventTarget {
  static CLOSED = 2;
  static instances: FakeEventSource[] = [];
  readyState = 0;
  closed = false;
  onopen: ((ev: Event) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  constructor(readonly url: string) {
    super();
    FakeEventSource.instances.push(this);
  }
  close() {
    this.closed = true;
    this.readyState = FakeEventSource.CLOSED;
  }
}

let sessionResp: () => [number, unknown];
let runGetResp: (id: string) => [number, unknown];
let approvalDetailResp: (id: string) => [number, unknown];
let approvalActionResp: () => [number, unknown];
let routinesResp: () => [number, unknown];
let planListResp: () => [number, unknown];
let delegateListResp: () => [number, unknown];
let agentListResp: () => [number, unknown];
let sessionListResp: () => [number, unknown];
let memoryListResp: () => [number, unknown];
let computationListResp: () => [number, unknown];
let computationGetResp: () => [number, unknown];
let eventLogQueryResp: () => [number, unknown];
let eventStreamResp: () => Response;
let kgOntologyResp: () => [number, unknown];
let kgReviewQueueResp: () => [number, unknown];
let kgEntityGetResp: () => [number, unknown];
let kgEntityTimelineResp: () => [number, unknown];
let graphNeighborsResp: () => [number, unknown];
let graphNodeGetResp: (nodeId: string) => [number, unknown];
let kgFactReviewResp: () => [number, unknown];

beforeEach(() => {
  resetApprovalsCache();
  FakeEventSource.instances = [];
  sessionResp = () => [
    200,
    {
      identity: "operator",
      kind: "human",
      verified: true,
      auth: "cookie",
      csrf_token: "csrf-shell-tok",
    },
  ];
  runGetResp = () => [404, { message: "unknown run" }];
  approvalDetailResp = () => [404, { message: "unknown approval" }];
  approvalActionResp = () => [200, { ok: true }];
  routinesResp = () => [200, { routines: [] }];
  planListResp = () => [200, { plans: [] }];
  delegateListResp = () => [200, { delegations: [] }];
  agentListResp = () => [200, { agents: [] }];
  sessionListResp = () => [200, { sessions: [] }];
  memoryListResp = () => [200, { items: [] }];
  computationListResp = () => [200, { computations: [] }];
  computationGetResp = () => [404, { message: "unknown computation" }];
  eventLogQueryResp = () => [200, { events: [], seq_cursor: null }];
  kgOntologyResp = () => [200, { classes: [], predicates: [] }];
  kgReviewQueueResp = () => [
    200,
    { proposed_facts: [], proposed_merges: [], proposed_contradictions: [] },
  ];
  kgEntityGetResp = () => [
    200,
    {
      entity: { id: "ent-1", external_id: "Service:ent-1", label: "Svc 1", class: "Service", visibility: "org" },
      class_ancestry: ["Service"],
    },
  ];
  kgEntityTimelineResp = () => [200, { truncated: false, timeline: [] }];
  graphNeighborsResp = () => [200, { truncated: false, neighbors: [] }];
  graphNodeGetResp = (nodeId) => [
    200,
    { node: { id: nodeId, kind: "entity", display_label: nodeId } },
  ];
  kgFactReviewResp = () => [200, { ok: true }];
  eventStreamResp = () =>
    new Response(
      new ReadableStream({
        start() {
          // Keep stream open until aborted.
        },
      }),
      { status: 200, headers: { "content-type": "text/event-stream" } },
    );
  vi.stubGlobal("EventSource", FakeEventSource);
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") {
      const [status, body] = sessionResp();
      return Response.json(body, { status });
    }
    if (url === "/api/approvals") {
      const [status] = sessionResp();
      if (status === 401) return Response.json({ message: "sign in required" }, { status: 401 });
      return Response.json({
        pending: [],
        approved_unconsumed: [],
        reusable_passes: [],
        expired_passes: [],
        gated_tools: [],
      });
    }
    if (url.startsWith("/api/approvals/")) {
      const id = url.replace("/api/approvals/", "");
      const [status, body] = approvalDetailResp(id);
      return Response.json(body, { status });
    }
    if (url === "/api/action/approval") {
      const [status, body] = approvalActionResp();
      return Response.json(body, { status });
    }
    if (url.startsWith("/api/events/stream")) {
      return eventStreamResp();
    }
    if (url.startsWith("/api/tools/")) {
      const tool = url.replace("/api/tools/", "");
      const args = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      if (tool === "task_list") return Response.json({ tasks: [], truncated: false, next_cursor: null });
      if (tool === "oauth_device_manage" && args.action === "list") {
        return Response.json({ oauth_enabled: true, session_count: 0, sessions: [] });
      }
      if (tool === "computation_list") {
        const [status, body] = computationListResp();
        return Response.json(body, { status });
      }
      if (tool === "computation_get") {
        const [status, body] = computationGetResp();
        return Response.json(body, { status });
      }
      if (tool === "memory_list" || tool === "memory_search") {
        const [status, body] = memoryListResp();
        return Response.json(body, { status });
      }
      if (tool === "event_log_query") {
        const [status, body] = eventLogQueryResp();
        return Response.json(body, { status });
      }
      if (tool === "kg_ontology_get") {
        const [status, body] = kgOntologyResp();
        return Response.json(body, { status });
      }
      if (tool === "kg_review_queue") {
        const [status, body] = kgReviewQueueResp();
        return Response.json(body, { status });
      }
      if (tool === "kg_entity_get") {
        const [status, body] = kgEntityGetResp();
        return Response.json(body, { status });
      }
      if (tool === "kg_entity_timeline") {
        const [status, body] = kgEntityTimelineResp();
        return Response.json(body, { status });
      }
      if (tool === "graph_neighbors") {
        const [status, body] = graphNeighborsResp();
        return Response.json(body, { status });
      }
      if (tool === "graph_node_get") {
        const [status, body] = graphNodeGetResp(String(args.node_id ?? ""));
        return Response.json(body, { status });
      }
      if (tool === "kg_fact_review") {
        const [status, body] = kgFactReviewResp();
        return Response.json(body, { status });
      }
      if (tool === "run_list") return Response.json({ runs: [], count: 0, truncated: false, next_cursor: null });
      if (tool === "run_get") {
        const [status, body] = runGetResp(String(args.run_id ?? ""));
        return Response.json(body, { status });
      }
      if (tool === "routine_list") {
        const [status, body] = routinesResp();
        return Response.json(body, { status });
      }
      if (tool === "plan_list") {
        const [status, body] = planListResp();
        return Response.json(body, { status });
      }
      if (tool === "delegate_list") {
        const [status, body] = delegateListResp();
        return Response.json(body, { status });
      }
      if (tool === "agent_list") {
        const [status, body] = agentListResp();
        return Response.json(body, { status });
      }
      if (tool === "session_list") {
        const [status, body] = sessionListResp();
        return Response.json(body, { status });
      }
      if (tool === "node_list") return Response.json({ nodes: [] });
      if (tool === "approval_pending") return Response.json({ pending: [] });
      if (tool === "coordination_manage" && args.action === "question_list") {
        return Response.json({ questions: [] });
      }
      if (tool === "coordination_manage" && args.action === "work_proposal_list") {
        return Response.json({ proposals: [] });
      }
      if (tool === "message_list") return Response.json({ messages: [], unread: 0 });
      if (tool === "cost_rollup") {
        return Response.json({
          org_id: "default",
          scope: "org",
          since: "2026-06-01T00:00:00Z",
          until: "2026-07-01T00:00:00Z",
          totals: { priced_microusd: 0, runs: 0, unknown_cost_runs: 0, incomplete_runs: 0 },
          groups: [],
        });
      }
    }
    return Response.json({});
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderShell(initialPath: string) {
  const client = createQueryClient({ retry: false });
  const router = createAppRouter(createMemoryHistory({ initialEntries: [initialPath] }));
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { client, router };
}

it("keeps nav parity with 100% React links and an empty CLASSIC list", async () => {
  renderShell("/ui/app/sign-ins");
  const nav = await screen.findByRole("navigation", { name: "Main" });
  expect(within(nav).getByRole("link", { name: "Needs you" }).getAttribute("href")).toBe("/ui/app/approvals");
  expect(within(nav).getByRole("link", { name: "Work" }).getAttribute("href")).toBe("/ui/app/work");
  expect(within(nav).getByRole("link", { name: "OAuth sign-ins" }).getAttribute("href")).toBe("/ui/app/sign-ins");
  expect(within(nav).getByRole("link", { name: "Plans" }).getAttribute("href")).toBe("/ui/app/plans");
  expect(within(nav).getByRole("link", { name: "Agents" }).getAttribute("href")).toBe("/ui/app/agents");
  expect(within(nav).getByRole("link", { name: "Messages" }).getAttribute("href")).toBe("/ui/app/messages");
  expect(within(nav).getByRole("link", { name: "Runs" }).getAttribute("href")).toBe("/ui/app/runs");
  expect(within(nav).getByRole("link", { name: "Routines" }).getAttribute("href")).toBe("/ui/app/routines");
  expect(within(nav).getByRole("link", { name: "Costs" }).getAttribute("href")).toBe("/ui/app/costs");
  expect(within(nav).getByRole("link", { name: "Memory" }).getAttribute("href")).toBe("/ui/app/memory");
  expect(within(nav).getByRole("link", { name: "Computations" }).getAttribute("href")).toBe("/ui/app/computations");
  expect(within(nav).getByRole("link", { name: "Activity" }).getAttribute("href")).toBe("/ui/app/activity");
  expect(within(nav).getByRole("link", { name: "Knowledge" }).getAttribute("href")).toBe("/ui/app/kg");

  // Every Main nav link points under /ui/app/ — zero classic links remain.
  const allNavLinks = within(nav).getAllByRole("link");
  expect(allNavLinks.every((a) => a.getAttribute("href")?.startsWith("/ui/app/"))).toBe(true);
});

it("renders a CSRF-protected POST /logout form when signed in with a cookie session", async () => {
  renderShell("/ui/app/approvals");
  const header = await screen.findByRole("banner");
  expect(await within(header).findByText("operator")).toBeTruthy();

  const button = within(header).getByRole("button", { name: "Sign out" });
  expect(button.getAttribute("type")).toBe("submit");
  const form = button.closest("form");
  expect(form).not.toBeNull();
  expect(form?.getAttribute("method")?.toLowerCase()).toBe("post");
  expect(form?.getAttribute("action")).toBe("/logout");
  expect(form?.getAttribute("action")).not.toContain("csrf-shell-tok");

  const hidden = form?.querySelector<HTMLInputElement>('input[type="hidden"][name="csrf"]');
  expect(hidden?.value).toBe("csrf-shell-tok");
  expect(within(header).queryByRole("link", { name: "Sign in" })).toBeNull();
});

it("omits the sign-out form for a bearer-authenticated session", async () => {
  sessionResp = () => [200, { identity: "operator", kind: "human", verified: true, auth: "bearer" }];
  renderShell("/ui/app/approvals");
  const header = await screen.findByRole("banner");
  expect(await within(header).findByText("operator")).toBeTruthy();
  expect(within(header).queryByRole("button", { name: "Sign out" })).toBeNull();
  expect(within(header).queryByRole("link", { name: "Sign in" })).toBeNull();
});

it("keeps the header Sign in link visible on /approvals when signed out", async () => {
  sessionResp = () => [401, { message: "sign in required" }];
  renderShell("/ui/app/approvals");
  const header = await screen.findByRole("banner");
  const signIn = await within(header).findByRole("link", { name: "Sign in" });
  expect(signIn.getAttribute("href")).toContain("/login?next=");
  expect(within(header).queryByRole("button", { name: "Sign out" })).toBeNull();

  // Also visible in local unauthenticated mode (`auth: "none"`).
  cleanup();
  sessionResp = () => [200, { identity: "local", kind: "human", verified: false, auth: "none" }];
  renderShell("/ui/app/approvals");
  const localHeader = await screen.findByRole("banner");
  const localSignIn = await within(localHeader).findByRole("link", { name: "Sign in" });
  expect(localSignIn.getAttribute("href")).toContain("/login?next=");
  expect(within(localHeader).queryByRole("button", { name: "Sign out" })).toBeNull();
});

it("switches the header from Sign out to Sign in on /approvals when auth_revoked arrives", async () => {
  renderShell("/ui/app/approvals");
  const header = await screen.findByRole("banner");
  expect(await within(header).findByRole("button", { name: "Sign out" })).toBeTruthy();

  const approvalsSource = FakeEventSource.instances.find((s) =>
    s.url.includes("agent.approval.requested"),
  );
  expect(approvalsSource).toBeDefined();

  act(() => {
    approvalsSource!.dispatchEvent(new Event("auth_revoked"));
  });

  expect(await within(header).findByRole("link", { name: "Sign in" })).toBeTruthy();
  expect(within(header).queryByRole("button", { name: "Sign out" })).toBeNull();
});

it("opens the agent.task. stream only on /work, and one stream on /approvals", async () => {
  renderShell("/ui/app/sign-ins");
  await screen.findByRole("heading", { name: "OAuth sign-ins" });
  expect(FakeEventSource.instances).toHaveLength(0);

  cleanup();
  FakeEventSource.instances = [];
  renderShell("/ui/app/approvals");
  await screen.findByRole("heading", { name: /Pending approvals/ });
  expect(FakeEventSource.instances).toHaveLength(1);
  expect(FakeEventSource.instances[0]!.url).toContain("agent.approval.");
  expect(FakeEventSource.instances[0]!.url).not.toContain("channel_prefix");

  cleanup();
  FakeEventSource.instances = [];
  renderShell("/ui/app/work");
  await waitFor(() =>
    expect(FakeEventSource.instances.some((s) => s.url === "/api/events/stream?channel_prefix=agent.task.")).toBe(
      true,
    ),
  );
  const workSource = FakeEventSource.instances.find(
    (s) => s.url === "/api/events/stream?channel_prefix=agent.task.",
  )!;
  expect(workSource.closed).toBe(false);

  // Navigating from /work to /sign-ins closes the agent.task. stream.
  const nav = screen.getByRole("navigation", { name: "Main" });
  fireEvent.click(within(nav).getByRole("link", { name: "OAuth sign-ins" }));
  await screen.findByRole("heading", { name: "OAuth sign-ins" });
  expect(workSource.closed).toBe(true);
  expect(FakeEventSource.instances.filter((s) => s.url.includes("agent.task."))).toHaveLength(1);

  // /runs and /routines open no SSE stream, and /runs drops unknown kind.
  cleanup();
  FakeEventSource.instances = [];
  const runsApp = renderShell("/ui/app/runs?kind=bogus&agent=builder-1");
  await screen.findByRole("heading", { name: "Runs" });
  expect(FakeEventSource.instances).toHaveLength(0);
  const runsSearch = runsApp.router.state.matches.at(-1)?.search as Record<string, unknown>;
  expect(runsSearch.agent).toBe("builder-1");
  expect(runsSearch.kind).toBeUndefined();

  cleanup();
  FakeEventSource.instances = [];
  renderShell("/ui/app/routines");
  await screen.findByRole("heading", { name: "Routines" });
  expect(FakeEventSource.instances).toHaveLength(0);

  // /plans, /agents, /messages, and /costs open no SSE stream and normalize unknown enums.
  cleanup();
  FakeEventSource.instances = [];
  const plansApp = renderShell("/ui/app/plans?status=bogus&delegations=nope");
  await screen.findByRole("heading", { name: "Plans and delegations" });
  expect(FakeEventSource.instances).toHaveLength(0);
  expect(plansApp.router.state.matches.at(-1)?.search).toEqual({ status: "active", delegations: "all" });

  // /agents opens one SSE live stream and closes it when navigating away.
  cleanup();
  FakeEventSource.instances = [];
  renderShell("/ui/app/agents");
  await screen.findByRole("heading", { name: "Agents" });
  expect(FakeEventSource.instances).toHaveLength(1);
  expect(FakeEventSource.instances[0]!.url).toContain("agent.session.started");
  const agentsSource = FakeEventSource.instances[0]!;
  fireEvent.click(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "Messages" }));
  await screen.findByRole("heading", { name: "Messages" });
  expect(agentsSource.closed).toBe(true);

  cleanup();
  FakeEventSource.instances = [];
  renderShell("/ui/app/messages?unread=1");
  await screen.findByRole("heading", { name: "Messages" });
  expect(FakeEventSource.instances).toHaveLength(0);

  cleanup();
  FakeEventSource.instances = [];
  const costsApp = renderShell("/ui/app/costs?group_by=invalid");
  await screen.findByRole("heading", { name: "Costs" });
  expect(FakeEventSource.instances).toHaveLength(0);
  expect(costsApp.router.state.matches.at(-1)?.search).toEqual({ group_by: "org" });
});

it("validates Work search params for example=welcome and created=1 while dropping invalid values", async () => {
  const { router } = renderShell("/ui/app/work?example=welcome&created=1");
  expect(await screen.findByRole("heading", { name: "Try a draft and review" })).toBeTruthy();
  const goodSearch = router.state.matches.at(-1)?.search as Record<string, unknown>;
  expect(goodSearch.example).toBe("welcome");
  expect(goodSearch.created).toBe(true);

  cleanup();
  const bad = renderShell("/ui/app/work?example=bogus&created=nope");
  await screen.findByRole("heading", { name: "Work" });
  const badSearch = bad.router.state.matches.at(-1)?.search as Record<string, unknown>;
  expect(badSearch.example).toBeUndefined();
  expect(badSearch.created).toBeUndefined();
  expect(screen.queryByRole("heading", { name: "Try a draft and review" })).toBeNull();
});

it("clears a loaded run and all non-session cache when refresh gets 401 (#3387)", async () => {
  runGetResp = (id) => [
    200,
    {
      run: {
        run_id: id,
        kind: "dispatch",
        agent: "builder-1",
        status: "running",
        started_at: "2026-12-27T10:00:00Z",
        summary: "sensitive-run-detail-payload",
        links: { evidence: [] },
      },
    },
  ];
  const { client } = renderShell("/ui/app/runs/run-secret-42");
  expect(await screen.findByText("sensitive-run-detail-payload")).toBeTruthy();

  // Another tab signed out: the next /api/session or tool call answers 401.
  sessionResp = () => [401, { message: "sign in required" }];
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

  const main = screen.getByRole("main");
  expect(await within(main).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(within(main).getByRole("link", { name: "Sign in" }).getAttribute("href")).toContain("/login?next=");
  expect(screen.queryByText("sensitive-run-detail-payload")).toBeNull();
  expect(client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);
});

it("clears a loaded approval when refresh or a mutation gets 401 (#3387)", async () => {
  approvalDetailResp = () => [
    200,
    {
      id: 77,
      tool: "task_delete",
      status: "pending",
      requested_by: "builder-1",
      created_at: "2026-12-27T10:00:00Z",
      payload: { task_id: 999, note: "sensitive-approval-payload" },
      approver: { may_approve: "yes", reason: "eligible" },
    },
  ];
  const { client } = renderShell("/ui/app/approvals/77");
  expect(await screen.findByText(/sensitive-approval-payload/)).toBeTruthy();

  // Signed out in another tab: query refetch hits 401 on /api/approvals/77.
  approvalDetailResp = () => [401, { message: "sign in required" }];
  sessionResp = () => [401, { message: "sign in required" }];
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["approvals"] });
  });

  const main = screen.getByRole("main");
  expect(await within(main).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(screen.queryByText(/sensitive-approval-payload/)).toBeNull();
  expect(client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);

  // Also verify a 401 on a mutation clears cached data and shows Signed out.
  cleanup();
  sessionResp = () => [
    200,
    { identity: "operator", kind: "human", verified: true, auth: "cookie", csrf_token: "csrf-shell-tok" },
  ];
  approvalDetailResp = () => [
    200,
    {
      id: 77,
      tool: "task_delete",
      status: "pending",
      requested_by: "builder-1",
      created_at: "2026-12-27T10:00:00Z",
      payload: { task_id: 999, note: "sensitive-mutation-payload" },
      approver: { may_approve: "yes", reason: "eligible" },
    },
  ];
  const mutApp = renderShell("/ui/app/approvals/77");
  expect(await screen.findByText(/sensitive-mutation-payload/)).toBeTruthy();

  approvalActionResp = () => [401, { message: "sign in required" }];
  fireEvent.click(screen.getByRole("button", { name: "Deny" }));

  const mutMain = screen.getByRole("main");
  expect(await within(mutMain).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(screen.queryByText(/sensitive-mutation-payload/)).toBeNull();
  expect(mutApp.client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);
});

it("leaves other pages cached when a page gets 403 or 404 (#3387)", async () => {
  runGetResp = (id) => [
    200,
    {
      run: {
        run_id: id,
        kind: "dispatch",
        agent: "builder-1",
        status: "running",
        started_at: "2026-12-27T10:00:00Z",
        summary: "kept-run-data",
        links: { evidence: [] },
      },
    },
  ];
  routinesResp = () => [403, { message: "profile reviewer cannot call routine_list" }];

  const { client } = renderShell("/ui/app/runs/run-keep-1");
  expect(await screen.findByText("kept-run-data")).toBeTruthy();

  // Navigate to Routines which fails with 403.
  const nav = screen.getByRole("navigation", { name: "Main" });
  fireEvent.click(within(nav).getByRole("link", { name: "Routines" }));
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.queryByRole("heading", { name: "Signed out" })).toBeNull();

  // Cached run detail from the other page must still be present in QueryClient.
  const runCached = client.getQueryData(["runs", "detail", "run-keep-1"]);
  expect(runCached).toBeTruthy();
});

it("refetches session on window focus and clears loaded data when signed out (#3387)", async () => {
  runGetResp = (id) => [
    200,
    {
      run: {
        run_id: id,
        kind: "dispatch",
        agent: "builder-1",
        status: "running",
        started_at: "2026-12-27T10:00:00Z",
        summary: "focus-cleared-run",
        links: { evidence: [] },
      },
    },
  ];
  const { client } = renderShell("/ui/app/runs/run-focus-1");
  expect(await screen.findByText("focus-cleared-run")).toBeTruthy();

  // Sign out in another tab, then switch focus back to this tab.
  sessionResp = () => [401, { message: "sign in required" }];
  act(() => {
    window.dispatchEvent(new Event("focus"));
  });

  const main = screen.getByRole("main");
  expect(await within(main).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(screen.queryByText("focus-cleared-run")).toBeNull();
  expect(client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);
});

it("clears cached pages on 401 in Plans while keeping 403 as a panel error (#3387)", async () => {
  runGetResp = (id) => [
    200,
    {
      run: {
        run_id: id,
        kind: "dispatch",
        agent: "builder-1",
        status: "running",
        started_at: "2026-12-27T10:00:00Z",
        summary: "cached-run-for-plans",
        links: { evidence: [] },
      },
    },
  ];
  planListResp = () => [
    200,
    { plans: [{ id: "plan-1", title: "Sensitive Plan Title", status: "active", scope: "hub", author: "lead" }] },
  ];
  delegateListResp = () => [403, { message: "profile reviewer cannot call delegate_list" }];

  const { client } = renderShell("/ui/app/runs/run-for-plans");
  expect(await screen.findByText("cached-run-for-plans")).toBeTruthy();

  const nav = screen.getByRole("navigation", { name: "Main" });
  fireEvent.click(within(nav).getByRole("link", { name: "Plans" }));
  expect(await screen.findByText("Sensitive Plan Title")).toBeTruthy();
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.queryByRole("heading", { name: "Signed out" })).toBeNull();
  expect(client.getQueryData(["runs", "detail", "run-for-plans"])).toBeTruthy();

  // Now delegate_list answers 401 on refresh: Plans must sign out and drop all cached pages.
  delegateListResp = () => [401, { message: "sign in required" }];
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

  const main = screen.getByRole("main");
  expect(await within(main).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(screen.queryByText("Sensitive Plan Title")).toBeNull();
  expect(client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);
});

it("clears cached pages on 401 in Agents while keeping 403 as a panel error (#3387)", async () => {
  runGetResp = (id) => [
    200,
    {
      run: {
        run_id: id,
        kind: "dispatch",
        agent: "builder-1",
        status: "running",
        started_at: "2026-12-27T10:00:00Z",
        summary: "cached-run-for-agents",
        links: { evidence: [] },
      },
    },
  ];
  agentListResp = () => [
    200,
    { agents: [{ label: "sensitive-agent-1", status: "online", kind: "agent", host: "box-1" }] },
  ];
  sessionListResp = () => [403, { message: "profile denied session_list" }];

  const { client } = renderShell("/ui/app/runs/run-for-agents");
  expect(await screen.findByText("cached-run-for-agents")).toBeTruthy();

  const nav = screen.getByRole("navigation", { name: "Main" });
  fireEvent.click(within(nav).getByRole("link", { name: "Agents" }));
  expect(await screen.findByText("sensitive-agent-1")).toBeTruthy();
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.queryByRole("heading", { name: "Signed out" })).toBeNull();
  expect(client.getQueryData(["runs", "detail", "run-for-agents"])).toBeTruthy();

  // Now session_list answers 401 on refresh: Agents must sign out and drop all cached pages.
  sessionListResp = () => [401, { message: "sign in required" }];
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

  const main = screen.getByRole("main");
  expect(await within(main).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(screen.queryByText("sensitive-agent-1")).toBeNull();
  expect(client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);
});

it("clears cached pages on 401 from Memory, Computations Promise.allSettled, and Activity stream (#3387)", async () => {
  runGetResp = (id) => [
    200,
    {
      run: {
        run_id: id,
        kind: "dispatch",
        agent: "builder-1",
        status: "running",
        started_at: "2026-12-27T10:00:00Z",
        summary: "cached-run-slice-6a",
        links: { evidence: [] },
      },
    },
  ];

  // 1. Memory 401 clears cached run and shows Signed out.
  memoryListResp = () => [401, { message: "sign in required" }];
  const memApp = renderShell("/ui/app/runs/run-mem-401");
  expect(await screen.findByText("cached-run-slice-6a")).toBeTruthy();
  fireEvent.click(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "Memory" }));
  expect(await within(screen.getByRole("main")).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(memApp.client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);

  // 2. Computations per-card computation_get 401 rethrows out of Promise.allSettled and clears cache.
  cleanup();
  computationListResp = () => [
    200,
    {
      computations: [
        {
          computation_id: "comp-401",
          receipt_ulid: "01C401",
          metric: "tasks_open",
          semantic_model: "ops",
          semantic_model_version: "1234567890ab",
          as_of: "2026-12-27T10:00:00Z",
          attestation_status: "verified",
          scope_mode: "org",
        },
      ],
    },
  ];
  computationGetResp = () => [401, { message: "sign in required" }];
  const compApp = renderShell("/ui/app/runs/run-comp-401");
  expect(await screen.findByText("cached-run-slice-6a")).toBeTruthy();
  fireEvent.click(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "Computations" }));
  expect(await within(screen.getByRole("main")).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(compApp.client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);

  // 3. Activity /api/events/stream auth_revoked clears cache and replaces outlet with Signed out.
  cleanup();
  eventLogQueryResp = () => [
    200,
    {
      events: [
        {
          seq: 5,
          channel: "agent.task.created",
          originator: "builder-1",
          created_at: "2026-12-27T10:00:00Z",
          payload: { ok: true },
        },
      ],
      seq_cursor: 5,
    },
  ];
  const encoder = new TextEncoder();
  eventStreamResp = () =>
    new Response(
      new ReadableStream({
        start(c) {
          c.enqueue(
            encoder.encode('event: auth_revoked\ndata: {"auth_revoked":true,"reason":"logout"}\n\n'),
          );
          c.close();
        },
      }),
      { status: 200, headers: { "content-type": "text/event-stream" } },
    );
  const actApp = renderShell("/ui/app/runs/run-act-401");
  expect(await screen.findByText("cached-run-slice-6a")).toBeTruthy();
  fireEvent.click(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "Activity" }));
  expect(await within(screen.getByRole("main")).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(actApp.client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);
});

it("clears cached pages on 401 from Knowledge Graph Promise.allSettled queries and mutations (#3387)", async () => {
  runGetResp = (id) => [
    200,
    {
      run: {
        run_id: id,
        kind: "dispatch",
        agent: "builder-1",
        status: "running",
        started_at: "2026-12-27T10:00:00Z",
        summary: "cached-run-slice-7a",
        links: { evidence: [] },
      },
    },
  ];

  // 1. /kg overview: kg_review_queue 401 rethrows out of Promise.allSettled and clears cached run.
  kgReviewQueueResp = () => [401, { message: "sign in required" }];
  const ovApp = renderShell("/ui/app/runs/run-kg-ov-401");
  expect(await screen.findByText("cached-run-slice-7a")).toBeTruthy();
  fireEvent.click(
    within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "Knowledge" }),
  );
  expect(await within(screen.getByRole("main")).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(ovApp.client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);
  expect(FakeEventSource.instances).toHaveLength(0);

  // 2. /kg/entities/$id: graph_neighbors 401 rethrows out of Promise.allSettled and clears cache.
  cleanup();
  kgReviewQueueResp = () => [
    200,
    { proposed_facts: [], proposed_merges: [], proposed_contradictions: [] },
  ];
  graphNeighborsResp = () => [401, { message: "sign in required" }];
  const entApp = renderShell("/ui/app/runs/run-kg-ent-401");
  expect(await screen.findByText("cached-run-slice-7a")).toBeTruthy();
  await act(async () => {
    await entApp.router.navigate({ to: "/kg/entities/$id", params: { id: "ent-1" } });
  });
  expect(await within(screen.getByRole("main")).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(entApp.client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);

  // 3. /kg/review: kg_fact_review mutation 401 clears cache and shows Signed out.
  cleanup();
  graphNeighborsResp = () => [200, { truncated: false, neighbors: [] }];
  kgReviewQueueResp = () => [
    200,
    {
      proposed_facts: [
        {
          id: "fact-401",
          kind: "entity_fact",
          subject_id: "ent-1",
          predicate: "owns",
          object_id: "ent-2",
          confidence: 0.9,
          asserted_by: "builder-1",
          sources: [],
        },
      ],
      proposed_merges: [],
      proposed_contradictions: [],
    },
  ];
  kgFactReviewResp = () => [401, { message: "sign in required" }];
  const revApp = renderShell("/ui/app/runs/run-kg-rev-401");
  expect(await screen.findByText("cached-run-slice-7a")).toBeTruthy();
  await act(async () => {
    await revApp.router.navigate({ to: "/kg/review" });
  });
  const acceptBtn = await screen.findByRole("button", { name: "Accept" });
  fireEvent.change(screen.getByLabelText("Reason"), {
    target: { value: "unsent-reason-before-401" },
  });
  fireEvent.click(acceptBtn);
  expect(await within(screen.getByRole("main")).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(revApp.client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);

  // 4. /kg/review: graph_node_get 401 inside resolveNodes rethrows and clears cache (no cached 401).
  cleanup();
  kgFactReviewResp = () => [200, { ok: true }];
  graphNodeGetResp = () => [401, { message: "sign in required" }];
  const nodeApp = renderShell("/ui/app/runs/run-kg-node-401");
  expect(await screen.findByText("cached-run-slice-7a")).toBeTruthy();
  await act(async () => {
    await nodeApp.router.navigate({ to: "/kg/review" });
  });
  expect(await within(screen.getByRole("main")).findByRole("heading", { name: "Signed out" })).toBeTruthy();
  expect(nodeApp.client.getQueryCache().getAll().map((q) => q.queryKey)).toEqual([["session"]]);
});
