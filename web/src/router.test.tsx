import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { resetApprovalsCache } from "./approvals";
import { createAppRouter } from "./router";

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
    if (url.startsWith("/api/tools/")) {
      const tool = url.replace("/api/tools/", "");
      const args = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      if (tool === "task_list") return Response.json({ tasks: [], truncated: false, next_cursor: null });
      if (tool === "oauth_device_manage" && args.action === "list") {
        return Response.json({ oauth_enabled: true, session_count: 0, sessions: [] });
      }
      if (tool === "computation_list") return Response.json({ computations: [] });
      if (tool === "run_list") return Response.json({ runs: [], count: 0, truncated: false, next_cursor: null });
      if (tool === "run_get") return Response.json({ message: "unknown run" }, { status: 404 });
      if (tool === "routine_list") return Response.json({ routines: [] });
      if (tool === "plan_list") return Response.json({ plans: [] });
      if (tool === "delegate_list") return Response.json({ delegations: [] });
      if (tool === "agent_list") return Response.json({ agents: [] });
      if (tool === "session_list") return Response.json({ sessions: [] });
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
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const router = createAppRouter(createMemoryHistory({ initialEntries: [initialPath] }));
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { client, router };
}

it("keeps nav parity with React links for Plans, Agents, Messages, Runs, Routines, and Costs", async () => {
  renderShell("/ui/app/sign-ins");
  const nav = await screen.findByRole("navigation", { name: "Main" });
  expect(within(nav).getByRole("link", { name: "Approvals" }).getAttribute("href")).toBe("/ui/app/approvals");
  expect(within(nav).getByRole("link", { name: "Work" }).getAttribute("href")).toBe("/ui/app/work");
  expect(within(nav).getByRole("link", { name: "OAuth sign-ins" }).getAttribute("href")).toBe("/ui/app/sign-ins");
  expect(within(nav).getByRole("link", { name: "Plans" }).getAttribute("href")).toBe("/ui/app/plans");
  expect(within(nav).getByRole("link", { name: "Agents" }).getAttribute("href")).toBe("/ui/app/agents");
  expect(within(nav).getByRole("link", { name: "Messages" }).getAttribute("href")).toBe("/ui/app/messages");
  expect(within(nav).getByRole("link", { name: "Runs" }).getAttribute("href")).toBe("/ui/app/runs");
  expect(within(nav).getByRole("link", { name: "Routines" }).getAttribute("href")).toBe("/ui/app/routines");
  expect(within(nav).getByRole("link", { name: "Costs" }).getAttribute("href")).toBe("/ui/app/costs");
  expect(within(nav).getByRole("link", { name: "Memory" }).getAttribute("href")).toBe("/ui/memory");
  expect(within(nav).getByRole("link", { name: "Knowledge" }).getAttribute("href")).toBe("/ui/kg");
  expect(within(nav).getByRole("link", { name: "Computations" }).getAttribute("href")).toBe("/ui/computations");
  expect(within(nav).getByRole("link", { name: "Activity" }).getAttribute("href")).toBe("/ui/activity");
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
    s.url.includes("channel_prefix=agent.approval."),
  );
  expect(approvalsSource).toBeDefined();

  act(() => {
    approvalsSource!.dispatchEvent(new Event("auth_revoked"));
  });

  expect(await within(header).findByRole("link", { name: "Sign in" })).toBeTruthy();
  expect(within(header).queryByRole("button", { name: "Sign out" })).toBeNull();
});

it("subscribes to agent.task. SSE only on /work and not on /sign-ins or /approvals", async () => {
  renderShell("/ui/app/sign-ins");
  await screen.findByRole("heading", { name: "OAuth sign-ins" });
  expect(FakeEventSource.instances).toHaveLength(0);

  cleanup();
  FakeEventSource.instances = [];
  renderShell("/ui/app/approvals");
  await screen.findByRole("heading", { name: /Pending approvals/ });
  expect(FakeEventSource.instances.some((s) => s.url.includes("agent.task."))).toBe(false);
  expect(FakeEventSource.instances.some((s) => s.url.includes("agent.approval."))).toBe(true);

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

  cleanup();
  FakeEventSource.instances = [];
  renderShell("/ui/app/agents");
  await screen.findByRole("heading", { name: "Agents and sessions" });
  expect(FakeEventSource.instances).toHaveLength(0);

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
