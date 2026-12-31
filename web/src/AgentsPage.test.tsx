import { QueryClientProvider } from "@tanstack/react-query";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { AgentsPage } from "./AgentsPage";
import { createQueryClient } from "./router";

interface ToolCall {
  url: string;
  method: string;
  tool: string;
  args: Record<string, unknown>;
  csrf: string | undefined;
}

class FakeEventSource extends EventTarget {
  static readonly CLOSED = 2;
  static instances: FakeEventSource[] = [];
  readonly url: string;
  readyState = 0;
  onopen: ((ev: Event) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  closed = false;

  constructor(url: string) {
    super();
    this.url = url;
    FakeEventSource.instances.push(this);
  }

  emitOpen() {
    this.readyState = 1;
    this.onopen?.(new Event("open"));
  }

  emitChannel(channel: string) {
    this.dispatchEvent(new MessageEvent(channel, { data: "{}" }));
  }

  close() {
    this.closed = true;
    this.readyState = FakeEventSource.CLOSED;
  }
}

let calls: ToolCall[];
let answer: (tool: string, args: Record<string, unknown>) => [number, unknown];
let sessionReply: Record<string, unknown>;
let customFetch: ((url: string, init?: RequestInit) => Promise<Response> | null) | null;

function defaultAnswer(tool: string, args: Record<string, unknown>): [number, unknown] {
  if (tool === "agent_list") {
    return [
      200,
      {
        agents: [
          {
            label: "builder-1",
            status: "live",
            kind: "executor",
            host: "worker-a",
            last_seen: "2026-12-30T01:40:00Z",
            open_sessions: 1,
            active_tasks: 1,
          },
          {
            label: "builder-2",
            status: "online",
            kind: "executor",
            host: "worker-a",
            last_seen: "2026-12-30T01:39:30Z",
            open_sessions: 0,
            active_tasks: 0,
          },
          {
            label: "builder-stale",
            status: "stale",
            kind: "executor",
            host: "worker-a",
            last_seen: "2026-12-29T18:00:00Z",
            open_sessions: 0,
            active_tasks: 0,
          },
          {
            label: "sleeper-1",
            status: "offline",
            kind: "unknown",
            host: "old-box",
            last_seen: "2026-12-01T00:00:00Z",
            open_sessions: 0,
            active_tasks: 0,
          },
          {
            label: "sleeper-2",
            status: "offline",
            kind: "unknown",
            host: null,
            last_seen: null,
            open_sessions: 0,
            active_tasks: 0,
          },
        ],
      },
    ];
  }
  if (tool === "session_list") {
    return [
      200,
      {
        sessions: [
          {
            id: "sess-1",
            agent: "builder-1",
            kind: "interactive",
            status: "open",
            live: true,
            task_id: 42,
            task_title: "Wire unified Agents view",
            activity: "waiting_on_person",
            doing: "Waiting for approval on deploy",
            doing_at: "2026-12-30T01:39:00Z",
            branch: "feat/agents-a1",
            last_heartbeat_at: "2026-12-30T01:40:00Z",
          },
        ],
      },
    ];
  }
  if (tool === "node_list") {
    return [
      200,
      {
        nodes: [
          {
            node: "worker-node",
            agent: "builder-1",
            status: "live",
            live: true,
            backends: ["codex", "agy", "acceptance"],
          },
          {
            node: "observer-node",
            agent: "builder-2",
            status: "live",
            live: true,
            backends: [],
          },
        ],
      },
    ];
  }
  if (tool === "coordination_manage" && args.action === "question_list") {
    return [
      200,
      {
        questions: [
          {
            question_id: "q-101",
            asked_by: "builder-1",
            task_id: 42,
            question: "Should we keep the classic link for now?",
            blocks: "part",
            created_at: "2026-12-30T01:38:00Z",
          },
        ],
      },
    ];
  }
  if (tool === "approval_pending") {
    return [
      200,
      {
        pending: [
          {
            id: 77,
            tool: "dispatch_task",
            status: "pending",
            requested_by: "builder-1",
            created_at: "2026-12-30T01:37:00Z",
          },
        ],
      },
    ];
  }
  if (tool === "run_list") {
    return [
      200,
      {
        runs: [
          {
            run_id: "run-42-abc",
            kind: "dispatch",
            agent: "builder-1",
            task_id: 41,
            status: "finished",
            outcome: "finished",
            started_at: "2026-12-30T00:50:00Z",
            ended_at: "2026-12-30T01:05:00Z",
          },
          {
            run_id: "run-old-sleeper",
            kind: "session",
            agent: "sleeper-1",
            task_id: 10,
            status: "ended",
            outcome: "done",
            started_at: "2026-12-01T00:00:00Z",
            ended_at: "2026-12-01T00:10:00Z",
          },
        ],
      },
    ];
  }
  if (tool === "task_list" && args.status === "doing") {
    return [
      200,
      {
        tasks: [
          {
            id: 42,
            title: "Wire unified Agents view",
            status: "doing",
            claimed_by: "builder-1",
            updated_at: "2026-12-30T01:39:00Z",
          },
          {
            id: 43,
            title: "Review follow-up notes",
            status: "doing",
            claimed_by: "builder-1",
            updated_at: "2026-12-30T01:20:00Z",
          },
        ],
      },
    ];
  }
  if (tool === "task_list" && args.status === "open") {
    return [200, { tasks: [], truncated: false }];
  }
  if (tool === "task_list" && args.status === "done") {
    return [
      200,
      {
        tasks: [
          {
            id: 99,
            title: "Shipped metric rollup",
            status: "done",
            claimed_by: "builder-2",
            completed_at: "2026-12-30T01:10:00Z",
            updated_at: "2026-12-30T01:10:00Z",
          },
        ],
      },
    ];
  }
  return [404, { message: `unexpected tool ${tool}` }];
}

beforeEach(() => {
  calls = [];
  FakeEventSource.instances = [];
  answer = defaultAnswer;
  sessionReply = { identity: "operator", kind: "human", verified: true, auth: "cookie", csrf_token: "csrf-agents-1" };
  customFetch = null;

  vi.stubGlobal("EventSource", FakeEventSource);
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") {
      return Response.json(sessionReply);
    }
    if (customFetch) {
      const custom = customFetch(url, init);
      if (custom !== null) return custom;
    }
    const tool = url.replace("/api/tools/", "");
    const args = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    calls.push({
      url,
      method: init?.method ?? "GET",
      tool,
      args,
      csrf: (init?.headers as Record<string, string>)?.["x-csrf-token"],
    });
    const [status, body] = answer(tool, args);
    return Response.json(body, { status });
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function openAgents() {
  const client = createQueryClient({ retry: false });
  const root = createRootRoute({ component: () => <Outlet /> });
  const agents = createRoute({ getParentRoute: () => root, path: "/agents", component: AgentsPage });
  const work = createRoute({ getParentRoute: () => root, path: "/work", component: () => <p>Work</p> });
  const approvals = createRoute({
    getParentRoute: () => root,
    path: "/approvals",
    component: () => <p>Approvals</p>,
  });
  const approvalDetail = createRoute({
    getParentRoute: () => root,
    path: "/approvals/$id",
    component: () => <p>Approval detail</p>,
  });
  const runs = createRoute({
    getParentRoute: () => root,
    path: "/runs",
    component: () => <p>Runs</p>,
  });
  const runDetail = createRoute({
    getParentRoute: () => root,
    path: "/runs/$id",
    component: () => <p>Run detail</p>,
  });
  const messages = createRoute({
    getParentRoute: () => root,
    path: "/messages",
    component: () => <p>Messages</p>,
  });
  const router = createRouter({
    routeTree: root.addChildren([agents, work, approvals, approvalDetail, runs, runDetail, messages]),
    basepath: "/ui/app",
    history: createMemoryHistory({ initialEntries: ["/ui/app/agents"] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { client, router };
}

it("joins roster, sessions, waits, last results, startability, and lazy action buttons without extra reads on mount", async () => {
  openAgents();

  const card1 = await screen.findByRole("article", { name: "builder-1" });
  expect(within(card1).getByText("ua can start this agent")).toBeTruthy();
  expect(within(card1).getByText("worker-node · codex, agy")).toBeTruthy();
  expect(within(card1).getByText("Waiting for approval on deploy").tagName).toBe("BDI");
  expect(within(card1).getByRole("link", { name: "#42" }).getAttribute("href")).toBe(
    "/ui/app/work?task=42",
  );
  // Extra claimed doing task not already on an open session is also linked.
  expect(within(card1).getByRole("link", { name: "#43" }).getAttribute("href")).toBe(
    "/ui/app/work?task=43",
  );
  // Open question links to Needs you anchor; pending approval links to detail page.
  expect(within(card1).getByRole("link", { name: "Answer question" }).getAttribute("href")).toBe(
    "/ui/app/approvals#question-q-101",
  );
  expect(within(card1).getByRole("link", { name: "Open approval #77" }).getAttribute("href")).toBe(
    "/ui/app/approvals/77",
  );
  // Last result links to finished run and its task.
  expect(within(card1).getByRole("link", { name: "run-42-abc" }).getAttribute("href")).toBe(
    "/ui/app/runs/run-42-abc",
  );
  expect(within(card1).getByRole("link", { name: "#41" }).getAttribute("href")).toBe(
    "/ui/app/work?task=41",
  );
  // Actions slot provides explicit Assign task and Message buttons with no roadmap/plan wording.
  const actionsSlot = card1.querySelector('[data-slot="agent-actions"]');
  expect(actionsSlot).not.toBeNull();
  expect(within(card1).getByRole("button", { name: "Assign task" })).toBeTruthy();
  expect(within(card1).getByRole("button", { name: "Message" })).toBeTruthy();
  expect(document.body.textContent).not.toMatch(/\bA[123]\b/);

  // builder-2 is online with no work -> "free"; owns a live node with no runnable backends -> "started by hand / unknown".
  const card2 = screen.getByRole("article", { name: "builder-2" });
  expect(within(card2).getByText("free")).toBeTruthy();
  expect(within(card2).getByText("started by hand / unknown")).toBeTruthy();
  expect(within(card2).getByText(/observer-node advertises no runnable backends/)).toBeTruthy();
  expect(within(card2).getByRole("link", { name: "#99" }).getAttribute("href")).toBe(
    "/ui/app/work?task=99",
  );
  expect(within(card2).getByText("Shipped metric rollup")).toBeTruthy();

  // builder-stale has no open session and cannot be started by ua -> "not running", never green "free".
  const staleCard = screen.getByRole("article", { name: "builder-stale" });
  expect(within(staleCard).getByText("not running")).toBeTruthy();
  expect(within(staleCard).queryByText("free")).toBeNull();

  // Session item displays session.kind alongside session id.
  const sessItem = within(card1).getByText("sess-1").closest("li")!;
  expect(sessItem.textContent).toContain("interactive");

  // Retired Classic view link is absent.
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();

  // Single SSE stream opened for live refresh (no polling loop).
  expect(FakeEventSource.instances).toHaveLength(1);
  expect(FakeEventSource.instances[0]!.url).toContain("agent.session.started");
  expect(FakeEventSource.instances[0]!.url).toContain("agent.question.asked");
  expect(FakeEventSource.instances[0]!.url).toContain("agent.approval.requested");
  expect(FakeEventSource.instances[0]!.url).toContain("agent.message.request");

  // Initial mount makes only the 9 board/done/open reads (message_list stays lazy).
  expect(calls).toHaveLength(9);
  expect(calls.some((c) => c.tool === "message_list")).toBe(false);
  expect(calls.some((c) => c.tool === "task_list" && c.args.status === "open")).toBe(true);
  expect(calls.every((c) => c.csrf === "csrf-agents-1")).toBe(true);
  const doneCall = calls.find((c) => c.tool === "task_list" && c.args.status === "done");
  expect(doneCall?.args.limit).toBe(1000);
});

it("joins an agent with two open sessions into one card showing both sessions", async () => {
  answer = (tool, args) => {
    if (tool === "agent_list") {
      return [
        200,
        {
          agents: [
            {
              label: "builder-multi",
              status: "live",
              kind: "executor",
              host: "worker-a",
              last_seen: "2026-12-30T01:45:00Z",
              open_sessions: 2,
              active_tasks: 2,
            },
          ],
        },
      ];
    }
    if (tool === "session_list") {
      return [
        200,
        {
          sessions: [
            {
              id: "sess-a",
              agent: "builder-multi",
              kind: "interactive",
              status: "open",
              live: true,
              task_id: 101,
              task_title: "First stream",
              activity: "working",
              doing: "Building frontend",
              doing_at: "2026-12-30T01:44:00Z",
              branch: "feat/a",
              last_heartbeat_at: "2026-12-30T01:45:00Z",
            },
            {
              id: "sess-b",
              agent: "builder-multi",
              kind: "interactive",
              status: "open",
              live: true,
              task_id: 102,
              task_title: "Second stream",
              activity: "waiting",
              doing: "Waiting for CI shards",
              doing_at: "2026-12-30T01:43:00Z",
              branch: "feat/b",
              last_heartbeat_at: "2026-12-30T01:44:00Z",
            },
          ],
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();

  const cards = await screen.findAllByRole("article", { name: "builder-multi" });
  expect(cards).toHaveLength(1);
  const card = cards[0]!;
  expect(within(card).getByText("sess-a")).toBeTruthy();
  expect(within(card).getByText("sess-b")).toBeTruthy();
  expect(within(card).getByText("Building frontend")).toBeTruthy();
  expect(within(card).getByText("Waiting for CI shards")).toBeTruthy();
  expect(within(card).getByRole("link", { name: "#101" }).getAttribute("href")).toBe(
    "/ui/app/work?task=101",
  );
  expect(within(card).getByRole("link", { name: "#102" }).getAttribute("href")).toBe(
    "/ui/app/work?task=102",
  );
});

it("reports failed panels explicitly and never shows an agent as free when a read fails", async () => {
  answer = (tool, args) => {
    if (tool === "session_list") {
      return [403, { message: "session_list is not in this profile" }];
    }
    if (tool === "node_list") {
      return [403, { message: "node_list is not in this profile" }];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();

  const alert = await screen.findByRole("alert", { name: "Incomplete agent data" });
  expect(alert.textContent).toContain("session_list is not in this profile");
  expect(alert.textContent).toContain("node_list is not in this profile");
  expect(alert.textContent).toContain("none are marked free");

  // builder-2 has 0 tasks/waits, yet MUST NOT be marked "free" because session_list failed.
  const card2 = screen.getByRole("article", { name: "builder-2" });
  expect(within(card2).queryByText("free")).toBeNull();
  expect(within(card2).getByText("status unknown")).toBeTruthy();
  expect(within(card2).getByText("unknown (nodes unavailable)")).toBeTruthy();
  expect(within(card2).getByText(/Open sessions unavailable/)).toBeTruthy();
});

it("folds offline agents without active work under one collapsed line and expands on click", async () => {
  openAgents();

  const summary = await screen.findByText("Offline agents without active work (2)");
  const details = summary.closest("details")!;
  expect(details.open).toBe(false);

  // Active section has builder-1 (waiting), builder-2 (free), builder-stale (not running); sleepers are folded.
  const activeSection = screen.getByRole("region", { name: "Active and holding work" });
  const activeHeadings = within(activeSection)
    .getAllByRole("heading", { level: 3 })
    .map((h) => h.textContent);
  expect(activeHeadings).toEqual(["builder-1", "builder-2", "builder-stale"]);
  expect(within(activeSection).queryByText("sleeper-1")).toBeNull();

  // Opening the folded line reveals sleeper-1 (with its last result link) and sleeper-2.
  fireEvent.click(summary);
  expect(within(details).getByText("sleeper-1")).toBeTruthy();
  expect(within(details).getByText("sleeper-2")).toBeTruthy();
  expect(within(details).getByRole("link", { name: "run-old-sleeper" }).getAttribute("href")).toBe(
    "/ui/app/runs/run-old-sleeper",
  );
});

it("renders empty onboarding state when no agents or sessions exist", async () => {
  answer = (tool, args) => {
    if (tool === "agent_list") return [200, { agents: [] }];
    if (tool === "session_list") return [200, { sessions: [] }];
    if (tool === "node_list") return [200, { nodes: [] }];
    if (tool === "coordination_manage" && args.action === "question_list") {
      return [200, { questions: [] }];
    }
    if (tool === "approval_pending") return [200, { pending: [] }];
    if (tool === "run_list") return [200, { runs: [] }];
    if (tool === "task_list") return [200, { tasks: [] }];
    return [404, { message: "unexpected" }];
  };

  openAgents();

  const welcomeLink = await screen.findByRole("link", {
    name: "Try a connection check and a sample task",
  });
  expect(welcomeLink.getAttribute("href")).toBe("/ui/app/work?example=welcome");

  // Manual refresh triggers a new set of reads.
  const initialCalls = calls.length;
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  await waitFor(() => expect(calls.length).toBeGreaterThan(initialCalls));
});

it("never guesses cross-agent node ownership and clears cache on 401 out of Promise.allSettled", async () => {
  answer = (tool, args) => {
    if (tool === "agent_list") {
      return [
        200,
        {
          agents: [
            {
              label: "worker-agy",
              status: "live",
              kind: "executor",
              host: "box-1",
              last_seen: "2026-12-30T01:40:00Z",
              open_sessions: 1,
              active_tasks: 0,
            },
            {
              label: "worker-codex",
              status: "idle",
              kind: "executor",
              host: "box-1",
              last_seen: "2026-12-30T01:35:00Z",
              open_sessions: 0,
              active_tasks: 0,
            },
          ],
        },
      ];
    }
    if (tool === "node_list") {
      return [
        200,
        {
          nodes: [
            {
              node: "box-1",
              agent: "worker-agy",
              status: "live",
              live: true,
              backends: ["codex", "agy", "acceptance"],
            },
          ],
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const agyCard = await screen.findByRole("article", { name: "worker-agy" });
  expect(within(agyCard).getByText("ua can start this agent")).toBeTruthy();

  // worker-codex does not own box-1, so it must NOT be guessed as startable from the "codex" backend.
  const codexCard = screen.getByRole("article", { name: "worker-codex" });
  expect(within(codexCard).getByText("started by hand / unknown")).toBeTruthy();

  // A 401 on one panel inside Promise.allSettled clears signed-out cache.
  cleanup();
  answer = (tool, args) => {
    if (tool === "node_list") return [401, { message: "session expired" }];
    return defaultAnswer(tool, args);
  };
  const { client } = openAgents();
  client.setQueryData(["memory", "note", "secret"], { id: "secret" });
  await waitFor(() => {
    expect(client.getQueryData(["memory", "note", "secret"])).toBeUndefined();
    expect(client.getQueryData(["session"])).toBeNull();
  });
});

it("handles truncated completed/active task pages honestly and keeps non-blocking questions below working", async () => {
  // 1. Truncated doneTasks page must not display a stale task as newest.
  answer = (tool, args) => {
    if (tool === "task_list" && args.status === "open") {
    return [200, { tasks: [], truncated: false }];
  }
  if (tool === "task_list" && args.status === "done") {
      return [
        200,
        {
          truncated: true,
          tasks: [
            {
              id: 2308,
              title: "Old high-priority task",
              status: "done",
              claimed_by: "builder-2",
              completed_at: "2026-12-23T00:00:00Z",
              updated_at: "2026-12-23T00:00:00Z",
            },
          ],
        },
      ];
    }
    if (tool === "task_list" && args.status === "doing") {
      return [200, { truncated: true, tasks: [] }];
    }
    if (tool === "coordination_manage" && args.action === "question_list") {
      return [
        200,
        {
          questions: [
            {
              question_id: "q-nonblock",
              asked_by: "builder-1",
              task_id: 42,
              question: "FYI preference for later?",
              blocks: "nothing",
              created_at: "2026-12-30T01:38:00Z",
            },
          ],
        },
      ];
    }
    if (tool === "approval_pending") {
      return [200, { pending: [] }];
    }
    if (tool === "session_list") {
      return [
        200,
        {
          sessions: [
            {
              id: "sess-working",
              agent: "builder-1",
              kind: "interactive",
              status: "open",
              live: true,
              task_id: 42,
              task_title: "Working steadily",
              activity: "working",
              doing: "Running tests",
              doing_at: "2026-12-30T01:39:00Z",
              last_heartbeat_at: "2026-12-30T01:40:00Z",
            },
          ],
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();

  const alert = await screen.findByRole("alert", { name: "Incomplete agent data" });
  expect(alert.textContent).toContain("completed tasks for the last 7 days were truncated");
  expect(alert.textContent).toContain("active tasks list was truncated");

  // builder-2 must NOT display the truncated old task #2308 as newest and must NOT be marked "free".
  const card2 = screen.getByRole("article", { name: "builder-2" });
  expect(within(card2).queryByText("Old high-priority task")).toBeNull();
  expect(within(card2).getByText(/Last result may be incomplete/)).toBeTruthy();
  expect(within(card2).queryByText("free")).toBeNull();
  expect(within(card2).getByText("status unknown")).toBeTruthy();

  // builder-1 has a `blocks: "nothing"` question and a `working` session:
  // question stays listed under Waiting on you, but card keeps `working` (not `waits for a person`).
  const card1 = screen.getByRole("article", { name: "builder-1" });
  expect(within(card1).getByText("FYI preference for later?")).toBeTruthy();
  expect(within(card1).getByRole("link", { name: "Answer question" })).toBeTruthy();
  expect(within(card1).queryByText("waits for a person")).toBeNull();
  expect(within(card1).getAllByText("working").length).toBeGreaterThanOrEqual(1);
});

it("refreshes live board without re-fetching completed or open tasks on session events", async () => {
  vi.useFakeTimers();
  try {
    openAgents();
    await vi.waitFor(() => expect(calls).toHaveLength(9));
    const initialDoneCalls = calls.filter(
      (c) => c.tool === "task_list" && c.args.status === "done",
    ).length;
    const initialOpenCalls = calls.filter(
      (c) => c.tool === "task_list" && c.args.status === "open",
    ).length;
    expect(initialDoneCalls).toBe(1);
    expect(initialOpenCalls).toBe(1);

    const source = FakeEventSource.instances[0]!;
    source.emitOpen();
    source.emitChannel("agent.session.started");

    // Advance past the 2s settle debounce: board refetches (7 calls), done/open tasks do NOT refetch.
    await vi.advanceTimersByTimeAsync(2100);
    await vi.waitFor(() => expect(calls).toHaveLength(16));
    const afterSessionDoneCalls = calls.filter(
      (c) => c.tool === "task_list" && c.args.status === "done",
    ).length;
    const afterSessionOpenCalls = calls.filter(
      (c) => c.tool === "task_list" && c.args.status === "open",
    ).length;
    expect(afterSessionDoneCalls).toBe(1);
    expect(afterSessionOpenCalls).toBe(1);

    // Completing a task invalidates the done-tasks and open-tasks queries after the 15s task settle window.
    source.emitChannel("agent.task.completed");
    await vi.advanceTimersByTimeAsync(15_100);
    await vi.waitFor(() => {
      const doneCount = calls.filter(
        (c) => c.tool === "task_list" && c.args.status === "done",
      ).length;
      const openCount = calls.filter(
        (c) => c.tool === "task_list" && c.args.status === "open",
      ).length;
      expect(doneCount).toBe(2);
      expect(openCount).toBe(2);
    });

    // Message events with no open message panel do NOT trigger message_list calls.
    source.emitChannel("agent.message.inform");
    await vi.advanceTimersByTimeAsync(2100);
    expect(calls.some((c) => c.tool === "message_list")).toBe(false);
  } finally {
    vi.useRealTimers();
  }
});

it("assigns an existing open task with idempotency keys, plain wording, and without claiming or sending sender_kind", async () => {
  answer = (tool, args) => {
    if (tool === "task_list" && args.status === "open") {
      return [
        200,
        {
          tasks: [
            {
              id: 501,
              title: "Audit deployment checklist",
              status: "open",
              claimed_by: null,
              next_owner: null,
              updated_at: "2026-12-30T01:00:00Z",
            },
          ],
        },
      ];
    }
    if (tool === "task_update") {
      return [200, { id: args.id, next_owner: args.next_owner, status: "open", claimed_by: null }];
    }
    if (tool === "message_send") {
      return [
        200,
        {
          accepted: true,
          message_id: "msg-assign-501",
          seq: 410,
          act: args.act,
          conversation_id: "conv-501",
          from_agent: "operator",
          sender_kind: "person",
          to_agent: args.to_agent,
          to_session: args.to_session ?? null,
          task_id: args.task_id ?? null,
          target_live: Boolean(args.to_session),
          availability: {
            agent: args.to_agent,
            availability: "available",
            reason: "live_session",
            registry_state: "active",
            liveness: "live_session",
            live_session: true,
          },
          delivery: {
            state: "admitted",
            mode: "mailbox_pull",
            visible_to_recipient: true,
            appended: "no",
            summary:
              "Stored in the recipient's durable mailbox and immediately visible to message_inbox / message_list.",
          },
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const card1 = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card1).getByRole("button", { name: "Assign task" }));

  const panel = await within(card1).findByRole("region", { name: "Assign task to builder-1" });
  await waitFor(() => {
    expect(
      within(panel).getByRole("option", { name: /#501 · Audit deployment checklist/ }),
    ).toBeTruthy();
  });

  // Session choice is tucked under collapsed "More options" by default, and no raw "next_owner" jargon appears.
  const moreOptions = within(panel).getByText("More options").closest("details")!;
  expect(moreOptions.open).toBe(false);
  expect(panel.textContent).not.toContain("next_owner");

  fireEvent.change(within(panel).getByLabelText("Open task"), { target: { value: "501" } });
  fireEvent.change(within(panel).getByLabelText("Message to agent (optional)"), {
    target: { value: "Please take this next." },
  });
  fireEvent.click(within(panel).getByRole("button", { name: "Assign & message" }));

  await waitFor(() => {
    expect(panel.textContent).toContain(
      "Assigned task #501 to builder-1. It starts when builder-1 claims it.",
    );
  });
  expect(panel.textContent).not.toContain("next_owner");

  // Never calls task_claim.
  expect(calls.some((c) => c.tool === "task_claim")).toBe(false);

  const updateCall = calls.find((c) => c.tool === "task_update");
  expect(updateCall?.args.id).toBe(501);
  expect(updateCall?.args.next_owner).toBe("builder-1");
  expect(typeof updateCall?.args.idempotency_key).toBe("string");
  expect(String(updateCall?.args.idempotency_key).length).toBeGreaterThan(5);
  expect(updateCall?.csrf).toBe("csrf-agents-1");

  const sendCall = calls.find((c) => c.tool === "message_send");
  expect(sendCall?.args.to_agent).toBe("builder-1");
  expect(sendCall?.args.act).toBe("request");
  expect(sendCall?.args.body).toBe("Task #501: Please take this next.");
  expect(sendCall?.args.task_id).toBe(501);
  expect(sendCall?.args.expects_reply).toBe(true);
  expect(typeof sendCall?.args.message_id).toBe("string");
  expect("sender_kind" in (sendCall?.args ?? {})).toBe(false);
  expect(sendCall?.csrf).toBe("csrf-agents-1");

  // Honest delivery notice reflects live session + mailbox pull (not pushed) and server sender_kind.
  const deliveryStatus = within(panel).getByRole("status", { name: "Message delivery status" });
  expect(deliveryStatus.textContent).toContain("live session is running");
  expect(deliveryStatus.textContent).toContain("mailbox pull, not pushed");
  expect(deliveryStatus.querySelector("[data-sender-kind='person']")?.textContent).toContain(
    "sent as person",
  );
  expect(within(panel).getByRole("link", { name: "task #501" }).getAttribute("href")).toBe(
    "/ui/app/work?task=501",
  );
});

it("reuses the same idempotency_key on a lost task_add response and produces one task and one message", async () => {
  const createdByKey = new Map<string, number>();
  let nextTaskId = 700;
  let addCalls = 0;

  answer = (tool, args) => {
    if (tool === "task_list" && args.status === "open") {
      return [200, { tasks: [] }];
    }
    if (tool === "task_add") {
      addCalls += 1;
      const key = String(args.idempotency_key ?? "");
      let id = createdByKey.get(key);
      if (id === undefined) {
        id = nextTaskId++;
        createdByKey.set(key, id);
      }
      // First response is lost after server committed the task.
      if (addCalls === 1) {
        return [502, { message: "gateway timeout (response lost)" }];
      }
      return [200, { id }];
    }
    if (tool === "task_update") {
      return [200, { id: args.id, next_owner: args.next_owner, status: "open" }];
    }
    if (tool === "message_send") {
      return [
        200,
        {
          accepted: true,
          message_id: "hub-msg-700",
          seq: 500,
          act: args.act,
          conversation_id: "conv-700",
          to_agent: args.to_agent,
          task_id: args.task_id,
          sender_kind: "person",
          availability: {
            agent: args.to_agent,
            availability: "available",
            reason: "live_session",
            registry_state: "active",
            liveness: "live_session",
            live_session: true,
          },
          delivery: { state: "admitted", mode: "mailbox_pull", appended: "no" },
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const card1 = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card1).getByRole("button", { name: "Assign task" }));
  const panel = await within(card1).findByRole("region", { name: "Assign task to builder-1" });

  fireEvent.click(within(panel).getByRole("tab", { name: "New task" }));
  fireEvent.change(within(panel).getByLabelText("Title"), {
    target: { value: "Idempotent creation test" },
  });
  fireEvent.click(within(panel).getByRole("button", { name: "Create, assign & message" }));

  // First attempt loses the response after server created task #700.
  await waitFor(() => {
    expect(within(panel).getByRole("alert").textContent).toContain("response lost");
  });

  // Retrying sends the EXACT same idempotency_key -> server replays task #700 -> one task, one message.
  fireEvent.click(within(panel).getByRole("button", { name: "Create, assign & message" }));
  await waitFor(() => {
    expect(panel.textContent).toContain(
      "Created and assigned task #700 to builder-1. It starts when builder-1 claims it.",
    );
  });

  const taskAddCalls = calls.filter((c) => c.tool === "task_add");
  expect(taskAddCalls).toHaveLength(2);
  expect(taskAddCalls[0]!.args.idempotency_key).toBe(taskAddCalls[1]!.args.idempotency_key);
  expect(createdByKey.size).toBe(1);
  expect(calls.filter((c) => c.tool === "message_send")).toHaveLength(1);
  expect(calls.some((c) => c.tool === "task_claim")).toBe(false);
});

it("locks to continue-from-failed-step once a task exists and reuses the same message_id on retry", async () => {
  let updateAttempts = 0;
  let sendAttempts = 0;
  answer = (tool, args) => {
    if (tool === "task_list" && args.status === "open") {
      return [200, { tasks: [] }];
    }
    if (tool === "task_add") {
      return [200, { id: 612 }];
    }
    if (tool === "task_update") {
      updateAttempts += 1;
      if (updateAttempts === 1) {
        return [500, { message: "temporary database lock" }];
      }
      return [200, { id: args.id, next_owner: args.next_owner, status: "open" }];
    }
    if (tool === "message_send") {
      sendAttempts += 1;
      if (sendAttempts === 1) {
        return [202, { approval_id: 901 }];
      }
      return [
        200,
        {
          accepted: true,
          message_id: "msg-retry-612",
          seq: 420,
          act: args.act,
          conversation_id: "conv-612",
          to_agent: args.to_agent,
          task_id: args.task_id,
          sender_kind: "person",
          availability: {
            agent: args.to_agent,
            availability: "degraded",
            reason: "heartbeat_stale",
            registry_state: "active",
            liveness: "stale",
            live_session: false,
          },
          delivery_warning:
            "builder-stale is active in the registry, but its last heartbeat is stale with no live session; the message is stored in its mailbox and will wait",
          delivery: {
            state: "admitted",
            mode: "mailbox_pull",
            visible_to_recipient: true,
            appended: "no",
            summary: "Stored in the recipient's durable mailbox.",
          },
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const staleCard = await screen.findByRole("article", { name: "builder-stale" });
  fireEvent.click(within(staleCard).getByRole("button", { name: "Assign task" }));
  const panel = await within(staleCard).findByRole("region", {
    name: "Assign task to builder-stale",
  });

  fireEvent.click(within(panel).getByRole("tab", { name: "New task" }));
  fireEvent.change(within(panel).getByLabelText("Title"), {
    target: { value: "Verify stale agent wake path" },
  });
  fireEvent.click(within(panel).getByRole("button", { name: "Create, assign & message" }));

  // Step 2 (task_update) fails: create button is gone; only "Continue assigning task #612" is offered.
  await waitFor(() => {
    expect(within(panel).getByRole("button", { name: "Continue assigning task #612" })).toBeTruthy();
  });
  expect(within(panel).queryByRole("button", { name: "Create, assign & message" })).toBeNull();
  expect(calls.filter((c) => c.tool === "task_add")).toHaveLength(1);

  // Continuing runs task_update (same key) -> succeeds, then message_send parks 202.
  fireEvent.click(within(panel).getByRole("button", { name: "Continue assigning task #612" }));
  await waitFor(() => {
    expect(within(panel).getByRole("button", { name: "Send message for task #612" })).toBeTruthy();
  });
  expect(within(panel).getByRole("link", { name: "Open the approval" }).getAttribute("href")).toBe(
    "/ui/app/approvals/901",
  );
  expect(calls.filter((c) => c.tool === "task_add")).toHaveLength(1);
  const updateCalls = calls.filter((c) => c.tool === "task_update");
  expect(updateCalls).toHaveLength(2);
  expect(updateCalls[0]!.args.idempotency_key).toBe(updateCalls[1]!.args.idempotency_key);

  // Continuing message sends ONLY message_send with the exact same message_id.
  fireEvent.click(within(panel).getByRole("button", { name: "Send message for task #612" }));
  await waitFor(() => {
    expect(panel.textContent).toContain("Created and assigned task #612 to builder-stale");
  });
  expect(calls.filter((c) => c.tool === "task_add")).toHaveLength(1);
  const sendCalls = calls.filter((c) => c.tool === "message_send");
  expect(sendCalls).toHaveLength(2);
  expect(sendCalls[0]!.args.message_id).toBe(sendCalls[1]!.args.message_id);

  const delivery = within(panel).getByRole("status", { name: "Message delivery status" });
  expect(delivery.textContent).toContain("no live session");
  expect(delivery.textContent).toContain("next checks its inbox");
  expect(delivery.textContent).toContain("last heartbeat is stale");
});

it("warns and requires confirmation before assigning over another agent or onto a closed typed task", async () => {
  answer = (tool, args) => {
    if (tool === "task_list" && args.status === "open") {
      return [
        200,
        {
          tasks: [
            {
              id: 502,
              title: "Already assigned elsewhere",
              status: "open",
              claimed_by: null,
              next_owner: "builder-2",
              updated_at: "2026-12-30T01:00:00Z",
            },
          ],
        },
      ];
    }
    if (tool === "platform_object_get" && args.kind === "task" && args.id === "888") {
      return [
        200,
        {
          uri: "unified-agent://tasks/888",
          task: {
            id: 888,
            title: "Finished work held by builder-2",
            status: "done",
            claimed_by: "builder-2",
            next_owner: null,
            updated_at: "2026-12-29T12:00:00Z",
          },
        },
      ];
    }
    if (tool === "task_update") {
      return [200, { id: args.id, next_owner: args.next_owner, status: "open" }];
    }
    if (tool === "message_send") {
      return [
        200,
        {
          accepted: true,
          message_id: "msg-override",
          seq: 510,
          act: args.act,
          to_agent: args.to_agent,
          task_id: args.task_id,
          sender_kind: "person",
          availability: {
            agent: args.to_agent,
            availability: "available",
            reason: "live_session",
            registry_state: "active",
            liveness: "live_session",
            live_session: true,
          },
          delivery: { state: "admitted", mode: "mailbox_pull", appended: "no" },
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const card1 = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card1).getByRole("button", { name: "Assign task" }));
  const panel = await within(card1).findByRole("region", { name: "Assign task to builder-1" });

  // 1. Open task in list already assigned to builder-2 -> warns and does NOT call task_update yet.
  await waitFor(() => {
    expect(
      within(panel).getByRole("option", {
        name: /#502 · Already assigned elsewhere \(assigned to builder-2\)/,
      }),
    ).toBeTruthy();
  });
  fireEvent.change(within(panel).getByLabelText("Open task"), { target: { value: "502" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Assign & message" }));

  const warn1 = await within(panel).findByRole("alert", { name: "Confirm reassigning task" });
  expect(warn1.textContent).toContain("Task #502 is already assigned to builder-2.");
  expect(calls.some((c) => c.tool === "task_update")).toBe(false);

  // Cancel and instead type a task # not in the open list (#888, closed & claimed by builder-2).
  fireEvent.click(within(warn1).getByRole("button", { name: "Cancel" }));
  fireEvent.change(within(panel).getByLabelText("Task #"), { target: { value: "888" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Assign & message" }));

  const warn2 = await within(panel).findByRole("alert", { name: "Confirm reassigning task" });
  expect(warn2.textContent).toContain("Task #888 is already done.");
  expect(warn2.textContent).toContain("Task #888 is currently claimed by builder-2.");
  expect(calls.some((c) => c.tool === "platform_object_get" && c.args.id === "888")).toBe(true);
  expect(calls.some((c) => c.tool === "task_update")).toBe(false);

  // Confirming proceeds with task_update and message_send.
  fireEvent.click(within(warn2).getByRole("button", { name: "Assign to builder-1 anyway" }));
  await waitFor(() => {
    expect(panel.textContent).toContain("Assigned task #888 to builder-1");
  });
  expect(calls.filter((c) => c.tool === "task_update")).toHaveLength(1);
});

it("shows direct conversation first, restricts Reply to agent->person messages, keeps options collapsed, and reuses message_id on retry", async () => {
  let rejectNextSend = false;
  answer = (tool, args) => {
    if (tool === "message_list" && args.to_agent === "builder-1") {
      return [
        200,
        {
          messages: [
            {
              message_id: "msg-1",
              seq: 10,
              created_at: "2026-12-30T01:30:00Z",
              from_agent: "operator",
              sender_kind: "person",
              to_agent: "builder-1",
              act: "request",
              conversation_id: "conv-alpha",
              task_id: 42,
              body: "Please check shard 4.",
              read_at: "2026-12-30T01:31:00Z",
              delivery: { state: "read" },
            },
            {
              message_id: "msg-other-1",
              seq: 8,
              created_at: "2026-12-30T01:25:00Z",
              from_agent: "builder-2",
              sender_kind: "agent",
              to_agent: "builder-1",
              act: "inform",
              conversation_id: "conv-peer",
              body: "Peer agent chatter.",
              delivery: { state: "admitted" },
            },
            {
              message_id: "msg-hub-1",
              seq: 5,
              created_at: "2026-12-30T01:20:00Z",
              from_agent: "hub-node",
              sender_kind: "hub",
              to_agent: "builder-1",
              act: "inform",
              conversation_id: "conv-older",
              body: "Node notice.",
              delivery: { state: "admitted" },
            },
          ],
        },
      ];
    }
    if (tool === "message_list" && args.from_agent === "builder-1") {
      return [
        200,
        {
          messages: [
            {
              message_id: "msg-2",
              seq: 11,
              created_at: "2026-12-30T01:35:00Z",
              from_agent: "builder-1",
              sender_kind: "agent",
              to_agent: "operator",
              act: "inform",
              conversation_id: "conv-alpha",
              reply_to: "msg-1",
              task_id: 42,
              body: "Shard 4 is green now.",
              delivery: { state: "admitted" },
            },
          ],
        },
      ];
    }
    if (tool === "message_send") {
      if (rejectNextSend) {
        return [403, { message: "message_send is not in this profile" }];
      }
      return [
        200,
        {
          accepted: true,
          message_id: "msg-3",
          seq: 12,
          act: args.act,
          conversation_id: args.conversation_id ?? "conv-alpha",
          reply_to: args.reply_to ?? null,
          from_agent: "operator",
          sender_kind: "person",
          to_agent: args.to_agent,
          to_session: args.to_session ?? null,
          task_id: args.task_id ?? null,
          target_live: true,
          availability: {
            agent: args.to_agent,
            availability: "available",
            reason: "live_session",
            registry_state: "active",
            liveness: "live_session",
            live_session: true,
          },
          delivery: {
            state: "admitted",
            mode: "mailbox_pull",
            visible_to_recipient: true,
            appended: "no",
            summary: "Stored in durable mailbox.",
          },
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const card1 = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card1).getByRole("button", { name: "Message" }));

  const panel = await within(card1).findByRole("region", { name: "Messages with builder-1" });
  await waitFor(() => {
    expect(within(panel).getByText("Shard 4 is green now.")).toBeTruthy();
  });

  // Read-only guarantee: uses message_list, never message_inbox.
  expect(
    calls.some((c) => c.tool === "coordination_manage" && c.args.action === "message_inbox"),
  ).toBe(false);
  expect(within(panel).getByText(/never marks them read/)).toBeTruthy();

  // Simple by default: "More options" is collapsed, and no raw conversation/message IDs appear in visible text.
  const moreOptions = within(panel).getByText("More options").closest("details")!;
  expect(moreOptions.open).toBe(false);
  expect(panel.textContent).not.toContain("conv-alpha");
  expect(panel.textContent).not.toContain("msg-2");

  // Default view shows ONLY direct conversation between operator and builder-1 (hides builder-2 & hub-node mail).
  expect(within(panel).getByText("Please check shard 4.")).toBeTruthy();
  expect(within(panel).getByText("Shard 4 is green now.")).toBeTruthy();
  expect(within(panel).queryByText("Peer agent chatter.")).toBeNull();
  expect(within(panel).queryByText("Node notice.")).toBeNull();

  // Expand "Show all mail (2 other)": shows other mail with hub/agent badges,
  // yet Reply is STILL offered ONLY on builder-1 -> operator (NOT on operator -> builder-1, builder-2 -> builder-1, or hub-node -> builder-1).
  fireEvent.click(within(panel).getByRole("button", { name: "Show all mail (2 other)" }));
  expect(within(panel).getByText("Peer agent chatter.")).toBeTruthy();
  expect(within(panel).getByText("Node notice.")).toBeTruthy();
  expect(panel.querySelector("[data-sender-kind='person']")?.textContent).toBe("person");
  expect(panel.querySelector("[data-sender-kind='agent']")?.textContent).toBe("agent");
  expect(panel.querySelector("[data-sender-kind='hub']")?.textContent).toBe("hub");
  expect(within(panel).getByText("Shard 4 is green now.").tagName).toBe("BDI");

  expect(within(panel).getAllByRole("button", { name: "Reply" })).toHaveLength(1);
  const peerItem = within(panel).getByText("Peer agent chatter.").closest("li")!;
  expect(within(peerItem).queryByRole("button", { name: "Reply" })).toBeNull();
  const sentItem = within(panel).getByText("Please check shard 4.").closest("li")!;
  expect(within(sentItem).queryByRole("button", { name: "Reply" })).toBeNull();

  // Click Reply on builder-1's reply (msg-2).
  const msg2Item = within(panel).getByText("Shard 4 is green now.").closest("li")!;
  fireEvent.click(within(msg2Item).getByRole("button", { name: "Reply" }));
  expect(within(panel).getByText(/Replying to/)).toBeTruthy();
  expect(panel.textContent).not.toContain("msg-2");

  const textarea = within(panel).getByLabelText("Message") as HTMLTextAreaElement;
  fireEvent.change(textarea, { target: { value: "Great, please open the PR." } });

  // Open More options to pick a specific session before sending.
  fireEvent.click(within(panel).getByText("More options"));
  fireEvent.change(within(panel).getByLabelText("Deliver to"), { target: { value: "sess-1" } });

  // First test 403 refusal: shows alert, preserves draft text, and keeps the same message_id on retry.
  rejectNextSend = true;
  fireEvent.click(within(panel).getByRole("button", { name: "Send reply" }));
  await waitFor(() => {
    expect(within(panel).getByRole("alert").textContent).toContain(
      "message_send is not in this profile",
    );
  });
  expect(textarea.value).toBe("Great, please open the PR.");

  // Retry succeeds with the EXACT same message_id and NEVER sends sender_kind.
  rejectNextSend = false;
  fireEvent.click(within(panel).getByRole("button", { name: "Send reply" }));

  await waitFor(() => {
    expect(within(panel).getByRole("status", { name: "Message delivery status" })).toBeTruthy();
  });
  const sentCalls = calls.filter((c) => c.tool === "message_send");
  expect(sentCalls).toHaveLength(2);
  expect(sentCalls[0]!.args.message_id).toBe(sentCalls[1]!.args.message_id);
  const okSend = sentCalls[1]!;
  expect(okSend.args.to_agent).toBe("builder-1");
  expect(okSend.args.act).toBe("request");
  expect(okSend.args.body).toBe("Great, please open the PR.");
  expect(okSend.args.to_session).toBe("sess-1");
  expect(okSend.args.task_id).toBe(42);
  expect(okSend.args.reply_to).toBe("msg-2");
  expect(okSend.args.conversation_id).toBe("conv-alpha");
  expect(okSend.args.expects_reply).toBe(true);
  expect("sender_kind" in okSend.args).toBe(false);
  expect(textarea.value).toBe("");
});

it("allows messaging an offline agent from the folded disclosure with honest mailbox-pull delivery status", async () => {
  answer = (tool, args) => {
    if (tool === "message_list") {
      return [200, { messages: [] }];
    }
    if (tool === "message_send") {
      return [
        200,
        {
          accepted: true,
          message_id: "msg-offline-1",
          seq: 500,
          act: args.act,
          conversation_id: "conv-off",
          to_agent: args.to_agent,
          sender_kind: "person",
          availability: {
            agent: args.to_agent,
            availability: "unavailable",
            reason: "agent_paused",
            registry_state: "paused",
            liveness: "offline",
            live_session: false,
          },
          delivery_warning:
            "sleeper-1 is paused in the agent registry; the message is stored in its mailbox and will wait until resumed",
          delivery: {
            state: "admitted",
            mode: "mailbox_pull",
            visible_to_recipient: true,
            appended: "no",
            summary: "Stored in the recipient's durable mailbox.",
          },
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const summary = await screen.findByText("Offline agents without active work (2)");
  fireEvent.click(summary);
  const sleeperRow = screen.getByText("sleeper-1").closest("tr")!;
  fireEvent.click(within(sleeperRow).getByRole("button", { name: "Message" }));

  const panel = await screen.findByRole("region", { name: "Messages with sleeper-1" });
  fireEvent.change(within(panel).getByLabelText("Message"), {
    target: { value: "Check in when you resume." },
  });
  fireEvent.click(within(panel).getByRole("button", { name: "Send" }));

  const status = await within(panel).findByRole("status", { name: "Message delivery status" });
  expect(status.textContent).toContain("agent is paused");
  expect(status.textContent).toContain("will wait until resumed");
});

it("detects session_list truncation at COORD_PAGE_SIZE using the real response shape", async () => {
  const fullPageSessions = Array.from({ length: 200 }, (_, i) => ({
    id: `sess-${i}`,
    agent: "builder-1",
    kind: "interactive",
    status: "open",
    live: true,
    activity: "working",
    doing: `Work item ${i}`,
    last_heartbeat_at: "2026-12-30T01:40:00Z",
  }));

  answer = (tool, args) => {
    if (tool === "session_list") {
      // Real session_list response shape: {sessions, open, live, total} with no `truncated` key.
      return [
        200,
        {
          sessions: fullPageSessions,
          open: fullPageSessions.length,
          live: fullPageSessions.length,
          total: fullPageSessions.length,
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const alert = await screen.findByRole("alert", { name: "Incomplete agent data" });
  expect(alert.textContent).toContain("open sessions list was truncated");
  expect(alert.textContent).toContain("none are marked free");

  const card2 = screen.getByRole("article", { name: "builder-2" });
  expect(within(card2).queryByText("free")).toBeNull();
  expect(within(card2).getByText("status unknown")).toBeTruthy();
});

it("detects question_list truncation when total > count and blocks free/nothing-waiting states", async () => {
  answer = (tool, args) => {
    if (tool === "coordination_manage" && args.action === "question_list") {
      // Real question_list response shape: {questions, count, total, state}.
      return [
        200,
        {
          questions: [
            {
              question_id: "q-101",
              asked_by: "builder-1",
              task_id: 42,
              question: "First open question",
              blocks: "part",
              created_at: "2026-12-30T01:38:00Z",
            },
          ],
          count: 1,
          total: 5,
          state: "open",
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const alert = await screen.findByRole("alert", { name: "Incomplete agent data" });
  expect(alert.textContent).toContain("open questions list was truncated (1 of 5 shown)");
  expect(alert.textContent).toContain("none are marked free");

  // builder-2 has no visible questions or approvals, yet must not be shown as "free" or "Nothing waiting."
  const card2 = screen.getByRole("article", { name: "builder-2" });
  expect(within(card2).queryByText("free")).toBeNull();
  expect(within(card2).getByText("status unknown")).toBeTruthy();
  expect(within(card2).queryByText("Nothing waiting.")).toBeNull();
  expect(within(card2).getByText(/Wait checks are incomplete/)).toBeTruthy();
});

// ---------------------------------------------------------------------------
// Start and Stop controls (#3467 Part 2)
// ---------------------------------------------------------------------------

const VALID_SHA = "a".repeat(64);
const UPDATED_SHA = "b".repeat(64);

function ownerStartSession(overrides: Record<string, unknown> = {}) {
  return {
    identity: "operator",
    kind: "human",
    verified: true,
    auth: "cookie",
    org_id: "default",
    hub_owner: true,
    owner_dispatch_self_approve_enabled: true,
    csrf_token: "csrf-start-1",
    ...overrides,
  };
}

function makeParkedDispatchApproval(
  id: number,
  overrides: {
    status?: string;
    run_id?: string | null;
    payload?: Record<string, unknown>;
    payload_complete?: boolean;
    payload_omissions?: string[];
    approver?: { may_approve: "yes" | "no"; reason?: string };
    pass?: { state: string; expires_at?: string };
  } = {},
) {
  const promptText = "Implement task #42 cleanly";
  const promptBytes = new TextEncoder().encode(promptText).length;
  return {
    id,
    tool: "dispatch_task",
    status: overrides.status ?? "pending",
    run_id: overrides.run_id ?? null,
    payload_complete: overrides.payload_complete ?? true,
    payload_omissions: overrides.payload_omissions ?? [],
    payload: {
      task_id: 42,
      run_id: `run-42-${id}`,
      agent: "builder-1",
      node: "worker-node",
      backend: "agy",
      node_cwd: "/srv/work/repo/.worktrees/task-42",
      node_timeout_s: 1800,
      prompt_source: "task",
      prompt_text: promptText,
      prompt_bytes: promptBytes,
      prompt_sha256: VALID_SHA,
      review_on_finish: true,
      reviewer_label: "operator",
      ...(overrides.payload ?? {}),
    },
    approver: overrides.approver ?? { may_approve: "yes" },
    pass: overrides.pass,
  };
}

function startBaseAnswer(
  tool: string,
  args: Record<string, unknown>,
  extra?: {
    worktreePath?: string | null;
    taskStatus?: string;
    worktreeRoots?: string[];
    nodesOverride?: unknown[];
  },
): [number, unknown] {
  if (tool === "node_list") {
    return [
      200,
      {
        nodes: extra?.nodesOverride ?? [
          {
            node: "worker-node",
            agent: "builder-1",
            status: "live",
            live: true,
            detail: "full",
            backends: ["agy", "codex", "acceptance"],
            worktree_roots: extra?.worktreeRoots ?? ["/srv/work"],
          },
        ],
      },
    ];
  }
  if (tool === "task_list" && args.status === "open") {
    return [
      200,
      {
        tasks: [{ id: 42, title: "Build start flow", status: "open" }],
      },
    ];
  }
  if (tool === "platform_object_get" && args.kind === "task") {
    return [
      200,
      {
        uri: `ua://task/${String(args.id)}`,
        task: {
          id: Number(args.id),
          title: "Build start flow",
          notes: null,
          status: extra?.taskStatus ?? "open",
          priority: "high",
          project: "ua-rust",
          domain: "general",
          lane: "default",
          claimed_by: null,
          lock_expires_at: null,
          parent_id: null,
          next_owner: "builder-1",
          waiting_on: null,
          due_at: null,
          evidence_ref: null,
          branch: "builder-1/task-42",
          worktree_path:
            extra && "worktreePath" in extra
              ? extra.worktreePath
              : "/srv/work/repo/.worktrees/task-42",
          created_at: "2026-12-30T01:00:00Z",
          updated_at: "2026-12-30T01:00:00Z",
          completed_at: null,
          untrusted: false,
        },
      },
    ];
  }
  return defaultAnswer(tool, args);
}

it("shows Start only to eligible owners on startable agents and states plainly when another person must approve", async () => {
  // 1. Hub owner with config key OFF: no Start button, plain message that another person must approve.
  sessionReply = ownerStartSession({ owner_dispatch_self_approve_enabled: false });
  answer = (tool, args) => startBaseAnswer(tool, args);
  openAgents();

  const card1Off = await screen.findByRole("article", { name: "builder-1" });
  expect(within(card1Off).queryByRole("button", { name: "Start" })).toBeNull();
  expect(within(card1Off).getByText(/Another person must approve starting a run/i)).toBeTruthy();
  expect(within(card1Off).getByText(/turned off in hub settings/i)).toBeTruthy();

  // Manual agent (no owned node) shows neither Start nor the self-approval note.
  const card2Off = screen.getByRole("article", { name: "builder-2" });
  expect(within(card2Off).queryByRole("button", { name: "Start" })).toBeNull();
  expect(within(card2Off).queryByText(/Another person must approve/i)).toBeNull();
  cleanup();

  // 2. Non-owner human (real hub returns kind: "person") even when config key is ON: no Start button, plain message.
  sessionReply = ownerStartSession({
    kind: "person",
    hub_owner: false,
    owner_dispatch_self_approve_enabled: true,
  });
  openAgents();

  const card1NonOwner = await screen.findByRole("article", { name: "builder-1" });
  expect(within(card1NonOwner).queryByRole("button", { name: "Start" })).toBeNull();
  expect(
    within(card1NonOwner).getByText(/Another person must approve starting a run.*only the hub owner/i),
  ).toBeTruthy();
  cleanup();

  // 3. Non-default org (real hub returns kind: "person" for non-hub-owners): org_owner sees Start; member does not.
  sessionReply = ownerStartSession({
    kind: "person",
    org_id: "acme",
    hub_owner: false,
    owner_dispatch_self_approve_enabled: false,
    memberships: [{ org_id: "acme", identity: "operator", role: "member" }],
  });
  openAgents();
  const card1Member = await screen.findByRole("article", { name: "builder-1" });
  expect(within(card1Member).queryByRole("button", { name: "Start" })).toBeNull();
  expect(within(card1Member).getByText(/only an organization owner/i)).toBeTruthy();
  cleanup();

  sessionReply = ownerStartSession({
    kind: "person",
    org_id: "acme",
    hub_owner: false,
    owner_dispatch_self_approve_enabled: false,
    memberships: [{ org_id: "acme", identity: "operator", role: "org_owner" }],
  });
  openAgents();
  const card1OrgOwner = await screen.findByRole("article", { name: "builder-1" });
  expect(within(card1OrgOwner).getByRole("button", { name: "Start" })).toBeTruthy();
  cleanup();

  // 4. Hub owner with config ON, but owned node is offline: no enabled Start button, plain offline note.
  sessionReply = ownerStartSession();
  answer = (tool, args) =>
    startBaseAnswer(tool, args, {
      nodesOverride: [
        {
          node: "worker-node",
          agent: "builder-1",
          status: "offline",
          live: false,
          backends: ["agy"],
        },
      ],
    });
  openAgents();
  const card1OfflineNode = await screen.findByRole("article", { name: "builder-1" });
  expect(within(card1OfflineNode).queryByRole("button", { name: "Start" })).toBeNull();
  expect(within(card1OfflineNode).getByText(/Start unavailable: Node worker-node is offline/i)).toBeTruthy();
});

it("blocks pre-park when task worktree_path is missing, relative, outside node roots, or task is terminal", async () => {
  sessionReply = ownerStartSession();

  // Missing worktree_path
  answer = (tool, args) => startBaseAnswer(tool, args, { worktreePath: null });
  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card).getByRole("button", { name: "Start" }));
  const panel = await within(card).findByRole("region", { name: "Start builder-1" });

  fireEvent.change(within(panel).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Preview start" }));

  const alertMissing = await within(panel).findByRole("alert");
  expect(alertMissing.textContent).toContain("no valid absolute working directory");
  expect(calls.some((c) => c.tool === "dispatch_task")).toBe(false);
  cleanup();

  // Worktree outside node's configured worktree_roots
  calls = [];
  answer = (tool, args) =>
    startBaseAnswer(tool, args, {
      worktreePath: "/elsewhere/repo/.worktrees/task-42",
      worktreeRoots: ["/srv/work"],
    });
  openAgents();
  const card2 = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card2).getByRole("button", { name: "Start" }));
  const panel2 = await within(card2).findByRole("region", { name: "Start builder-1" });
  fireEvent.change(within(panel2).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel2).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel2).getByRole("button", { name: "Preview start" }));

  const alertOutside = await within(panel2).findByRole("alert");
  expect(alertOutside.textContent).toContain("outside node worker-node's configured roots");
  expect(calls.some((c) => c.tool === "dispatch_task")).toBe(false);
  cleanup();

  // Terminal task
  calls = [];
  answer = (tool, args) => startBaseAnswer(tool, args, { taskStatus: "done" });
  openAgents();
  const card3 = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card3).getByRole("button", { name: "Start" }));
  const panel3 = await within(card3).findByRole("region", { name: "Start builder-1" });
  fireEvent.change(within(panel3).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel3).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel3).getByRole("button", { name: "Preview start" }));

  const alertDone = await within(panel3).findByRole("alert");
  expect(alertDone.textContent).toContain("already done");
  expect(calls.some((c) => c.tool === "dispatch_task")).toBe(false);
});

it("completes the two-step Start flow: parks, shows stored DispatchPreview, resolves one-shot approval, and replays identical dispatch_task without idempotency_key", async () => {
  sessionReply = ownerStartSession();
  let dispatchCalls = 0;
  const approvalActions: Array<{ body: Record<string, unknown>; csrf: string | undefined }> = [];

  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      dispatchCalls += 1;
      if (dispatchCalls === 1) {
        return [202, { ok: false, error: "approval_required", approval_id: 91, status: "pending" }];
      }
      return [
        200,
        {
          ok: true,
          run_id: "run-42-91",
          state: "launched",
          fence: 1,
          routed: "node",
          node: "worker-node",
          backend: "agy",
          cwd: "/srv/work/repo/.worktrees/task-42",
          item_id: "item-91",
          task_id: 42,
        },
      ];
    }
    return startBaseAnswer(tool, args);
  };

  customFetch = (url, init) => {
    if (url === "/api/approvals/91") {
      return Promise.resolve(Response.json(makeParkedDispatchApproval(91)));
    }
    if (url === "/api/action/approval") {
      approvalActions.push({
        body: JSON.parse(String(init?.body ?? "{}")),
        csrf: (init?.headers as Record<string, string>)?.["x-csrf-token"],
      });
      return Promise.resolve(Response.json({ ok: true, id: 91, status: "approved" }));
    }
    return null;
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card).getByRole("button", { name: "Start" }));
  const panel = await within(card).findByRole("region", { name: "Start builder-1" });

  fireEvent.change(within(panel).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Preview start" }));

  // Reused DispatchPreview renders the exact stored node binding & prompt SHA-256.
  const preview = await within(panel).findByRole("region", { name: "Node dispatch" });
  expect(preview.textContent).toContain("run-42-91");
  expect(preview.textContent).toContain("/srv/work/repo/.worktrees/task-42");
  expect(preview.textContent).toContain("Implement task #42 cleanly");
  expect(preview.textContent).toContain(VALID_SHA);

  fireEvent.click(within(panel).getByRole("button", { name: "Confirm & start" }));

  const started = await within(panel).findByRole("status", { name: "Started builder-1" });
  expect(started.textContent).toContain("Started builder-1 on worker-node (agy)");
  expect(within(started).getByRole("link", { name: "run-42-91" }).getAttribute("href")).toBe(
    "/ui/app/runs/run-42-91",
  );

  // Verify CSRF, one-shot approval (no pass_scope), and byte-identical dispatch_task without idempotency_key.
  expect(approvalActions).toHaveLength(1);
  expect(approvalActions[0]!.csrf).toBe("csrf-start-1");
  expect(approvalActions[0]!.body).toEqual({
    id: 91,
    decision: "approve",
    reason: "Approved via Agents Start",
  });
  expect("pass_scope" in approvalActions[0]!.body).toBe(false);

  const dispatches = calls.filter((c) => c.tool === "dispatch_task");
  expect(dispatches).toHaveLength(2);
  expect(dispatches[0]!.csrf).toBe("csrf-start-1");
  expect(dispatches[1]!.csrf).toBe("csrf-start-1");
  expect(dispatches[0]!.args).toEqual({
    task_id: 42,
    agent: "builder-1",
    node: "worker-node",
    backend: "agy",
    node_cwd: "/srv/work/repo/.worktrees/task-42",
    review_on_finish: true,
  });
  expect(dispatches[1]!.args).toEqual(dispatches[0]!.args);
  expect("idempotency_key" in dispatches[0]!.args).toBe(false);
});

it("blocks Confirm when the hub silently falls back to a generic node root or payload is incomplete, and Withdraw denies the pending approval", async () => {
  sessionReply = ownerStartSession();
  const approvalActions: Record<string, unknown>[] = [];

  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      return [202, { ok: false, error: "approval_required", approval_id: 95, status: "pending" }];
    }
    return startBaseAnswer(tool, args);
  };

  customFetch = (url, init) => {
    if (url === "/api/approvals/95") {
      return Promise.resolve(
        Response.json(
          makeParkedDispatchApproval(95, {
            payload: { node_cwd: "/srv/work" }, // silent fallback to node root!
          }),
        ),
      );
    }
    if (url === "/api/action/approval") {
      approvalActions.push(JSON.parse(String(init?.body ?? "{}")));
      return Promise.resolve(Response.json({ ok: true, id: 95, status: "denied" }));
    }
    return null;
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card).getByRole("button", { name: "Start" }));
  const panel = await within(card).findByRole("region", { name: "Start builder-1" });

  fireEvent.change(within(panel).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Preview start" }));

  const alert = await within(panel).findByRole("alert");
  expect(alert.textContent).toContain("Working directory mismatch");
  expect(alert.textContent).toContain("node root /srv/work");

  const confirmBtn = within(panel).getByRole("button", { name: "Confirm & start" }) as HTMLButtonElement;
  expect(confirmBtn.disabled).toBe(true);

  fireEvent.click(within(panel).getByRole("button", { name: "Withdraw" }));
  await within(panel).findByText(/Cancelled pending approval #95/i);
  expect(approvalActions).toEqual([
    { id: 95, decision: "deny", reason: "Cancelled before start" },
  ]);
});

it("handles owner_dispatch_self_approve_disabled at park and self_approval at confirm cleanly", async () => {
  sessionReply = ownerStartSession();

  // Case A: kill switch flipped off before Park.
  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      return [
        403,
        {
          ok: false,
          error: "denied",
          reason_code: "owner_dispatch_self_approve_disabled",
          message: "owner dispatch self-approval is disabled",
        },
      ];
    }
    return startBaseAnswer(tool, args);
  };

  let fetchedApprovalDetail = false;
  customFetch = (url) => {
    if (url.startsWith("/api/approvals/")) {
      fetchedApprovalDetail = true;
    }
    return null;
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card).getByRole("button", { name: "Start" }));
  const panel = await within(card).findByRole("region", { name: "Start builder-1" });
  fireEvent.change(within(panel).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Preview start" }));

  const disabledAlert = await within(panel).findByRole("alert");
  expect(disabledAlert.textContent).toContain("Self-approval is disabled");
  expect(within(panel).queryByRole("button", { name: "Confirm & start" })).toBeNull();
  expect(fetchedApprovalDetail).toBe(false);
  cleanup();

  // Case B: SoD policy rule added between Park and Confirm -> approval_resolve 403 self_approval.
  calls = [];
  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      return [202, { ok: false, error: "approval_required", approval_id: 96, status: "pending" }];
    }
    return startBaseAnswer(tool, args);
  };
  customFetch = (url) => {
    if (url === "/api/approvals/96") {
      return Promise.resolve(Response.json(makeParkedDispatchApproval(96)));
    }
    if (url === "/api/action/approval") {
      return Promise.resolve(
        Response.json(
          {
            error: "denied",
            reason_code: "self_approval",
            message: "the approver must differ from the requester",
          },
          { status: 403 },
        ),
      );
    }
    return null;
  };

  openAgents();
  const card2 = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card2).getByRole("button", { name: "Start" }));
  const panel2 = await within(card2).findByRole("region", { name: "Start builder-1" });
  fireEvent.change(within(panel2).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel2).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel2).getByRole("button", { name: "Preview start" }));
  await within(panel2).findByRole("region", { name: "Node dispatch" });

  fireEvent.click(within(panel2).getByRole("button", { name: "Confirm & start" }));
  await waitFor(() => {
    expect(panel2.textContent).toContain("Another person must approve approval #96");
  });
  const confirmBtn = within(panel2).getByRole("button", { name: "Confirm & start" }) as HTMLButtonElement;
  expect(confirmBtn.disabled).toBe(true);
});

it("revokes the superseded pass and shows the new preview without auto-approving on approval_binding_changed", async () => {
  sessionReply = ownerStartSession();
  let dispatchCalls = 0;
  const approvalActions: Record<string, unknown>[] = [];

  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      dispatchCalls += 1;
      if (dispatchCalls === 1) {
        return [202, { ok: false, error: "approval_required", approval_id: 91, status: "pending" }];
      }
      return [
        403,
        {
          ok: false,
          error: "denied",
          reason_code: "approval_binding_changed",
          message:
            "denied: approval 91 no longer matches what would run (changed: prompt_sha256); approval 92 was requested for the current values",
        },
      ];
    }
    return startBaseAnswer(tool, args);
  };

  customFetch = (url, init) => {
    if (url === "/api/approvals/91") {
      return Promise.resolve(Response.json(makeParkedDispatchApproval(91)));
    }
    if (url === "/api/approvals/92") {
      return Promise.resolve(
        Response.json(
          makeParkedDispatchApproval(92, {
            payload: { prompt_sha256: UPDATED_SHA },
          }),
        ),
      );
    }
    if (url === "/api/action/approval") {
      const body = JSON.parse(String(init?.body ?? "{}"));
      approvalActions.push(body);
      return Promise.resolve(Response.json({ ok: true, id: body.id }));
    }
    return null;
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card).getByRole("button", { name: "Start" }));
  const panel = await within(card).findByRole("region", { name: "Start builder-1" });

  fireEvent.change(within(panel).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Preview start" }));
  await within(panel).findByRole("region", { name: "Node dispatch" });

  fireEvent.click(within(panel).getByRole("button", { name: "Confirm & start" }));

  const alert = await within(panel).findByRole("alert");
  expect(alert.textContent).toContain("run inputs changed before start");
  expect(alert.textContent).toContain("prompt_sha256");
  expect(alert.textContent).toContain("Previous approval #91 was revoked");

  const updatedPreview = within(panel).getByRole("region", { name: "Node dispatch" });
  expect(updatedPreview.textContent).toContain(UPDATED_SHA);
  expect(updatedPreview.textContent).toContain("run-42-92");

  // #91 was approved then revoked; #92 was NEVER auto-approved.
  expect(approvalActions).toEqual([
    { id: 91, decision: "approve", reason: "Approved via Agents Start" },
    { id: 91, decision: "revoke", reason: "Superseded after dispatch binding changed" },
  ]);
});

it("shows Approved, not started with Try again (no re-approve) and Withdraw (revokes unused pass)", async () => {
  sessionReply = ownerStartSession();
  let dispatchCalls = 0;
  const approvalActions: Record<string, unknown>[] = [];

  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      dispatchCalls += 1;
      if (dispatchCalls === 1) {
        return [202, { ok: false, error: "approval_required", approval_id: 97, status: "pending" }];
      }
      if (dispatchCalls === 2) {
        return [409, { ok: false, error: "conflict", reason_code: "node_retired", message: "node temporarily unavailable" }];
      }
      return [409, { ok: false, error: "conflict", reason_code: "node_retired", message: "still unavailable" }];
    }
    return startBaseAnswer(tool, args);
  };

  customFetch = (url, init) => {
    if (url === "/api/approvals/97") {
      return Promise.resolve(Response.json(makeParkedDispatchApproval(97)));
    }
    if (url === "/api/action/approval") {
      const body = JSON.parse(String(init?.body ?? "{}"));
      approvalActions.push(body);
      return Promise.resolve(Response.json({ ok: true, id: body.id }));
    }
    return null;
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card).getByRole("button", { name: "Start" }));
  const panel = await within(card).findByRole("region", { name: "Start builder-1" });

  fireEvent.change(within(panel).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Preview start" }));
  await within(panel).findByRole("region", { name: "Node dispatch" });

  fireEvent.click(within(panel).getByRole("button", { name: "Confirm & start" }));
  const alert = await within(panel).findByRole("alert");
  expect(alert.textContent).toContain("Approved, not started");
  expect(alert.textContent).toContain("node temporarily unavailable");

  // Try again replays ONLY dispatch_task without calling approval_resolve again.
  fireEvent.click(within(panel).getByRole("button", { name: "Try again" }));
  await waitFor(() => {
    expect(within(panel).getByRole("alert").textContent).toContain("still unavailable");
  });
  expect(approvalActions).toHaveLength(1);
  expect(calls.filter((c) => c.tool === "dispatch_task")).toHaveLength(3);

  // Withdraw revokes the unused approved pass.
  fireEvent.click(within(panel).getByRole("button", { name: "Withdraw" }));
  await within(panel).findByText(/Revoked unused approval #97/i);
  expect(approvalActions).toEqual([
    { id: 97, decision: "approve", reason: "Approved via Agents Start" },
    { id: 97, decision: "revoke", reason: "Withdrawn after dispatch did not start" },
  ]);
});

it("reconciles lost Step 2 responses via stored approval and run_list without blindly re-offering Start", async () => {
  sessionReply = ownerStartSession();

  // Subcase A: dispatch_task network error, but approval #98 is already consumed with run_id.
  let dispatchCalls = 0;
  let approvalFetches = 0;
  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      dispatchCalls += 1;
      if (dispatchCalls === 1) {
        return [202, { ok: false, error: "approval_required", approval_id: 98, status: "pending" }];
      }
      throw new TypeError("Failed to fetch");
    }
    return startBaseAnswer(tool, args);
  };
  customFetch = (url) => {
    if (url === "/api/approvals/98") {
      approvalFetches += 1;
      if (approvalFetches === 1) {
        return Promise.resolve(Response.json(makeParkedDispatchApproval(98)));
      }
      return Promise.resolve(
        Response.json(makeParkedDispatchApproval(98, { status: "consumed", run_id: "run-42-98" })),
      );
    }
    if (url === "/api/action/approval") {
      return Promise.resolve(Response.json({ ok: true, id: 98 }));
    }
    return null;
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card).getByRole("button", { name: "Start" }));
  const panel = await within(card).findByRole("region", { name: "Start builder-1" });
  fireEvent.change(within(panel).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Preview start" }));
  await within(panel).findByRole("region", { name: "Node dispatch" });

  fireEvent.click(within(panel).getByRole("button", { name: "Confirm & start" }));
  const recovered = await within(panel).findByRole("status", { name: "Started builder-1" });
  expect(recovered.textContent).toContain("run-42-98 was already started on the hub");
  expect(within(panel).queryByRole("button", { name: "Preview start" })).toBeNull();
  cleanup();

  // Subcase B: reconciliation lookups also fail -> unknown_outcome with Check run status (no Start).
  dispatchCalls = 0;
  approvalFetches = 0;
  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      dispatchCalls += 1;
      if (dispatchCalls === 1) {
        return [202, { ok: false, error: "approval_required", approval_id: 99, status: "pending" }];
      }
      throw new TypeError("Network down");
    }
    if (tool === "run_list" && args.kind === "dispatch") {
      throw new TypeError("Lookup down");
    }
    return startBaseAnswer(tool, args);
  };
  customFetch = (url) => {
    if (url === "/api/approvals/99") {
      approvalFetches += 1;
      if (approvalFetches === 1) {
        return Promise.resolve(Response.json(makeParkedDispatchApproval(99)));
      }
      return Promise.reject(new TypeError("Lookup down"));
    }
    if (url === "/api/action/approval") {
      return Promise.resolve(Response.json({ ok: true, id: 99 }));
    }
    return null;
  };

  openAgents();
  const card2 = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card2).getByRole("button", { name: "Start" }));
  const panel2 = await within(card2).findByRole("region", { name: "Start builder-1" });
  fireEvent.change(within(panel2).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel2).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel2).getByRole("button", { name: "Preview start" }));
  await within(panel2).findByRole("region", { name: "Node dispatch" });

  fireEvent.click(within(panel2).getByRole("button", { name: "Confirm & start" }));
  const unknownAlert = await within(panel2).findByRole("alert");
  expect(unknownAlert.textContent).toContain("Run status unknown");
  expect(within(panel2).getByRole("button", { name: "Check run status" })).toBeTruthy();
  expect(within(panel2).queryByRole("button", { name: "Preview start" })).toBeNull();
});

it("prevents duplicate approvals on rapid double-click of Confirm & start", async () => {
  sessionReply = ownerStartSession();
  let resolveApprovalCalls = 0;
  let releaseResolve!: () => void;

  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      if (resolveApprovalCalls === 0) {
        return [202, { ok: false, error: "approval_required", approval_id: 101, status: "pending" }];
      }
      return [
        200,
        {
          ok: true,
          run_id: "run-42-101",
          state: "launched",
          node: "worker-node",
          backend: "agy",
          cwd: "/srv/work/repo/.worktrees/task-42",
          task_id: 42,
        },
      ];
    }
    return startBaseAnswer(tool, args);
  };

  customFetch = (url) => {
    if (url === "/api/approvals/101") {
      return Promise.resolve(Response.json(makeParkedDispatchApproval(101)));
    }
    if (url === "/api/action/approval") {
      resolveApprovalCalls += 1;
      return new Promise<Response>((resolve) => {
        releaseResolve = () => resolve(Response.json({ ok: true, id: 101 }));
      });
    }
    return null;
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card).getByRole("button", { name: "Start" }));
  const panel = await within(card).findByRole("region", { name: "Start builder-1" });
  fireEvent.change(within(panel).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Preview start" }));
  await within(panel).findByRole("region", { name: "Node dispatch" });

  const confirmBtn = within(panel).getByRole("button", { name: "Confirm & start" });
  fireEvent.click(confirmBtn);
  fireEvent.click(confirmBtn);

  await waitFor(() => expect(resolveApprovalCalls).toBe(1));
  releaseResolve();
  await within(panel).findByRole("status", { name: "Started builder-1" });
  expect(resolveApprovalCalls).toBe(1);
});

it("shows Stop only for live hub-dispatched runs (never manual sessions), keeps active runs out of offline, and preserves honest Stop notice after board refetch drops the cancelled run", async () => {
  sessionReply = ownerStartSession();
  const cancelledIds = new Set<string>();
  const cancelResults: Record<string, [number, unknown]> = {
    "run-live-node": [
      200,
      {
        ok: true,
        run_id: "run-live-node",
        state: "cancelled",
        cessation: "unknown",
        termination: "node_cancel_requested",
      },
    ],
    "run-live-local": [
      200,
      {
        ok: true,
        run_id: "run-live-local",
        state: "cancelled",
        cessation: "confirmed",
        termination: "killed",
      },
    ],
  };

  answer = (tool, args) => {
    if (tool === "run_list") {
      return [
        200,
        {
          runs: [
            {
              run_id: "run-live-node",
              kind: "dispatch",
              agent: "builder-1",
              task_id: 42,
              status: cancelledIds.has("run-live-node") ? "cancelled" : "running",
              harness: "agy",
              evidence_ref: "node:worker-node/item-7",
              started_at: "2026-12-30T01:35:00Z",
            },
            {
              run_id: "run-already-stopping",
              kind: "dispatch",
              agent: "builder-1",
              task_id: 43,
              status: "running",
              harness: "agy",
              termination_outcome: "requested",
              started_at: "2026-12-30T01:34:00Z",
            },
            {
              run_id: "run-live-local",
              kind: "dispatch",
              agent: "sleeper-1", // offline roster, but holds live dispatch run -> stays active!
              task_id: 55,
              status: cancelledIds.has("run-live-local") ? "cancelled" : "launched",
              harness: "codex",
              started_at: "2026-12-30T01:36:00Z",
            },
            {
              run_id: "run-finished-1",
              kind: "dispatch",
              agent: "builder-1",
              task_id: 41,
              status: "finished",
              outcome: "finished",
              ended_at: "2026-12-30T01:20:00Z",
            },
          ],
        },
      ];
    }
    if (tool === "dispatch_cancel") {
      const id = String(args.run_id);
      cancelledIds.add(id);
      return cancelResults[id] ?? [200, { ok: false, run_id: id, reason: "already_terminal" }];
    }
    return startBaseAnswer(tool, args);
  };

  openAgents();
  const card1 = await screen.findByRole("article", { name: "builder-1" });

  // Interactive session opened outside ua never gets a Stop button.
  const sessionList = within(card1).getByText("sess-1").closest("li")!;
  expect(within(sessionList).queryByRole("button", { name: /Stop/i })).toBeNull();

  // Finished dispatch run never gets a Stop button; already-stopping run shows chip instead of button.
  expect(within(card1).queryByRole("button", { name: "Stop run-finished-1" })).toBeNull();
  expect(within(card1).queryByRole("button", { name: "Stop run-already-stopping" })).toBeNull();
  expect(within(card1).getByText("Stop requested")).toBeTruthy();

  // Remote node run cancellation transitions run to cancelled on refetch, yet StopNoticeBox stays visible!
  fireEvent.click(within(card1).getByRole("button", { name: "Stop run-live-node" }));
  const confirmForm = within(card1).getByRole("form", { name: "Confirm stop run-live-node" });
  fireEvent.change(within(confirmForm).getByLabelText("Reason (optional)"), {
    target: { value: "switching tasks" },
  });
  fireEvent.click(within(confirmForm).getByRole("button", { name: "Confirm stop" }));

  const nodeNotice = await within(card1).findByRole("status", { name: "Stop result" });
  await waitFor(() => {
    expect(within(card1).queryByRole("button", { name: "Stop run-live-node" })).toBeNull();
  });
  expect(nodeNotice.textContent).toContain("remote stop not confirmed yet");
  expect(nodeNotice.textContent).toContain("task slot stays held until the node reports a receipt");
  expect(nodeNotice.textContent).toContain("Other sessions running on that machine were not touched");

  // Dismiss removes the stop notice cleanly.
  fireEvent.click(within(nodeNotice).getByRole("button", { name: "Dismiss" }));
  expect(within(card1).queryByRole("status", { name: "Stop result" })).toBeNull();

  // Offline-roster agent holding a live dispatch run stays in Active (not folded into offline).
  const sleeperCard = await screen.findByRole("article", { name: "sleeper-1" });
  fireEvent.click(within(sleeperCard).getByRole("button", { name: "Stop run-live-local" }));
  const sleeperForm = within(sleeperCard).getByRole("form", { name: "Confirm stop run-live-local" });
  fireEvent.click(within(sleeperForm).getByRole("button", { name: "Confirm stop" }));

  await waitFor(() => {
    expect(calls.filter((c) => c.tool === "dispatch_cancel")).toHaveLength(2);
  });
  const cancelCalls = calls.filter((c) => c.tool === "dispatch_cancel");
  expect(cancelCalls[0]!.csrf).toBe("csrf-start-1");
  expect(cancelCalls[0]!.args).toEqual({ run_id: "run-live-node", reason: "switching tasks" });
  expect(cancelCalls[1]!.args).toEqual({ run_id: "run-live-local" });
  cleanup();

  // Non-hub-owner person in default org does NOT see Stop; org_owner person in non-default org DOES see Stop.
  cancelledIds.clear();
  sessionReply = ownerStartSession({ kind: "person", hub_owner: false, org_id: "default" });
  openAgents();
  const nonOwnerCard = await screen.findByRole("article", { name: "builder-1" });
  expect(within(nonOwnerCard).queryByRole("button", { name: "Stop run-live-node" })).toBeNull();
  cleanup();

  sessionReply = ownerStartSession({
    kind: "person",
    hub_owner: false,
    org_id: "acme",
    memberships: [{ org_id: "acme", identity: "operator", role: "org_owner" }],
  });
  openAgents();
  const orgOwnerCard = await screen.findByRole("article", { name: "builder-1" });
  expect(within(orgOwnerCard).getByRole("button", { name: "Stop run-live-node" })).toBeTruthy();
});

it("handles Step 2 HTTP 202 (expired pass re-park), policy_changed without spurious revoke, and 401 during lost-response reconciliation", async () => {
  sessionReply = ownerStartSession();

  // Case A: Step 2 dispatch_task returns 202 ApprovalPending(112) -> previews #112 cleanly.
  let dispatchCalls = 0;
  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      dispatchCalls += 1;
      if (dispatchCalls === 1) {
        return [202, { ok: false, error: "approval_required", approval_id: 111, status: "pending" }];
      }
      return [202, { ok: false, error: "approval_required", approval_id: 112, status: "pending" }];
    }
    return startBaseAnswer(tool, args);
  };
  customFetch = (url) => {
    if (url === "/api/approvals/111") {
      return Promise.resolve(Response.json(makeParkedDispatchApproval(111)));
    }
    if (url === "/api/approvals/112") {
      return Promise.resolve(
        Response.json(makeParkedDispatchApproval(112, { payload: { prompt_sha256: UPDATED_SHA } })),
      );
    }
    if (url === "/api/action/approval") {
      return Promise.resolve(Response.json({ ok: true, id: 111 }));
    }
    return null;
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card).getByRole("button", { name: "Start" }));
  const panel = await within(card).findByRole("region", { name: "Start builder-1" });
  fireEvent.change(within(panel).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Preview start" }));
  await within(panel).findByRole("region", { name: "Node dispatch" });

  fireEvent.click(within(panel).getByRole("button", { name: "Confirm & start" }));
  await waitFor(() => {
    expect(within(panel).getByRole("region", { name: "Node dispatch" }).textContent).toContain(
      "run-42-112",
    );
  });
  cleanup();

  // Case B: binding_changed with policy_changed (old pass already expired) -> no spurious revoke!
  dispatchCalls = 0;
  const actions: Record<string, unknown>[] = [];
  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      dispatchCalls += 1;
      if (dispatchCalls === 1) {
        return [202, { ok: false, error: "approval_required", approval_id: 121, status: "pending" }];
      }
      return [
        403,
        {
          ok: false,
          error: "denied",
          reason_code: "binding_changed",
          message:
            "approval 121 was bound to policy digest aaa, but the live policy digest is bbb (policy_changed); approval 122 was requested for the current policy",
        },
      ];
    }
    return startBaseAnswer(tool, args);
  };
  customFetch = (url, init) => {
    if (url === "/api/approvals/121") {
      return Promise.resolve(Response.json(makeParkedDispatchApproval(121)));
    }
    if (url === "/api/approvals/122") {
      return Promise.resolve(Response.json(makeParkedDispatchApproval(122)));
    }
    if (url === "/api/action/approval") {
      actions.push(JSON.parse(String(init?.body ?? "{}")));
      return Promise.resolve(Response.json({ ok: true, id: 121 }));
    }
    return null;
  };

  openAgents();
  const card2 = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card2).getByRole("button", { name: "Start" }));
  const panel2 = await within(card2).findByRole("region", { name: "Start builder-1" });
  fireEvent.change(within(panel2).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel2).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel2).getByRole("button", { name: "Preview start" }));
  await within(panel2).findByRole("region", { name: "Node dispatch" });

  fireEvent.click(within(panel2).getByRole("button", { name: "Confirm & start" }));
  const policyAlert = await within(panel2).findByRole("alert");
  expect(policyAlert.textContent).toContain("Previous approval #121 expired when policy changed");
  expect(actions).toHaveLength(1); // approve only, no spurious revoke
  cleanup();

  // Case C: 401 during lost-response reconciliation transitions out of reconciling cleanly.
  dispatchCalls = 0;
  let approvalReads = 0;
  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      dispatchCalls += 1;
      if (dispatchCalls === 1) {
        return [202, { ok: false, error: "approval_required", approval_id: 131, status: "pending" }];
      }
      throw new TypeError("Failed to fetch");
    }
    return startBaseAnswer(tool, args);
  };
  customFetch = (url) => {
    if (url === "/api/approvals/131") {
      approvalReads += 1;
      if (approvalReads === 1) {
        return Promise.resolve(Response.json(makeParkedDispatchApproval(131)));
      }
      return Promise.resolve(Response.json({ message: "session expired" }, { status: 401 }));
    }
    if (url === "/api/action/approval") {
      return Promise.resolve(Response.json({ ok: true, id: 131 }));
    }
    return null;
  };

  openAgents();
  const card3 = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card3).getByRole("button", { name: "Start" }));
  const panel3 = await within(card3).findByRole("region", { name: "Start builder-1" });
  fireEvent.change(within(panel3).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel3).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel3).getByRole("button", { name: "Preview start" }));
  await within(panel3).findByRole("region", { name: "Node dispatch" });

  fireEvent.click(within(panel3).getByRole("button", { name: "Confirm & start" }));
  const authAlert = await within(panel3).findByRole("alert");
  expect(authAlert.textContent).toContain("Run status unknown");
  expect(authAlert.textContent).toContain("session expired");
});

it("keeps unconfirmed cancelled stops and lost-lease dispatches listed as Stop unconfirmed without a Stop button across reloads until confirmed", async () => {
  sessionReply = ownerStartSession();
  let confirmed = false;

  answer = (tool, args) => {
    if (tool === "agent_list") {
      return [
        200,
        {
          agents: [
            {
              label: "builder-1",
              status: "offline",
              kind: "executor",
              host: "worker-a",
              last_seen: "2026-12-30T01:40:00Z",
              open_sessions: 0,
              active_tasks: 0,
            },
            {
              label: "builder-lost",
              status: "offline",
              kind: "executor",
              host: "worker-b",
              last_seen: "2026-12-30T01:39:00Z",
              open_sessions: 0,
              active_tasks: 0,
            },
          ],
        },
      ];
    }
    if (tool === "session_list") {
      return [200, { sessions: [], open: 0, live: 0, total: 0 }];
    }
    if (tool === "run_list") {
      return [
        200,
        {
          runs: [
            {
              run_id: "run-unconfirmed-cancel",
              kind: "dispatch",
              agent: "builder-1",
              task_id: 42,
              status: "cancelled",
              outcome: "cancelled",
              termination_outcome: confirmed ? "confirmed" : "requested",
              started_at: "2026-12-30T01:35:00Z",
              ended_at: "2026-12-30T01:38:00Z",
            },
            {
              run_id: "run-lost-lease",
              kind: "dispatch",
              agent: "builder-lost",
              task_id: 43,
              status: "failed",
              outcome: "failed",
              failure_reason: "lease_expired_outcome_unknown",
              termination_outcome: confirmed ? "confirmed" : "",
              started_at: "2026-12-30T01:30:00Z",
              ended_at: "2026-12-30T01:37:00Z",
            },
          ],
        },
      ];
    }
    return startBaseAnswer(tool, args);
  };

  // Fresh mount (simulating page reload): both runs remain on active agent cards as "Stop unconfirmed"
  // with no Stop button, and neither is shown as a settled lastResult.
  openAgents();
  const card1 = await screen.findByRole("article", { name: "builder-1" });
  const dispatchSlot1 = card1.querySelector('[data-slot="hub-dispatch-runs"]')!;
  expect(dispatchSlot1).not.toBeNull();
  expect(dispatchSlot1.textContent).toContain("run-unconfirmed-cancel");
  expect(within(dispatchSlot1 as HTMLElement).getByText("Stop unconfirmed")).toBeTruthy();
  expect(dispatchSlot1.textContent).toContain("hub recorded cancellation");
  expect(within(card1).queryByRole("button", { name: /Stop/i })).toBeNull();
  expect(within(card1).getByText("No recent finished run or task.")).toBeTruthy();

  const cardLost = await screen.findByRole("article", { name: "builder-lost" });
  const dispatchSlotLost = cardLost.querySelector('[data-slot="hub-dispatch-runs"]')!;
  expect(dispatchSlotLost).not.toBeNull();
  expect(dispatchSlotLost.textContent).toContain("run-lost-lease");
  expect(within(dispatchSlotLost as HTMLElement).getByText("Stop unconfirmed")).toBeTruthy();
  expect(dispatchSlotLost.textContent).toContain("hub recorded failure");
  expect(within(cardLost).queryByRole("button", { name: /Stop/i })).toBeNull();
  expect(within(cardLost).getByText("No recent finished run or task.")).toBeTruthy();

  // Once the node confirms termination, both leave Hub-dispatched runs and settle into Last result.
  cleanup();
  confirmed = true;
  openAgents();
  const settledCard1 = await screen.findByRole("article", { name: "builder-1" });
  expect(settledCard1.querySelector('[data-slot="hub-dispatch-runs"]')).toBeNull();
  expect(within(settledCard1).getByText("run-unconfirmed-cancel")).toBeTruthy();
  expect(within(settledCard1).getByText("cancelled")).toBeTruthy();
});

it("disables card Start, Assign task, and Message buttons while Start is in flight so the Start panel cannot be unmounted", async () => {
  sessionReply = ownerStartSession();
  let releaseApproval!: () => void;
  let dispatchCalls = 0;

  answer = (tool, args) => {
    if (tool === "dispatch_task") {
      dispatchCalls += 1;
      if (dispatchCalls === 1) {
        return [202, { ok: false, error: "approval_required", approval_id: 141, status: "pending" }];
      }
      return [
        200,
        {
          ok: true,
          run_id: "run-42-141",
          state: "launched",
          node: "worker-node",
          backend: "agy",
          cwd: "/srv/work/repo/.worktrees/task-42",
          task_id: 42,
        },
      ];
    }
    return startBaseAnswer(tool, args);
  };

  customFetch = (url) => {
    if (url === "/api/approvals/141") {
      return Promise.resolve(Response.json(makeParkedDispatchApproval(141)));
    }
    if (url === "/api/action/approval") {
      return new Promise<Response>((resolve) => {
        releaseApproval = () => resolve(Response.json({ ok: true, id: 141 }));
      });
    }
    return null;
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  const actionsSlot = card.querySelector('[data-slot="agent-actions"]') as HTMLElement;
  const assignBtn = within(actionsSlot).getByRole("button", { name: "Assign task" }) as HTMLButtonElement;
  const messageBtn = within(actionsSlot).getByRole("button", { name: "Message" }) as HTMLButtonElement;
  const startBtn = within(actionsSlot).getByRole("button", { name: "Start" }) as HTMLButtonElement;

  fireEvent.click(startBtn);
  const panel = await within(card).findByRole("region", { name: "Start builder-1" });
  fireEvent.change(within(panel).getByLabelText("Or task #"), { target: { value: "42" } });
  fireEvent.change(within(panel).getByLabelText("Backend"), { target: { value: "agy" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Preview start" }));
  await within(panel).findByRole("region", { name: "Node dispatch" });

  // Before confirming, the card action buttons remain enabled once preview finishes.
  await waitFor(() => {
    expect(assignBtn.disabled).toBe(false);
    expect(messageBtn.disabled).toBe(false);
    expect(startBtn.disabled).toBe(false);
  });

  // While Confirm & start is in flight, all three card buttons are disabled and clicking them keeps the Start panel mounted.
  fireEvent.click(within(panel).getByRole("button", { name: "Confirm & start" }));
  await waitFor(() => {
    expect(assignBtn.disabled).toBe(true);
    expect(messageBtn.disabled).toBe(true);
    expect(startBtn.disabled).toBe(true);
  });

  fireEvent.click(assignBtn);
  fireEvent.click(messageBtn);
  fireEvent.click(startBtn);
  expect(within(card).getByRole("region", { name: "Start builder-1" })).toBeTruthy();

  // Once the start finishes, the buttons re-enable cleanly.
  releaseApproval();
  await within(panel).findByRole("status", { name: "Started builder-1" });
  await waitFor(() => {
    expect(assignBtn.disabled).toBe(false);
    expect(messageBtn.disabled).toBe(false);
    expect(startBtn.disabled).toBe(false);
  });
});

it("lets the owner pick a reported repo or root for a task with no worktree_path, filters symlink escapes, shows replacement notice, and fails closed on summary detail (#3482)", async () => {
  sessionReply = ownerStartSession();
  let calls: Array<{ tool: string; args: Record<string, unknown> }> = [];
  let dispatchCount = 0;

  const nodeWithRepos = {
    node: "worker-node",
    agent: "builder-1",
    status: "live",
    live: true,
    detail: "full",
    backends: ["agy", "codex"],
    worktree_roots: ["/srv/work"],
    repos: [
      {
        name: "ua-rust",
        path: "/srv/work/ua-rust",
        realpath: "/srv/work/ua-rust",
        root: "/srv/work",
        root_realpath: "/srv/work",
      },
      {
        name: "escaped-link",
        path: "/srv/work/escaped-link",
        realpath: "/etc/secret",
        root: "/srv/work",
        root_realpath: "/srv/work",
      },
    ],
  };

  // 1. Task with worktree_path: null -> pick reported repo ua-rust -> passes node_cwd, previews, starts.
  answer = (tool, args) => {
    calls.push({ tool, args });
    if (tool === "node_list") {
      return [200, { nodes: [nodeWithRepos] }];
    }
    if (tool === "task_list" && args.status === "open") {
      return [
        200,
        {
          tasks: [
            { id: 77, title: "Created in Control Center", status: "open", worktree_path: null },
            {
              id: 78,
              title: "Has existing folder",
              status: "open",
              worktree_path: "/srv/work/old-wt",
            },
          ],
        },
      ];
    }
    if (tool === "platform_object_get" && args.kind === "task" && args.id === "77") {
      return [
        200,
        {
          task: {
            id: 77,
            title: "Created in Control Center",
            status: "open",
            worktree_path: null,
          },
        },
      ];
    }
    if (tool === "dispatch_task") {
      dispatchCount += 1;
      if (dispatchCount === 1) {
        return [202, { ok: false, error: "approval_required", approval_id: 201, status: "pending" }];
      }
      return [
        200,
        {
          ok: true,
          run_id: "run-77-201",
          state: "launched",
          node: "worker-node",
          backend: "agy",
          cwd: "/srv/work/ua-rust",
          task_id: 77,
        },
      ];
    }
    return startBaseAnswer(tool, args);
  };

  customFetch = (url) => {
    if (url === "/api/approvals/201") {
      return Promise.resolve(
        Response.json(
          makeParkedDispatchApproval(201, {
            payload: {
              task_id: 77,
              run_id: "run-77-201",
              node_cwd: "/srv/work/ua-rust",
              cwd_realpath: "/srv/work/ua-rust",
            },
          }),
        ),
      );
    }
    if (url === "/api/action/approval") {
      return Promise.resolve(Response.json({ ok: true, id: 201, status: "approved" }));
    }
    return null;
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card).getByRole("button", { name: "Start" }));
  const panel = await within(card).findByRole("region", { name: "Start builder-1" });

  // Wait for open tasks to load, pick task #77 (no worktree_path).
  const taskSelect = within(panel).getByLabelText("Task") as HTMLSelectElement;
  await waitFor(() => {
    expect(Array.from(taskSelect.options).some((o) => o.value === "77")).toBe(true);
  });
  fireEvent.change(taskSelect, { target: { value: "77" } });
  fireEvent.change(within(panel).getByLabelText("Backend"), { target: { value: "agy" } });

  // Folder <select> offers ua-rust and Root — /srv/work, and NEVER offers escaped-link.
  const folderSelect = within(panel).getByLabelText("Folder") as HTMLSelectElement;
  const optionValues = Array.from(folderSelect.options).map((o) => o.value);
  expect(optionValues).toContain("/srv/work/ua-rust");
  expect(optionValues).toContain("/srv/work");
  expect(optionValues).not.toContain("/srv/work/escaped-link");

  // Also verify picking task #78 (existing folder /srv/work/old-wt) pre-selects it and switching
  // to /srv/work/ua-rust displays the replacement note before previewing.
  fireEvent.change(taskSelect, { target: { value: "78" } });
  expect(folderSelect.value).toBe("/srv/work/old-wt");
  fireEvent.change(folderSelect, { target: { value: "/srv/work/ua-rust" } });
  const replaceNote = within(panel).getByRole("note");
  expect(replaceNote.textContent).toContain("/srv/work/old-wt");
  expect(replaceNote.textContent).toContain("/srv/work/ua-rust");

  // Switch back to task #77 (worktree_path: null), pick /srv/work/ua-rust, preview, and confirm.
  fireEvent.change(taskSelect, { target: { value: "77" } });
  expect(folderSelect.value).toBe("");
  fireEvent.change(folderSelect, { target: { value: "/srv/work/ua-rust" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Preview start" }));

  const preview = await within(panel).findByRole("region", { name: "Node dispatch" });
  expect(preview.textContent).toContain("/srv/work/ua-rust");

  fireEvent.click(within(panel).getByRole("button", { name: "Confirm & start" }));
  await within(panel).findByRole("status", { name: "Started builder-1" });

  const dispatches = calls.filter((c) => c.tool === "dispatch_task");
  expect(dispatches).toHaveLength(2);
  expect(dispatches[0]!.args).toEqual({
    task_id: 77,
    agent: "builder-1",
    node: "worker-node",
    backend: "agy",
    node_cwd: "/srv/work/ua-rust",
    review_on_finish: true,
  });
  expect(dispatches[1]!.args).toEqual(dispatches[0]!.args);
  cleanup();

  // 2. Summary-only node_list fails closed when task has no worktree_path (no options offered).
  calls = [];
  answer = (tool, args) => {
    calls.push({ tool, args });
    if (tool === "node_list") {
      return [
        200,
        {
          nodes: [
            {
              node: "worker-node",
              agent: "builder-1",
              status: "live",
              live: true,
              detail: "summary",
              backends: ["agy"],
            },
          ],
        },
      ];
    }
    if (tool === "platform_object_get" && args.kind === "task") {
      return [200, { task: { id: 77, title: "No folder", status: "open", worktree_path: null } }];
    }
    return startBaseAnswer(tool, args);
  };
  customFetch = () => null;

  openAgents();
  const card2 = await screen.findByRole("article", { name: "builder-1" });
  fireEvent.click(within(card2).getByRole("button", { name: "Start" }));
  const panel2 = await within(card2).findByRole("region", { name: "Start builder-1" });
  const folderSelect2 = within(panel2).getByLabelText("Folder") as HTMLSelectElement;
  expect(folderSelect2.disabled).toBe(true);
  fireEvent.change(within(panel2).getByLabelText("Or task #"), { target: { value: "77" } });
  fireEvent.click(within(panel2).getByRole("button", { name: "Preview start" }));
  const alertSummary = await within(panel2).findByRole("alert");
  expect(alertSummary.textContent).toContain("no valid absolute working directory");
  expect(calls.some((c) => c.tool === "dispatch_task")).toBe(false);
});

it("explains before the click when the active profile lacks Start, Assign task, or Message and disables unavailable controls (#3483)", async () => {
  sessionReply = {
    ...ownerStartSession(),
    profile: "operator",
    enforce_profile: true,
    ui_capabilities: {
      dispatch_task: false,
      dispatch_cancel: true,
      task_add: false,
      task_update: false,
      message_send: false,
      task_review_accept: false,
      task_review_send_back: false,
    },
  };
  const calls: string[] = [];
  answer = (tool, args) => {
    calls.push(tool);
    return startBaseAnswer(tool, args);
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  const actionsSlot = card.querySelector('[data-slot="agent-actions"]') as HTMLElement;
  const assignBtn = within(actionsSlot).getByRole("button", { name: "Assign task" }) as HTMLButtonElement;
  const messageBtn = within(actionsSlot).getByRole("button", { name: "Message" }) as HTMLButtonElement;
  await waitFor(() => {
    const banner = document.querySelector('[data-slot="agents-profile-note"]');
    expect(banner?.textContent).toContain("operator");
    expect(banner?.textContent).toContain("dispatch_task");
    expect(banner?.textContent).toContain('[profiles] operator = "coordinator"');
    expect(assignBtn.disabled).toBe(true);
    // Message panel remains openable so profiles with message_list can still read mail; only Send is disabled.
    expect(messageBtn.disabled).toBe(false);
    expect(within(actionsSlot).queryByRole("button", { name: "Start" })).toBeNull();
  });

  const startNote = card.querySelector('[data-slot="start-policy-note"]');
  expect(startNote?.textContent).toContain("operator");
  expect(startNote?.textContent).toContain('[profiles] operator = "coordinator"');

  fireEvent.click(assignBtn);
  fireEvent.click(messageBtn);
  const msgPanel = await within(card).findByRole("region", { name: "Messages with builder-1" });
  const sendBtn = within(msgPanel).getByRole("button", { name: "Send" }) as HTMLButtonElement;
  expect(sendBtn.disabled).toBe(true);
  const sendNote = msgPanel.querySelector('[data-slot="message-send-profile-note"]');
  expect(sendNote?.textContent).toContain("operator");
  expect(sendNote?.textContent).toContain("message_send");
  expect(sendNote?.textContent).toContain('[profiles] operator = "coordinator"');
  fireEvent.click(sendBtn);
  expect(calls.some((t) => ["dispatch_task", "task_add", "task_update", "message_send"].includes(t))).toBe(false);
});

it("hides Stop and shows a pre-click profile hint when the profile lacks dispatch_cancel (#3483)", async () => {
  sessionReply = {
    ...ownerStartSession(),
    profile: "custom-readonly",
    enforce_profile: true,
    ui_capabilities: {
      dispatch_task: true,
      dispatch_cancel: false,
      task_add: true,
      task_update: true,
      message_send: true,
      task_review_accept: true,
      task_review_send_back: true,
    },
  };
  answer = (tool, args) => {
    if (tool === "run_list") {
      return [
        200,
        {
          runs: [
            {
              run_id: "run-live-no-stop",
              kind: "dispatch",
              agent: "builder-1",
              task_id: 42,
              status: "running",
              started_at: "2026-12-30T01:30:00Z",
            },
          ],
        },
      ];
    }
    return startBaseAnswer(tool, args);
  };

  openAgents();
  const card = await screen.findByRole("article", { name: "builder-1" });
  const dispatchSlot = card.querySelector('[data-slot="hub-dispatch-runs"]') as HTMLElement;
  expect(dispatchSlot).not.toBeNull();
  await waitFor(() => {
    expect(within(dispatchSlot).queryByRole("button", { name: /Stop/i })).toBeNull();
    const stopNote = dispatchSlot.querySelector('[data-slot="stop-profile-note"]');
    expect(stopNote?.textContent).toContain("custom-readonly");
    expect(stopNote?.textContent).toContain("dispatch_cancel");
    expect(stopNote?.textContent).toContain('[profiles] operator = "coordinator"');
  });
});

it("shows assigned unclaimed open tasks separately with links, keeps offline assigned agents visible, and avoids duplication on claim (#3495)", async () => {
  answer = (tool, args) => {
    if (tool === "task_list" && args.status === "open") {
      return [
        200,
        {
          tasks: [
            {
              id: 701,
              title: "Check metrics rollup",
              status: "open",
              next_owner: "builder-2",
              claimed_by: null,
            },
            {
              id: 702,
              title: "Wake up offline worker",
              status: "open",
              next_owner: "sleeper-1",
              claimed_by: null,
            },
            {
              // Already claimed in doingTasks (#42) — must NOT duplicate under assigned.
              id: 42,
              title: "Wire unified Agents view",
              status: "open",
              next_owner: "builder-1",
              claimed_by: null,
            },
            {
              // Already has claimed_by set — must NOT appear as unclaimed assigned.
              id: 703,
              title: "Already claimed task",
              status: "open",
              next_owner: "builder-1",
              claimed_by: "builder-1",
            },
            {
              id: 704,
              title: "Next up for builder-1",
              status: "open",
              next_owner: "builder-1",
              claimed_by: null,
            },
          ],
          truncated: false,
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  // builder-2 shows #701 under "Assigned, waiting for claim" with a link to /work?task=701.
  const card2 = await screen.findByRole("article", { name: "builder-2" });
  expect(within(card2).getByText("Assigned, waiting for claim")).toBeTruthy();
  const link701 = within(card2).getByRole("link", { name: "#701" });
  expect(link701.getAttribute("href")).toBe("/ui/app/work?task=701");
  expect(within(card2).getByText("Check metrics rollup")).toBeTruthy();

  // Offline sleeper-1 has assigned work, so it stays visible as an active card (not folded away).
  const sleeperCard = await screen.findByRole("article", { name: "sleeper-1" });
  expect(within(sleeperCard).getByText("Assigned, waiting for claim")).toBeTruthy();
  expect(within(sleeperCard).getByRole("link", { name: "#702" }).getAttribute("href")).toBe(
    "/ui/app/work?task=702",
  );

  // builder-1 shows only unclaimed #704 under Assigned, never duplicating #42 or claimed #703.
  const card1 = await screen.findByRole("article", { name: "builder-1" });
  expect(within(card1).getByText("Assigned, waiting for claim")).toBeTruthy();
  expect(within(card1).getByRole("link", { name: "#704" })).toBeTruthy();
  expect(within(card1).queryByText("Already claimed task")).toBeNull();
  // #42 appears only once (on the open session), not duplicated under Assigned.
  expect(within(card1).getAllByRole("link", { name: "#42" })).toHaveLength(1);
});

it("surfaces failed and truncated open-task reads for assigned work (#3495)", async () => {
  answer = (tool, args) => {
    if (tool === "task_list" && args.status === "open") {
      return [500, { message: "open tasks query failed" }];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const alert = await screen.findByRole("alert", { name: "Incomplete agent data" });
  expect(alert.textContent).toContain("Could not load assigned open tasks: open tasks query failed");
  const card = await screen.findByRole("article", { name: "builder-2" });
  expect(within(card).getByText("Assigned unclaimed tasks unavailable.")).toBeTruthy();

  cleanup();
  answer = (tool, args) => {
    if (tool === "task_list" && args.status === "open") {
      return [
        200,
        {
          tasks: [
            {
              id: 710,
              title: "Visible before cutoff",
              status: "open",
              next_owner: "builder-2",
              claimed_by: null,
            },
          ],
          truncated: true,
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const truncAlert = await screen.findByRole("alert", { name: "Incomplete agent data" });
  expect(truncAlert.textContent).toContain("open tasks list was truncated");
  const card2 = await screen.findByRole("article", { name: "builder-2" });
  expect(within(card2).getByRole("link", { name: "#710" })).toBeTruthy();
  expect(within(card2).getByText(/Assigned tasks list was truncated/)).toBeTruthy();
});

it("skips tasks assigned to the signed-in person (case-insensitive) and never creates a card for a non-roster next_owner (#3495)", async () => {
  sessionReply = { ...sessionReply, identity: "operator" };
  answer = (tool, args) => {
    if (tool === "agent_list") {
      const [status, body] = defaultAnswer(tool, args) as [number, { agents: Array<Record<string, unknown>> }];
      return [
        status,
        {
          agents: [
            ...body.agents,
            // Even if a roster entry shared the signed-in person's label, their tasks stay in Needs you.
            {
              label: "Operator",
              status: "online",
              kind: "human",
              host: "hub",
              last_seen: "2026-12-30T01:40:00Z",
              open_sessions: 0,
              active_tasks: 0,
            },
          ],
        },
      ];
    }
    if (tool === "task_list" && args.status === "open") {
      return [
        200,
        {
          tasks: [
            {
              id: 720,
              title: "Owner approval follow-up",
              status: "open",
              next_owner: "Operator",
              claimed_by: null,
            },
            {
              id: 721,
              title: "Assigned to non-roster person",
              status: "open",
              next_owner: "person-not-in-roster",
              claimed_by: null,
            },
            {
              id: 722,
              title: "Assigned to real agent",
              status: "open",
              next_owner: "builder-2",
              claimed_by: null,
            },
          ],
          truncated: false,
        },
      ];
    }
    return defaultAnswer(tool, args);
  };

  openAgents();
  const card2 = await screen.findByRole("article", { name: "builder-2" });
  expect(within(card2).getByRole("link", { name: "#722" })).toBeTruthy();

  // Signed-in person's own next_owner task is skipped (even case-insensitively).
  await waitFor(() => {
    expect(screen.queryByText("Owner approval follow-up")).toBeNull();
  });
  const opCard = screen.getByRole("article", { name: "Operator" });
  expect(within(opCard).queryByText("Assigned, waiting for claim")).toBeNull();

  // A non-roster next_owner label never synthesizes an agent card.
  expect(screen.queryByRole("article", { name: "person-not-in-roster" })).toBeNull();
  expect(screen.queryByText("Assigned to non-roster person")).toBeNull();
});
