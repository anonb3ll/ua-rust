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
            question: "Should we keep the classic link for A1?",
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

  vi.stubGlobal("EventSource", FakeEventSource);
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") {
      return Response.json({ identity: "operator", auth: "cookie", csrf_token: "csrf-agents-1" });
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
  const runDetail = createRoute({
    getParentRoute: () => root,
    path: "/runs/$id",
    component: () => <p>Run detail</p>,
  });
  const router = createRouter({
    routeTree: root.addChildren([agents, work, approvals, approvalDetail, runDetail]),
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

it("joins roster, sessions, waits, last results, startability, and A2 placeholder without write buttons", async () => {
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
  // Dedicated empty actions slot exists with zero action buttons and no roadmap/plan wording.
  const actionsSlot = card1.querySelector('[data-slot="agent-actions"]');
  expect(actionsSlot).not.toBeNull();
  expect(actionsSlot?.textContent?.trim()).toBe("");
  expect(within(card1).queryAllByRole("button")).toHaveLength(0);
  expect(document.body.textContent).not.toMatch(/\bA2\b/);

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

  // Classic view link remains until classic Agents retires after A2.
  expect(screen.getByRole("link", { name: "Classic view" }).getAttribute("href")).toBe("/ui/agents");

  // Single SSE stream opened for live refresh (no polling loop).
  expect(FakeEventSource.instances).toHaveLength(1);
  expect(FakeEventSource.instances[0]!.url).toContain("agent.session.started");
  expect(FakeEventSource.instances[0]!.url).toContain("agent.question.asked");
  expect(FakeEventSource.instances[0]!.url).toContain("agent.approval.requested");

  // Existing read tools only (7 board reads + 1 separate done-tasks query with compact limit 1000).
  expect(calls).toHaveLength(8);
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

it("refreshes live board without re-fetching completed tasks on session events", async () => {
  vi.useFakeTimers();
  try {
    openAgents();
    await vi.waitFor(() => expect(calls).toHaveLength(8));
    const initialDoneCalls = calls.filter(
      (c) => c.tool === "task_list" && c.args.status === "done",
    ).length;
    expect(initialDoneCalls).toBe(1);

    const source = FakeEventSource.instances[0]!;
    source.emitOpen();
    source.emitChannel("agent.session.started");

    // Advance past the 2s settle debounce: board refetches (7 calls), done tasks does NOT refetch.
    await vi.advanceTimersByTimeAsync(2100);
    await vi.waitFor(() => expect(calls).toHaveLength(15));
    const afterSessionDoneCalls = calls.filter(
      (c) => c.tool === "task_list" && c.args.status === "done",
    ).length;
    expect(afterSessionDoneCalls).toBe(1);

    // Completing a task invalidates the done-tasks query after the 15s task settle window.
    source.emitChannel("agent.task.completed");
    await vi.advanceTimersByTimeAsync(15_100);
    await vi.waitFor(() => {
      const doneCount = calls.filter(
        (c) => c.tool === "task_list" && c.args.status === "done",
      ).length;
      expect(doneCount).toBe(2);
    });
  } finally {
    vi.useRealTimers();
  }
});
