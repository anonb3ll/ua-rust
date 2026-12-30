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
  const messages = createRoute({
    getParentRoute: () => root,
    path: "/messages",
    component: () => <p>Messages</p>,
  });
  const router = createRouter({
    routeTree: root.addChildren([agents, work, approvals, approvalDetail, runDetail, messages]),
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

  // Classic view link remains until classic Agents retires.
  expect(screen.getByRole("link", { name: "Classic view" }).getAttribute("href")).toBe("/ui/agents");

  // Single SSE stream opened for live refresh (no polling loop).
  expect(FakeEventSource.instances).toHaveLength(1);
  expect(FakeEventSource.instances[0]!.url).toContain("agent.session.started");
  expect(FakeEventSource.instances[0]!.url).toContain("agent.question.asked");
  expect(FakeEventSource.instances[0]!.url).toContain("agent.approval.requested");
  expect(FakeEventSource.instances[0]!.url).toContain("agent.message.request");

  // Initial mount makes only the 8 board/done reads (no lazy open-task or message_list reads).
  expect(calls).toHaveLength(8);
  expect(calls.some((c) => c.tool === "message_list")).toBe(false);
  expect(calls.some((c) => c.tool === "task_list" && c.args.status === "open")).toBe(false);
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
