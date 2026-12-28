import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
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

interface ToolCall {
  url: string;
  method: string;
  tool: string;
  args: Record<string, unknown>;
  csrf: string | undefined;
}

let calls: ToolCall[];
let answer: (tool: string, args: Record<string, unknown>) => [number, unknown];

beforeEach(() => {
  calls = [];
  answer = (tool) => {
    if (tool === "agent_list") {
      return [
        200,
        {
          agents: [
            {
              label: "builder-1",
              status: "live",
              kind: "agent",
              host: "worker-a",
              last_seen: "2026-06-01T10:05:00Z",
              open_sessions: 2,
              active_tasks: 1,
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
              task_title: "Build React pages",
              activity: "waiting_on_person",
              doing: "Wiring the queue",
              doing_at: "2026-06-01T10:04:00Z",
              branch: "feat/slice-5a",
              last_heartbeat_at: "2026-06-01T10:05:00Z",
            },
            {
              id: "sess-2",
              agent: "builder-2",
              kind: "interactive",
              status: "open",
              live: false,
              task_id: null,
              task_title: "",
              branch: "main",
              last_heartbeat_at: "2026-06-01T09:00:00Z",
            },
          ],
        },
      ];
    }
    return [404, { message: "unexpected tool" }];
  };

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
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const root = createRootRoute({ component: () => <Outlet /> });
  const agents = createRoute({ getParentRoute: () => root, path: "/agents", component: AgentsPage });
  const work = createRoute({ getParentRoute: () => root, path: "/work", component: () => <p>Work</p> });
  const router = createRouter({
    routeTree: root.addChildren([agents, work]),
    basepath: "/ui/app",
    history: createMemoryHistory({ initialEntries: ["/ui/app/agents"] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router };
}

it("calls agent_list and session_list with CSRF, renders live/quiet chips, task links, classic link, and refresh", async () => {
  openAgents();

  const rosterSection = await screen.findByRole("region", { name: "Roster" });
  expect(within(rosterSection).getByText("builder-1")).toBeTruthy();
  expect(within(rosterSection).getByText("worker-a")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Classic view" }).getAttribute("href")).toBe("/ui/agents");

  const sessionsSection = screen.getByRole("region", { name: "Open sessions" });
  expect(within(sessionsSection).getByText("sess-1")).toBeTruthy();
  expect(within(sessionsSection).getByText("waits for a person")).toBeTruthy();
  // The agent's own line keeps its text direction to itself.
  expect(within(sessionsSection).getByText("Wiring the queue").tagName).toBe("BDI");
  expect(within(sessionsSection).getByText("not said")).toBeTruthy();
  expect(within(sessionsSection).getByText("quiet")).toBeTruthy();
  expect(within(sessionsSection).getByRole("link", { name: "#42" }).getAttribute("href")).toBe(
    "/ui/app/work?task=42",
  );
  expect(within(sessionsSection).getByText(/Build React pages/)).toBeTruthy();

  expect(calls).toEqual(
    expect.arrayContaining([
      {
        url: "/api/tools/agent_list",
        method: "POST",
        tool: "agent_list",
        args: {},
        csrf: "csrf-agents-1",
      },
      {
        url: "/api/tools/session_list",
        method: "POST",
        tool: "session_list",
        args: { status: "open", limit: 200 },
        csrf: "csrf-agents-1",
      },
    ]),
  );

  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  await waitFor(() => expect(calls).toHaveLength(4));
});

it("renders independent refusal alerts when one panel returns 403", async () => {
  const baseAnswer = answer;
  answer = (tool, args) => {
    if (tool === "session_list") {
      return [403, { message: "session_list is not in this profile" }];
    }
    return baseAnswer(tool, args);
  };

  openAgents();

  const rosterSection = await screen.findByRole("region", { name: "Roster" });
  expect(within(rosterSection).getByText("builder-1")).toBeTruthy();
  expect(within(rosterSection).queryByRole("alert")).toBeNull();

  const sessionsSection = screen.getByRole("region", { name: "Open sessions" });
  expect(within(sessionsSection).getByRole("alert").textContent).toContain(
    "session_list is not in this profile",
  );

  // Reverse: agent_list denied while session_list succeeds.
  cleanup();
  answer = (tool, args) => {
    if (tool === "agent_list") {
      return [403, { message: "agent_list is not in this profile" }];
    }
    return baseAnswer(tool, args);
  };
  openAgents();
  const roster2 = await screen.findByRole("region", { name: "Roster" });
  expect(within(roster2).getByRole("alert").textContent).toContain(
    "agent_list is not in this profile",
  );
  const sessions2 = screen.getByRole("region", { name: "Open sessions" });
  expect(within(sessions2).getByText("sess-1")).toBeTruthy();
});

it("renders empty states including welcome guide link when no agents or sessions exist", async () => {
  answer = (tool) => (tool === "agent_list" ? [200, { agents: [] }] : [200, { sessions: [] }]);
  openAgents();

  const welcomeLink = await screen.findByRole("link", {
    name: "Try a connection check and a sample task",
  });
  expect(welcomeLink.getAttribute("href")).toBe("/ui/app/work?example=welcome");
  expect(screen.getByText("No open sessions.")).toBeTruthy();
});
