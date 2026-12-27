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
import type { RoutineRow } from "./routines";
import { RoutinesPage } from "./RoutinesPage";

interface ToolCall {
  url: string;
  method: string;
  tool: string;
  args: Record<string, unknown>;
  csrf: string | undefined;
}

const sampleRoutines: RoutineRow[] = [
  {
    id: 1,
    title: "Daily triage <script>alert(1)</script>",
    trigger: "cron",
    schedule: "0 9 * * *",
    paused: 0,
    owner: "operator",
    project: "hub",
    workflow: "triage-flow",
    recent_runs: [
      {
        id: 101,
        scheduled_for: "2026-06-01T09:00:00Z",
        status: "created",
        reason: "",
        task_id: 55,
        workflow_run_id: "wf-run-101",
        workflow_status: "running",
      },
      {
        id: 100,
        scheduled_for: "2026-05-31T09:00:00Z",
        status: "skipped",
        reason: "previous run still active",
        task_id: null,
        workflow_run_id: null,
        workflow_status: null,
      },
    ],
  },
  {
    id: 2,
    title: "Weekly cleanup",
    trigger: "webhook",
    schedule: null,
    paused: 1,
    owner: "builder-1",
    project: "ops",
    workflow: null,
    recent_runs: [],
  },
];

let calls: ToolCall[];
let answer: (tool: string, args: Record<string, unknown>) => [number, unknown];

beforeEach(() => {
  calls = [];
  answer = (tool) => {
    if (tool === "routine_list") {
      return [200, { routines: sampleRoutines }];
    }
    return [404, { message: "unexpected tool" }];
  };
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") {
      return Response.json({ identity: "operator", auth: "cookie", csrf_token: "csrf-routines-1" });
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

function openRoutines() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const root = createRootRoute({ component: () => <Outlet /> });
  const routines = createRoute({ getParentRoute: () => root, path: "/routines", component: RoutinesPage });
  const runDetail = createRoute({
    getParentRoute: () => root,
    path: "/runs/$id",
    component: () => <p>Run detail</p>,
  });
  const work = createRoute({
    getParentRoute: () => root,
    path: "/work",
    component: () => <p>Work</p>,
  });
  const router = createRouter({
    routeTree: root.addChildren([routines, runDetail, work]),
    basepath: "/ui/app",
    history: createMemoryHistory({ initialEntries: ["/ui/app/routines"] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router };
}

it("calls routine_list with include_paused and recent_runs=5, renders active/paused routines, fire receipts, links, and escaped titles", async () => {
  openRoutines();

  const heading1 = await screen.findByRole("heading", { name: "#1 Daily triage <script>alert(1)</script>" });
  expect(heading1).toBeTruthy();
  expect(document.querySelector("script")).toBeNull();
  expect(screen.getByRole("link", { name: "Classic view" }).getAttribute("href")).toBe("/ui/routines");

  expect(calls[0]).toEqual({
    url: "/api/tools/routine_list",
    method: "POST",
    tool: "routine_list",
    args: { include_paused: true, recent_runs: 5 },
    csrf: "csrf-routines-1",
  });

  const r1 = document.getElementById("routine-1")!;
  expect(within(r1).getByText("cron")).toBeTruthy();
  expect(within(r1).getByText("0 9 * * *")).toBeTruthy();
  expect(within(r1).getByText("active")).toBeTruthy();
  expect(within(r1).getByText(/owner operator · project hub · workflow triage-flow/)).toBeTruthy();
  expect(within(r1).getByRole("link", { name: "#55" }).getAttribute("href")).toBe("/ui/app/work?task=55");
  expect(within(r1).getByRole("link", { name: "wf-run-101" }).getAttribute("href")).toBe("/ui/app/runs/wf-run-101");
  expect(within(r1).getByText("running")).toBeTruthy();
  expect(within(r1).getByText("previous run still active")).toBeTruthy();

  const r2 = document.getElementById("routine-2")!;
  expect(within(r2).getByText("webhook")).toBeTruthy();
  expect(within(r2).getByText("paused")).toBeTruthy();
  expect(within(r2).getByText("No fires yet.")).toBeTruthy();

  // Strictly read-only: only the Refresh button exists.
  const buttons = screen.getAllByRole("button");
  expect(buttons.map((b) => b.textContent)).toEqual(["Refresh"]);

  // Refresh refetches routine_list.
  fireEvent.click(buttons[0]!);
  await waitFor(() => expect(calls).toHaveLength(2));
});

it("renders empty state when routine_list returns no routines", async () => {
  answer = () => [200, { routines: [] }];
  openRoutines();
  expect(await screen.findByText("No routines.")).toBeTruthy();
});

it("renders an inline alert preserving exact message on 403 profile refusal", async () => {
  answer = () => [403, { message: "routine_list is not in this profile" }];
  openRoutines();
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("routine_list is not in this profile");
  expect(screen.queryByText("No routines.")).toBeNull();
});
