import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { connectLive } from "./live";
import type { Task, WorkSearch } from "./tasks";
import { WorkPage } from "./WorkPage";

const task = (id: number, over: Partial<Task>): Task => ({
  id,
  title: `Task ${id}`,
  status: "open",
  priority: "med",
  project: "demo",
  lane: "default",
  claimed_by: null,
  updated_at: "2026-01-01T00:00:00Z",
  waiting_on: null,
  ...over,
});
const TASKS = [
  task(1, { title: "Alpha", priority: "low" }),
  task(2, { title: "Bravo", priority: "high", status: "doing", claimed_by: "builder-1" }),
];

let calls: { tool: string; args: Record<string, unknown>; csrf: string | undefined }[];
let answer: (tool: string, args: Record<string, unknown>) => [number, unknown];

beforeEach(() => {
  calls = [];
  answer = (tool, args) => {
    if (tool === "task_list") return [200, { tasks: TASKS, truncated: false, next_cursor: null }];
    if (tool === "session_packet") return [200, { task: { ...TASKS[0], notes: "Under 80 words." } }];
    if (tool === "dependency_list") return [200, { dependencies: [] }];
    if (args.action === "list") return [200, { comments: [] }];
    return [200, {}];
  };
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") return Response.json({ identity: "operator", auth: "cookie", csrf_token: "t0" });
    const tool = url.replace("/api/tools/", "");
    const args = JSON.parse(String(init?.body));
    calls.push({ tool, args, csrf: (init?.headers as Record<string, string>)["x-csrf-token"] });
    const [status, body] = answer(tool, args);
    return Response.json(body, { status });
  });
  // jsdom has no modal dialogs.
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    this.open = false;
  };
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function open(initial: WorkSearch = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  function Host() {
    const [search, setSearch] = useState(initial);
    return <WorkPage search={search} onSearch={(patch) => setSearch((old) => ({ ...old, ...patch }))} />;
  }
  const root = createRootRoute({ component: () => <Outlet /> });
  const work = createRoute({ getParentRoute: () => root, path: "/work", component: Host });
  const approval = createRoute({
    getParentRoute: () => root,
    path: "/approvals/$id",
    component: function StubApproval() {
      const { id } = approval.useParams();
      return <p data-testid="approval-target">Approval #{id}</p>;
    },
  });
  const router = createRouter({
    routeTree: root.addChildren([work, approval]),
    basepath: "/ui/app",
    history: createMemoryHistory({ initialEntries: ["/ui/app/work"] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router };
}
const titles = () => screen.getAllByRole("button", { name: /^(Alpha|Bravo)$/ }).map((b) => b.textContent);

it("sorts by priority rank, then back to the hub's order", async () => {
  open();
  await screen.findByText("Alpha");
  expect(titles()).toEqual(["Alpha", "Bravo"]);
  const header = screen.getByRole("button", { name: "Priority" });
  fireEvent.click(header);
  expect(titles()).toEqual(["Bravo", "Alpha"]);
  fireEvent.click(header);
  expect(titles()).toEqual(["Alpha", "Bravo"]);
  expect(header.closest("th")?.getAttribute("aria-sort")).toBe("descending");
  fireEvent.click(header);
  expect(header.closest("th")?.hasAttribute("aria-sort")).toBe(false);
});

it("asks the hub to filter, with the session's CSRF token", async () => {
  open();
  await screen.findByText("Alpha");
  fireEvent.change(screen.getByLabelText("Status"), { target: { value: "doing" } });
  await waitFor(() => expect(calls.at(-1)?.args.status).toBe("doing"));
  expect(calls.every((c) => c.csrf === "t0")).toBe(true);
});

it("groups the board by status", async () => {
  open({ view: "board" });
  expect(await screen.findByRole("heading", { name: "Backlog (1)" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Doing (1)" })).toBeTruthy();
  expect(screen.queryByRole("heading", { name: /^Done/ })).toBeNull();
});

it("shows a refusal instead of an empty list", async () => {
  answer = () => [403, { message: "task_list is not in this profile" }];
  open();
  expect((await screen.findByRole("alert")).textContent).toContain("task_list is not in this profile");
  expect(screen.queryByText("No tasks match these filters.")).toBeNull();
});

it("says a parked change is pending and links its approval via SPA route", async () => {
  const { router } = open({ task: 1 });
  expect(await screen.findByText("Under 80 words.")).toBeTruthy();
  const usual = answer;
  answer = (tool, args) => (tool === "task_update" ? [202, { approval_id: 9, status: "pending" }] : usual(tool, args));
  const select = document.querySelector<HTMLSelectElement>("dialog select")!;
  fireEvent.change(select, { target: { value: "done" } });
  expect((await screen.findByRole("alert")).textContent).toContain("approval #9 is pending");
  expect(select.value).toBe("open");
  const link = screen.getByRole("link", { name: "Open the approval" });
  expect(link.getAttribute("href")).toBe("/ui/app/approvals/9");
  fireEvent.click(link);
  expect((await screen.findByTestId("approval-target")).textContent).toBe("Approval #9");
  expect(router.state.location.pathname).toBe("/approvals/9");
});

it("keeps a comment draft when the hub refuses it", async () => {
  open({ task: 1 });
  const box = (await screen.findByLabelText("Add a comment")) as HTMLTextAreaElement;
  const usual = answer;
  answer = (tool, args) => (args.action === "append" ? [500, { message: "internal error" }] : usual(tool, args));
  fireEvent.change(box, { target: { value: "Looks good" } });
  fireEvent.click(screen.getByRole("button", { name: "Add comment" }));
  await screen.findByRole("alert");
  expect(box.value).toBe("Looks good");
});

it("refetches once for a burst of events and stops when signed out", () => {
  vi.useFakeTimers();
  const sources: FakeSource[] = [];
  class FakeSource extends EventTarget {
    static CLOSED = 2;
    closed = false;
    constructor() {
      super();
      sources.push(this);
    }
    close() {
      this.closed = true;
    }
  }
  vi.stubGlobal("EventSource", FakeSource);
  const client = new QueryClient();
  const refetch = vi.spyOn(client, "invalidateQueries");
  const states: string[] = [];
  const stop = connectLive(client, (s) => states.push(s));
  const source = sources[0]!;
  source.dispatchEvent(new Event("agent.task.created"));
  source.dispatchEvent(new Event("agent.task.updated"));
  act(() => void vi.advanceTimersByTime(3000));
  expect(refetch).toHaveBeenCalledTimes(1);
  source.dispatchEvent(new Event("agent.task.updated"));
  source.dispatchEvent(new Event("auth_revoked"));
  act(() => void vi.advanceTimersByTime(3000));
  expect(refetch).toHaveBeenCalledTimes(1);
  expect(states).toEqual(["signed-out"]);
  expect(source.closed).toBe(true);
  stop();
});
