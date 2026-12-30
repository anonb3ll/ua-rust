import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { connectLive } from "./live";
import {
  parseWorkSearch,
  type Task,
  taskKeys,
  type TaskRecord,
  WELCOME_EXAMPLE,
  type WorkSearch,
} from "./tasks";
import { WorkPage } from "./WorkPage";

const task = (id: number, over: Partial<Task> = {}): Task => ({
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

const fullTask = (id: number, over: Partial<TaskRecord> = {}): TaskRecord => ({
  id,
  title: `Task ${id}`,
  notes: "Under 80 words.",
  status: "open",
  priority: "med",
  project: "demo",
  domain: "general",
  lane: "default",
  claimed_by: null,
  lock_expires_at: null,
  parent_id: null,
  next_owner: null,
  waiting_on: null,
  due_at: null,
  evidence_ref: null,
  branch: null,
  worktree_path: null,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  completed_at: null,
  untrusted: 0,
  ...over,
});

const TASKS = [
  task(1, { title: "Alpha", priority: "low" }),
  task(2, { title: "Bravo", priority: "high", status: "doing", claimed_by: "builder-1" }),
];

const FULL_TASKS: Record<number, TaskRecord> = {
  1: fullTask(1, { title: "Alpha", priority: "low" }),
  2: fullTask(2, {
    title: "Bravo",
    priority: "high",
    status: "doing",
    claimed_by: "builder-1",
    lock_expires_at: "2026-01-01T01:00:00Z",
    notes: "Second task notes.",
  }),
};

let calls: { tool: string; args: Record<string, unknown>; csrf: string | undefined }[];
let answer: (tool: string, args: Record<string, unknown>) => [number, unknown];

beforeEach(() => {
  calls = [];
  answer = (tool, args) => {
    if (tool === "task_list") return [200, { tasks: TASKS, truncated: false, next_cursor: null }];
    if (tool === "platform_object_get" && args.kind === "task") {
      const id = Number(args.id);
      const row = FULL_TASKS[id] ?? fullTask(id);
      return [200, { uri: `unified-agent://tasks/${id}`, task: row }];
    }
    if (tool === "dependency_list") return [200, { dependencies: [], truncated: false }];
    if (tool === "graph_neighbors") return [404, { message: "graph node not found" }];
    if (tool === "task_comment" && args.action === "list") return [200, { comments: [] }];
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
  // jsdom has no scrollIntoView.
  Element.prototype.scrollIntoView = vi.fn();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function open(initial: WorkSearch = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  let latestSearch: WorkSearch = initial;
  function Host() {
    const [search, setSearch] = useState(initial);
    latestSearch = search;
    return (
      <WorkPage
        search={search}
        onSearch={(patch) => setSearch((old) => parseWorkSearch({ ...old, ...patch }))}
      />
    );
  }
  const root = createRootRoute({ component: () => <Outlet /> });
  const work = createRoute({
    getParentRoute: () => root,
    path: "/work",
    validateSearch: parseWorkSearch,
    component: Host,
  });
  const approvals = createRoute({
    getParentRoute: () => root,
    path: "/approvals",
    component: () => <p data-testid="approvals-list">Approvals inbox</p>,
  });
  const approval = createRoute({
    getParentRoute: () => root,
    path: "/approvals/$id",
    component: function StubApproval() {
      const { id } = approval.useParams();
      return <p data-testid="approval-target">Approval #{id}</p>;
    },
  });
  const router = createRouter({
    routeTree: root.addChildren([work, approvals, approval]),
    basepath: "/ui/app",
    history: createMemoryHistory({ initialEntries: ["/ui/app/work"] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { client, router, getSearch: () => latestSearch };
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

it("groups the board by status and removes the retired Classic view link", async () => {
  open({ view: "board" });
  expect(await screen.findByRole("heading", { name: "Backlog (1)" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Doing (1)" })).toBeTruthy();
  expect(screen.queryByRole("heading", { name: /^Done/ })).toBeNull();
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();
});

it("shows a refusal instead of an empty list", async () => {
  answer = () => [403, { message: "task_list is not in this profile" }];
  open();
  expect((await screen.findByRole("alert")).textContent).toContain("task_list is not in this profile");
  expect(screen.queryByText("No tasks match these filters.")).toBeNull();
  expect(screen.queryByRole("link", { name: "try an example with two assistants" })).toBeNull();
});

it("shows the first-task prompt on an empty unfiltered board and hides it when filtered", async () => {
  const usual = answer;
  answer = (tool, args) =>
    tool === "task_list" ? [200, { tasks: [], truncated: false, next_cursor: null }] : usual(tool, args);

  open();
  const link = await screen.findByRole("link", { name: "try an example with two assistants" });
  expect(link.getAttribute("href")).toBe("/ui/app/work?example=welcome");

  cleanup();
  open({ project: "demo" });
  expect(await screen.findByText("No tasks match these filters.")).toBeTruthy();
  expect(screen.queryByRole("link", { name: "try an example with two assistants" })).toBeNull();

  cleanup();
  open({ q: "nope" });
  expect(await screen.findByText("No tasks match these filters.")).toBeTruthy();
  expect(screen.queryByRole("link", { name: "try an example with two assistants" })).toBeNull();
});

it("prefills ?example=welcome with connection check copy and select fallback", async () => {
  const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error("denied"));
  Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });

  open({ example: "welcome" });
  const titleInput = (await screen.findByLabelText("What do you want to get done?")) as HTMLInputElement;
  const notesInput = screen.getByLabelText("Notes (optional)") as HTMLTextAreaElement;
  expect(titleInput.value).toBe(WELCOME_EXAMPLE.title);
  expect(notesInput.value).toBe(WELCOME_EXAMPLE.notes);
  expect(screen.getByText("How do I know my apps are connected?")).toBeTruthy();

  const copyBtn = screen.getByRole("button", { name: "Copy connection check" });
  fireEvent.click(copyBtn);
  expect(await screen.findByText("Copied. Paste it into your AI app.")).toBeTruthy();
  expect(writeText).toHaveBeenCalledTimes(1);

  fireEvent.click(copyBtn);
  expect(await screen.findByText("Use your device’s Copy command on the selected message.")).toBeTruthy();
});

it("creates a task via task_add, validates parent_id, prefills project, and opens ?task=<id>&created=1", async () => {
  const usual = answer;
  answer = (tool, args) => {
    if (tool === "task_add") return [200, { id: 99 }];
    if (tool === "platform_object_get" && args.id === "99") {
      return [200, { uri: "unified-agent://tasks/99", task: fullTask(99, { title: "Ship 3A", project: "ops" }) }];
    }
    return usual(tool, args);
  };

  const { getSearch } = open({ project: "ops" });
  await screen.findByText("Alpha");
  fireEvent.click(screen.getByRole("button", { name: "New task" }));

  const panel = screen.getByRole("region", { name: "New task" });
  const projectInput = within(panel).getByLabelText("Project") as HTMLInputElement;
  expect(projectInput.value).toBe("ops");

  fireEvent.change(within(panel).getByLabelText("What do you want to get done?"), {
    target: { value: "Ship 3A" },
  });
  fireEvent.change(within(panel).getByLabelText("Notes (optional)"), {
    target: { value: "Complete parity" },
  });
  fireEvent.change(within(panel).getByLabelText("Priority"), { target: { value: "high" } });
  fireEvent.change(within(panel).getByLabelText("Lane"), { target: { value: "dispatch-ready" } });

  // Invalid parent_id is refused on the client without calling task_add.
  fireEvent.change(within(panel).getByLabelText("Parent task number"), { target: { value: "abc" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Create task" }));
  expect((await within(panel).findByRole("alert")).textContent).toContain("positive integer");
  expect(calls.some((c) => c.tool === "task_add")).toBe(false);
  expect((within(panel).getByLabelText("What do you want to get done?") as HTMLInputElement).value).toBe("Ship 3A");

  // Valid positive parent_id succeeds and opens the drawer with created=true and expanded handoff.
  fireEvent.change(within(panel).getByLabelText("Parent task number"), { target: { value: "12" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Create task" }));

  await waitFor(() => expect(calls.some((c) => c.tool === "task_add")).toBe(true));
  const addCall = calls.find((c) => c.tool === "task_add")!;
  expect(addCall.args).toEqual({
    title: "Ship 3A",
    notes: "Complete parity",
    priority: "high",
    project: "ops",
    lane: "dispatch-ready",
    parent_id: 12,
  });

  await waitFor(() => expect(getSearch()).toMatchObject({ task: 99, created: true }));
  const handoffSummary = await screen.findByText("Draft and review with two AI assistants");
  const details = handoffSummary.closest("details")!;
  expect(details.open).toBe(true);
  const writerBox = screen.getByLabelText("Message for the writer") as HTMLTextAreaElement;
  const reviewerBox = screen.getByLabelText("Message for the reviewer") as HTMLTextAreaElement;
  expect(writerBox.value).toContain("#99");
  expect(writerBox.value).toContain("session_packet");
  expect(writerBox.value).toContain("task_comment");
  expect(reviewerBox.value).toContain("#99");
  const approvalsLink = within(details).getByRole("link", { name: "Approvals" });
  expect(approvalsLink.getAttribute("href")).toBe("/ui/app/approvals");
});

it("shows parked approval link and preserves draft on task_add 202 or error", async () => {
  const usual = answer;
  answer = (tool, args) =>
    tool === "task_add" ? [202, { approval_id: 14, status: "pending" }] : usual(tool, args);

  const { router } = open();
  await screen.findByText("Alpha");
  fireEvent.click(screen.getByRole("button", { name: "New task" }));
  const panel = screen.getByRole("region", { name: "New task" });
  const titleInput = within(panel).getByLabelText("What do you want to get done?") as HTMLInputElement;
  const notesInput = within(panel).getByLabelText("Notes (optional)") as HTMLTextAreaElement;
  fireEvent.change(titleInput, { target: { value: "Gated work" } });
  fireEvent.change(notesInput, { target: { value: "Keep this draft" } });
  fireEvent.click(within(panel).getByRole("button", { name: "Create task" }));

  const alert = await within(panel).findByRole("alert");
  expect(alert.textContent).toContain("approval #14 is pending");
  expect(titleInput.value).toBe("Gated work");
  expect(notesInput.value).toBe("Keep this draft");
  const link = within(panel).getByRole("link", { name: "Open the approval" });
  expect(link.getAttribute("href")).toBe("/ui/app/approvals/14");
  fireEvent.click(link);
  expect((await screen.findByTestId("approval-target")).textContent).toBe("Approval #14");
  expect(router.state.location.pathname).toBe("/approvals/14");
});

it("reads full untruncated task via platform_object_get with all metadata and no classic edit link", async () => {
  const longNotes = `${"Detailed specification line.\n".repeat(40)}TAIL-MARKER`;
  const usual = answer;
  answer = (tool, args) => {
    if (tool === "platform_object_get" && args.kind === "task" && args.id === "1") {
      return [
        200,
        {
          uri: "unified-agent://tasks/1",
          task: fullTask(1, {
            title: "Alpha",
            notes: longNotes,
            domain: "platform",
            lane: "dispatch-ready",
            claimed_by: "builder-1",
            lock_expires_at: "2026-01-01T02:00:00Z",
            parent_id: 2,
            next_owner: "reviewer-1",
            waiting_on: "CI green",
            due_at: "2026-12-01",
            evidence_ref: "https://example.com/pr/42",
            branch: "feature/work-parity",
            worktree_path: "~/projects/wt-1",
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-01-01T01:30:00Z",
            completed_at: "2026-01-01T03:00:00Z",
            untrusted: 1,
          }),
        },
      ];
    }
    return usual(tool, args);
  };

  const { getSearch } = open({ task: 1 });
  expect(await screen.findByText(/TAIL-MARKER/)).toBeTruthy();
  expect(calls.some((c) => c.tool === "platform_object_get" && c.args.kind === "task" && c.args.id === "1")).toBe(
    true,
  );
  expect(calls.some((c) => c.tool === "session_packet")).toBe(false);

  const dialog = document.querySelector("dialog")!;
  expect(within(dialog).getByText("platform")).toBeTruthy();
  expect(within(dialog).getByText("dispatch-ready")).toBeTruthy();
  expect(within(dialog).getByText(/until 2026-01-01T02:00:00Z/)).toBeTruthy();
  expect(within(dialog).getByText("reviewer-1")).toBeTruthy();
  expect(within(dialog).getByText("CI green")).toBeTruthy();
  expect(within(dialog).getByText("2026-12-01")).toBeTruthy();
  expect(within(dialog).getByText("https://example.com/pr/42")).toBeTruthy();
  expect(within(dialog).getByText("feature/work-parity")).toBeTruthy();
  expect(within(dialog).getByText("~/projects/wt-1")).toBeTruthy();
  expect(within(dialog).getByText("2026-01-01T03:00:00Z")).toBeTruthy();
  expect(within(dialog).getByText("untrusted")).toBeTruthy();
  // Claimed/untrusted tasks do not show the handoff guide.
  expect(within(dialog).queryByText("Draft and review with two AI assistants")).toBeNull();
  // Classic task edit link is gone from TaskDrawer.
  expect(within(dialog).queryByRole("link", { name: /classic view/i })).toBeNull();

  // Clicking parent_id navigates to ?task=2.
  fireEvent.click(within(dialog).getByRole("button", { name: "#2" }));
  await waitFor(() => expect(getSearch().task).toBe(2));
});

it("sends diff-only task_update, handles clear_due_at, and skips no-op submits", async () => {
  const usual = answer;
  let stored = fullTask(1, { title: "Alpha", due_at: "2026-12-01", evidence_ref: "pr-1" });
  answer = (tool, args) => {
    if (tool === "platform_object_get" && args.id === "1") {
      return [200, { uri: "unified-agent://tasks/1", task: stored }];
    }
    if (tool === "task_update") {
      stored = {
        ...stored,
        ...(typeof args.title === "string" ? { title: args.title } : {}),
        ...(args.clear_due_at ? { due_at: null } : {}),
        updated_at: "2026-01-01T05:00:00Z",
      };
      return [200, stored];
    }
    return usual(tool, args);
  };

  open({ task: 1 });
  await screen.findByText("Under 80 words.");
  const dialog = document.querySelector("dialog")!;

  // No-op submit skips task_update cleanly.
  fireEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
  expect(await within(dialog).findByText("No changes to save.")).toBeTruthy();
  expect(calls.some((c) => c.tool === "task_update")).toBe(false);

  // Changing title and clearing due_at sends ONLY { id, title, clear_due_at: true } without due_at.
  fireEvent.change(within(dialog).getByLabelText("Title"), { target: { value: "Alpha v2" } });
  fireEvent.change(within(dialog).getByLabelText("Due"), { target: { value: "" } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));

  await waitFor(() => expect(calls.some((c) => c.tool === "task_update")).toBe(true));
  const updateCall = calls.find((c) => c.tool === "task_update")!;
  expect(updateCall.args).toEqual({ id: 1, title: "Alpha v2", clear_due_at: true });
  expect("due_at" in updateCall.args).toBe(false);
});

it("says a parked change is pending and links its approval via SPA route", async () => {
  const { router } = open({ task: 1 });
  expect(await screen.findByText("Under 80 words.")).toBeTruthy();
  const usual = answer;
  answer = (tool, args) => (tool === "task_update" ? [202, { approval_id: 9, status: "pending" }] : usual(tool, args));

  const dialog = document.querySelector("dialog")!;
  const select = within(dialog).getByLabelText("Status") as HTMLSelectElement;
  fireEvent.change(select, { target: { value: "done" } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));

  expect((await within(dialog).findByRole("alert")).textContent).toContain("approval #9 is pending");
  const link = within(dialog).getByRole("link", { name: "Open the approval" });
  expect(link.getAttribute("href")).toBe("/ui/app/approvals/9");
  fireEvent.click(link);
  expect((await screen.findByTestId("approval-target")).textContent).toBe("Approval #9");
  expect(router.state.location.pathname).toBe("/approvals/9");
});

it("appends a note and preserves the note draft on failure", async () => {
  const usual = answer;
  answer = (tool, args) =>
    tool === "task_update" && "append_note" in args
      ? [500, { message: "note write failed" }]
      : usual(tool, args);

  open({ task: 1 });
  const box = (await screen.findByLabelText("Append a note")) as HTMLTextAreaElement;
  const dialog = document.querySelector("dialog")!;
  fireEvent.change(box, { target: { value: "Important detail" } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Append note" }));

  expect((await within(dialog).findByRole("alert")).textContent).toContain("note write failed");
  expect(box.value).toBe("Important detail");

  // Now allow the write and verify it clears on success.
  answer = usual;
  fireEvent.click(within(dialog).getByRole("button", { name: "Append note" }));
  await waitFor(() => expect(box.value).toBe(""));
  expect(calls.some((c) => c.tool === "task_update" && c.args.append_note === "Important detail")).toBe(true);
});

it("renders Waits on, Remove denial, Blocks (404 empty vs 403/500 alert), and Add dependency stripping #", async () => {
  const usual = answer;
  answer = (tool, args) => {
    if (tool === "dependency_list") {
      return [
        200,
        {
          dependencies: [{ id: 55, task_id: 1, depends_on_task_id: 2, created_by: "builder-1" }],
          truncated: false,
        },
      ];
    }
    if (tool === "graph_neighbors") {
      return [
        200,
        {
          neighbors: [
            {
              node: { id: "n1", kind: "task", external_id: "8", display_label: "Downstream" },
              edge: { id: "e1", kind: "depends_on" },
              direction: "in",
            },
          ],
          truncated: false,
        },
      ];
    }
    if (tool === "dependency_remove") {
      return [403, { error: "not_dependency_creator", message: "only the dependency creator may remove this edge" }];
    }
    if (tool === "dependency_add") {
      if (args.depends_on_task_id === 1) return [400, { message: "a task cannot depend on itself" }];
      return [200, { dependency: { id: 56, task_id: 1, depends_on_task_id: args.depends_on_task_id } }];
    }
    return usual(tool, args);
  };

  open({ task: 1 });
  expect(await screen.findByText("added by builder-1")).toBeTruthy();
  const dialog = document.querySelector("dialog")!;
  expect(within(dialog).getByRole("button", { name: "#8" })).toBeTruthy();
  expect(within(dialog).getByText("Downstream")).toBeTruthy();

  // Verify exact graph_neighbors query args.
  const gnCall = calls.find((c) => c.tool === "graph_neighbors")!;
  expect(gnCall.args).toEqual({
    kind: "task",
    external_id: "1",
    direction: "in",
    edge_kinds: ["depends_on"],
    node_kinds: ["task"],
    limit: 200,
  });

  // Creator-only removal denial surfaces inline.
  fireEvent.click(within(dialog).getByRole("button", { name: "Remove dependency on #2" }));
  expect((await within(dialog).findByRole("alert")).textContent).toContain("only the dependency creator");

  // Add dependency strips leading # and surfaces self-link error.
  const depInput = within(dialog).getByLabelText("Wait on task id") as HTMLInputElement;
  fireEvent.change(depInput, { target: { value: "#1" } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Add dependency" }));
  await waitFor(() =>
    expect(within(dialog).getAllByRole("alert").some((a) => a.textContent?.includes("depend on itself"))).toBe(true),
  );

  // Valid #42 strips leading # and calls dependency_add with numeric 42.
  fireEvent.change(depInput, { target: { value: "#42" } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Add dependency" }));
  await waitFor(() =>
    expect(calls.some((c) => c.tool === "dependency_add" && c.args.task_id === 1 && c.args.depends_on_task_id === 42)).toBe(
      true,
    ),
  );

  // Blocks: 403 and 500 MUST surface as inline alerts, NEVER swallowed as empty.
  cleanup();
  answer = (tool, args) =>
    tool === "graph_neighbors" ? [403, { message: "graph_neighbors denied by profile" }] : usual(tool, args);
  open({ task: 1 });
  expect((await screen.findByRole("alert")).textContent).toContain("graph_neighbors denied by profile");

  cleanup();
  answer = (tool, args) =>
    tool === "graph_neighbors" ? [500, { message: "graph store unavailable" }] : usual(tool, args);
  open({ task: 1 });
  expect((await screen.findByRole("alert")).textContent).toContain("graph store unavailable");
});

it("renders threaded comment reply metadata and keeps a comment draft when refused", async () => {
  const usual = answer;
  answer = (tool, args) => {
    if (tool === "task_comment" && args.action === "list") {
      return [
        200,
        {
          comments: [
            { id: 10, author: "builder-1", body: "Initial draft", created_at: "2026-01-01T00:00:00Z", parent_comment_id: null },
            { id: 11, author: "reviewer-1", body: "Trim two words", created_at: "2026-01-01T00:05:00Z", parent_comment_id: 10 },
          ],
        },
      ];
    }
    if (tool === "task_comment" && args.action === "append") return [500, { message: "internal error" }];
    return usual(tool, args);
  };

  open({ task: 1 });
  expect(await screen.findByText(/reply to #10/)).toBeTruthy();
  const box = (await screen.findByLabelText("Add a comment")) as HTMLTextAreaElement;
  fireEvent.change(box, { target: { value: "Looks good" } });
  fireEvent.click(screen.getByRole("button", { name: "Add comment" }));
  await screen.findByRole("alert");
  expect(box.value).toBe("Looks good");
});

it("resets local drafts and notices cleanly when switching between task IDs", async () => {
  const usual = answer;
  answer = (tool, args) => {
    if (tool === "dependency_list" && args.task_id === 1) {
      return [200, { dependencies: [{ id: 70, task_id: 1, depends_on_task_id: 2, created_by: "operator" }] }];
    }
    return usual(tool, args);
  };

  open({ task: 1 });
  await screen.findByText("Under 80 words.");
  const dialog = document.querySelector("dialog")!;

  // Populate local drafts and trigger a local notice on task #1.
  fireEvent.change(within(dialog).getByLabelText("Append a note"), { target: { value: "Draft note for #1" } });
  fireEvent.change(within(dialog).getByLabelText("Add a comment"), { target: { value: "Draft comment for #1" } });
  fireEvent.change(within(dialog).getByLabelText("Wait on task id"), { target: { value: "99" } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
  expect(await within(dialog).findByText("No changes to save.")).toBeTruthy();

  // Switch to task #2 via the dependency link.
  fireEvent.click(within(dialog).getByRole("button", { name: "#2" }));
  expect(await within(dialog).findByText("Second task notes.")).toBeTruthy();

  expect((within(dialog).getByLabelText("Append a note") as HTMLTextAreaElement).value).toBe("");
  expect((within(dialog).getByLabelText("Add a comment") as HTMLTextAreaElement).value).toBe("");
  expect((within(dialog).getByLabelText("Wait on task id") as HTMLInputElement).value).toBe("");
  expect(within(dialog).queryByText("No changes to save.")).toBeNull();
});

it("preserves an unsaved title across a server status change and saves only title afterwards", async () => {
  const usual = answer;
  let serverTask = fullTask(1, { title: "Alpha", status: "open", priority: "low", evidence_ref: "pr#10" });
  answer = (tool, args) => {
    if (tool === "platform_object_get" && args.kind === "task" && args.id === "1") {
      return [200, { uri: "unified-agent://tasks/1", task: serverTask }];
    }
    if (tool === "task_update" && !("append_note" in args)) {
      serverTask = { ...serverTask, ...args };
      return [200, serverTask];
    }
    return usual(tool, args);
  };

  const { client } = open({ task: 1 });
  const titleInput = (await screen.findByLabelText("Title")) as HTMLInputElement;
  const dialog = document.querySelector("dialog")!;
  const statusSelect = within(dialog).getByLabelText("Status") as HTMLSelectElement;
  expect(titleInput.value).toBe("Alpha");
  expect(statusSelect.value).toBe("open");

  // User starts retitling the task.
  fireEvent.change(titleInput, { target: { value: "Alpha renamed" } });
  expect(titleInput.value).toBe("Alpha renamed");

  // Meanwhile another agent moves the task to "doing" on the server and a live refresh lands.
  serverTask = { ...serverTask, status: "doing" };
  await act(async () => {
    await client.invalidateQueries({ queryKey: taskKeys.all });
  });

  // (a) Unsaved title survives while untouched status adopts the server's new value.
  await waitFor(() => expect(statusSelect.value).toBe("doing"));
  expect(titleInput.value).toBe("Alpha renamed");

  // (b) Saving afterwards sends only `title`, not `status`, and settles on the saved record.
  fireEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
  await waitFor(() => expect(calls.some((c) => c.tool === "task_update")).toBe(true));
  const updateCall = calls.find((c) => c.tool === "task_update")!;
  expect(updateCall.args).toEqual({ id: 1, title: "Alpha renamed" });
  expect(await within(dialog).findByText("Changes saved.")).toBeTruthy();
  expect(titleInput.value).toBe("Alpha renamed");
  expect(statusSelect.value).toBe("doing");

  // Blanking an unclearable field explains that it cannot be cleared rather than "No changes to save."
  fireEvent.change(within(dialog).getByLabelText("Evidence"), { target: { value: "" } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
  expect(await within(dialog).findByText("Evidence cannot be cleared here.")).toBeTruthy();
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

it("shows the pending review banner in TaskDrawer with R2 evidence and bound Accept / Send back", async () => {
  const usual = answer;
  answer = (tool, args) => {
    if (tool === "platform_object_get" && args.kind === "task" && args.id === "1") {
      return [
        200,
        {
          uri: "unified-agent://tasks/1",
          task: fullTask(1, {
            title: "Alpha",
            status: "waiting_review",
            evidence_ref: "pr#1@old-r1",
            waiting_review_run_id: "run-1-r2",
            review_generation: 2,
            pending_review_run: {
              run_id: "run-1-r2",
              agent: "builder-1",
              state: "finished",
              ended_at: "2026-12-30T10:00:00Z",
              evidence_ref: "pr#2@new-r2",
              reviewer_label: "operator",
              attempt: 1,
              fence: 1,
              task_run_index: 2,
              task_run_count: 2,
            },
          }),
        },
      ];
    }
    if (tool === "coordination_manage" && args.action === "task_review_accept") {
      return [
        200,
        {
          ok: true,
          task_id: 1,
          run_id: "run-1-r2",
          status: "done",
          review_generation: 3,
          completed_at: "2026-12-30T10:05:00Z",
        },
      ];
    }
    return usual(tool, args);
  };

  open({ task: 1 });
  expect(await screen.findByText(/run 2 of 2/i)).toBeTruthy();
  const dialog = document.querySelector("dialog")!;
  expect(within(dialog).getByText("pr#2@new-r2")).toBeTruthy();

  fireEvent.click(within(dialog).getByRole("button", { name: "Accept" }));
  await waitFor(() =>
    expect(
      calls.some(
        (c) =>
          c.tool === "coordination_manage" &&
          c.args.action === "task_review_accept" &&
          (c.args.params as Record<string, unknown>).run_id === "run-1-r2" &&
          (c.args.params as Record<string, unknown>).review_generation === 2,
      ),
    ).toBe(true),
  );
  expect(await within(dialog).findByText(/Accepted\. Task marked done\./i)).toBeTruthy();
});

it("does not display prior run task.evidence_ref inside TaskDrawer pending review banner when pending_review_run has no evidence", async () => {
  const usual = answer;
  answer = (tool, args) => {
    if (tool === "platform_object_get" && args.kind === "task" && args.id === "1") {
      return [
        200,
        {
          uri: "unified-agent://tasks/1",
          task: fullTask(1, {
            title: "Alpha",
            status: "waiting_review",
            evidence_ref: "pr#1@old-r1",
            waiting_review_run_id: "run-1-r2",
            review_generation: 3,
            pending_review_run: {
              run_id: "run-1-r2",
              agent: "builder-1",
              state: "finished",
              ended_at: "2026-12-30T10:00:00Z",
              evidence_ref: null,
              reviewer_label: "operator",
              attempt: 1,
              fence: 1,
              task_run_index: 2,
              task_run_count: 2,
            },
          }),
        },
      ];
    }
    return usual(tool, args);
  };

  open({ task: 1 });
  expect(await screen.findByText(/run 2 of 2/i)).toBeTruthy();
  const banner = screen.getByRole("region", { name: "Pending run review" });
  expect(within(banner).queryByText("pr#1@old-r1")).toBeNull();
  expect(within(banner).getByText(/no node receipt is available/i)).toBeTruthy();
  expect(calls.some((c) => c.tool === "node_items")).toBe(false);
});

it("shows the node receipt answer as plain text with exit code, changed files, collapse toggle, and truncation notice in TaskDrawer", async () => {
  const usual = answer;
  const longBody = [
    '<script>window.__xss = true;</script><b>not html</b>',
    ...Array.from({ length: 12 }, (_, idx) => `Detail line ${idx + 1}: verified step output.`),
    "TAIL_MARKER_AT_END",
  ].join("\n");
  answer = (tool, args) => {
    if (tool === "platform_object_get" && args.kind === "task" && args.id === "1") {
      return [
        200,
        {
          uri: "unified-agent://tasks/1",
          task: fullTask(1, {
            title: "Alpha",
            status: "waiting_review",
            waiting_review_run_id: "run-1-node",
            review_generation: 1,
            pending_review_run: {
              run_id: "run-1-node",
              agent: "builder-1",
              state: "finished",
              ended_at: "2026-12-30T16:25:00Z",
              evidence_ref: "node:Desktop:nd-e796eb94609d4ad6",
              reviewer_label: "operator",
              attempt: 1,
              fence: 1,
              task_run_index: 1,
              task_run_count: 1,
            },
          }),
        },
      ];
    }
    if (tool === "node_items" && args.item_id === "nd-e796eb94609d4ad6") {
      return [
        200,
        {
          item: {
            item_id: "nd-e796eb94609d4ad6",
            node: "Desktop",
            agent: "builder-1",
            status: "finished",
            receipt: {
              status: "finished",
              text: longBody,
              exit_code: 0,
              backend_status: "success",
              files_modified: ["web/src/TaskDrawer.tsx", "web/src/RunDetailPage.tsx"],
              truncated: true,
            },
          },
        },
      ];
    }
    return usual(tool, args);
  };

  open({ task: 1 });
  const banner = await screen.findByRole("region", { name: "Pending run review" });
  const answerRegion = within(banner).getByRole("region", { name: "Run answer" });

  expect(await within(answerRegion).findByText("exit code 0")).toBeTruthy();
  expect(within(answerRegion).getByText("2 files changed")).toBeTruthy();
  expect(within(answerRegion).getByText("Output truncated")).toBeTruthy();
  expect(within(answerRegion).getByText(/output was truncated/i)).toBeTruthy();

  // Plain text only: HTML tags appear literally in <pre> and are never parsed into DOM elements.
  const pre = answerRegion.querySelector("pre")!;
  expect(pre.textContent).toContain("<script>window.__xss = true;</script><b>not html</b>");
  expect(answerRegion.querySelector("script")).toBeNull();
  expect(answerRegion.querySelector("b")).toBeNull();

  // Long text starts collapsed and expands on toggle.
  expect(pre.textContent).not.toContain("TAIL_MARKER_AT_END");
  const toggle = within(answerRegion).getByRole("button", { name: "Show full answer" });
  expect(toggle.getAttribute("aria-expanded")).toBe("false");
  fireEvent.click(toggle);
  expect(answerRegion.querySelector("pre")!.textContent).toContain("TAIL_MARKER_AT_END");
  expect(within(answerRegion).getByRole("button", { name: "Collapse answer" }).getAttribute("aria-expanded")).toBe("true");

  // Changed files are listed in the disclosure.
  expect(within(answerRegion).getByText("web/src/TaskDrawer.tsx")).toBeTruthy();
  expect(within(answerRegion).getByText("web/src/RunDetailPage.tsx")).toBeTruthy();

  expect(calls.some((c) => c.tool === "node_items" && c.args.item_id === "nd-e796eb94609d4ad6")).toBe(true);
});

it("shows 'This run finished without an answer.' when node receipt text is empty and keeps Accept and Send back working", async () => {
  const usual = answer;
  answer = (tool, args) => {
    if (tool === "platform_object_get" && args.kind === "task" && args.id === "1") {
      return [
        200,
        {
          uri: "unified-agent://tasks/1",
          task: fullTask(1, {
            title: "Alpha",
            status: "waiting_review",
            waiting_review_run_id: "run-1-empty",
            review_generation: 1,
            pending_review_run: {
              run_id: "run-1-empty",
              agent: "builder-1",
              state: "finished",
              ended_at: "2026-12-30T16:25:00Z",
              evidence_ref: "node:Desktop:nd-e796eb94609d4ad6",
              reviewer_label: "operator",
              attempt: 1,
              fence: 1,
              task_run_index: 1,
              task_run_count: 1,
            },
          }),
        },
      ];
    }
    if (tool === "node_items" && args.item_id === "nd-e796eb94609d4ad6") {
      return [
        200,
        {
          item: {
            item_id: "nd-e796eb94609d4ad6",
            node: "Desktop",
            agent: "builder-1",
            status: "finished",
            receipt: {
              status: "finished",
              text: "",
              exit_code: 0,
              backend_status: "success",
              files_modified: [],
              truncated: false,
            },
          },
        },
      ];
    }
    if (tool === "coordination_manage" && args.action === "task_review_send_back") {
      return [
        200,
        {
          ok: true,
          task_id: 1,
          run_id: "run-1-empty",
          status: "open",
          next_owner: "builder-1",
          review_generation: 2,
        },
      ];
    }
    return usual(tool, args);
  };

  open({ task: 1 });
  const banner = await screen.findByRole("region", { name: "Pending run review" });
  expect(await within(banner).findByText("This run finished without an answer.")).toBeTruthy();
  expect(within(banner).getByText("exit code 0")).toBeTruthy();
  expect(within(banner).getByText("0 files changed")).toBeTruthy();

  // Accept and Send back stay enabled and functional without altering run state.
  expect((within(banner).getByRole("button", { name: "Accept" }) as HTMLButtonElement).disabled).toBe(false);
  fireEvent.click(within(banner).getByRole("button", { name: "Send back" }));
  fireEvent.change(within(banner).getByLabelText(/Note for the agent/i), {
    target: { value: "Please include the summary in your final message." },
  });
  fireEvent.click(within(banner).getByRole("button", { name: "Confirm send back" }));
  expect(await screen.findByText(/Sent back to builder-1\./i)).toBeTruthy();
});

it("explains a node_items refusal plainly and keeps Accept and Send back working", async () => {
  const usual = answer;
  answer = (tool, args) => {
    if (tool === "platform_object_get" && args.kind === "task" && args.id === "1") {
      return [
        200,
        {
          uri: "unified-agent://tasks/1",
          task: fullTask(1, {
            title: "Alpha",
            status: "waiting_review",
            waiting_review_run_id: "run-1-denied",
            review_generation: 4,
            pending_review_run: {
              run_id: "run-1-denied",
              agent: "builder-1",
              state: "finished",
              ended_at: "2026-12-30T16:25:00Z",
              evidence_ref: "node:Desktop:nd-0123456789abcdef",
              reviewer_label: "operator",
              attempt: 1,
              fence: 1,
              task_run_index: 1,
              task_run_count: 1,
            },
          }),
        },
      ];
    }
    if (tool === "node_items") {
      return [403, { message: "node_items is not in this profile" }];
    }
    if (tool === "coordination_manage" && args.action === "task_review_accept") {
      return [
        200,
        {
          ok: true,
          task_id: 1,
          run_id: "run-1-denied",
          status: "done",
          review_generation: 5,
          completed_at: "2026-12-30T16:30:00Z",
        },
      ];
    }
    return usual(tool, args);
  };

  open({ task: 1 });
  const banner = await screen.findByRole("region", { name: "Pending run review" });
  const alert = await within(banner).findByRole("alert");
  expect(alert.textContent).toContain("node_items is not in this profile");
  expect(alert.textContent).toMatch(/still accept or send back/i);

  fireEvent.click(within(banner).getByRole("button", { name: "Accept" }));
  expect(await screen.findByText(/Accepted\. Task marked done\./i)).toBeTruthy();
});

it("shows pre-click profile hints and disables Create task, Save changes, Accept, and Send back when the profile lacks them (#3483)", async () => {
  const usual = answer;
  answer = (tool, args) => {
    if (tool === "platform_object_get" && args.kind === "task" && args.id === "1") {
      return [
        200,
        {
          uri: "unified-agent://tasks/1",
          task: fullTask(1, {
            title: "Alpha",
            status: "waiting_review",
            waiting_review_run_id: "run-1-r1",
            review_generation: 1,
            pending_review_run: {
              run_id: "run-1-r1",
              agent: "builder-1",
              state: "finished",
              ended_at: "2026-12-30T10:00:00Z",
              evidence_ref: null,
              reviewer_label: "operator",
              attempt: 1,
              fence: 1,
              task_run_index: 1,
              task_run_count: 1,
            },
          }),
        },
      ];
    }
    return usual(tool, args);
  };
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") {
      return Response.json({
        identity: "operator",
        kind: "human",
        verified: true,
        auth: "cookie",
        org_id: "default",
        hub_owner: true,
        csrf_token: "t-op",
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
      });
    }
    const tool = url.replace("/api/tools/", "");
    const args = JSON.parse(String(init?.body));
    calls.push({ tool, args, csrf: (init?.headers as Record<string, string>)["x-csrf-token"] });
    const [status, body] = answer(tool, args);
    return Response.json(body, { status });
  });

  open({ task: 1 });
  fireEvent.click(await screen.findByRole("button", { name: "New task" }));
  const createBtn = (await screen.findByRole("button", { name: "Create task" })) as HTMLButtonElement;
  await waitFor(() => expect(createBtn.disabled).toBe(true));
  expect(document.querySelector('[data-slot="task-add-profile-note"]')?.textContent).toContain(
    '[profiles] operator = "coordinator"',
  );

  const dialog = document.querySelector("dialog")!;
  const acceptBtn = (await within(dialog).findByRole("button", { name: "Accept" })) as HTMLButtonElement;
  const sendBackBtn = within(dialog).getByRole("button", { name: "Send back" }) as HTMLButtonElement;
  const saveBtn = within(dialog).getByRole("button", { name: "Save changes" }) as HTMLButtonElement;
  await waitFor(() => {
    expect(acceptBtn.disabled).toBe(true);
    expect(sendBackBtn.disabled).toBe(true);
    expect(saveBtn.disabled).toBe(true);
  });
  expect(dialog.querySelector('[data-slot="review-profile-note"]')?.textContent).toContain(
    '[profiles] operator = "coordinator"',
  );
  expect(dialog.querySelector('[data-slot="task-update-profile-note"]')?.textContent).toContain(
    '[profiles] operator = "coordinator"',
  );
  expect(
    calls.some((c) => ["task_add", "task_update", "coordination_manage"].includes(c.tool)),
  ).toBe(false);
});
