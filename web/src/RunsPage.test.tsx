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
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { RunDetailPage } from "./RunDetailPage";
import {
  formatDetailFields,
  isSecretKey,
  parseNodeItemIdFromEvidenceRef,
  parseRunsSearch,
  redactValue,
  resolveNodeItemIdForRun,
  type RunRow,
  type RunsSearch,
  summarizeNodeReceipt,
  validateRunsSearch,
} from "./runs";
import { RunsPage } from "./RunsPage";
import { taskDetailQuery } from "./tasks";

interface ToolCall {
  url: string;
  method: string;
  tool: string;
  args: Record<string, unknown>;
  csrf: string | undefined;
}

const sampleRun = (id: string, over: Partial<RunRow> = {}): RunRow => ({
  run_id: id,
  kind: "session",
  task_id: 42,
  agent: "builder-1",
  status: "running",
  outcome: null,
  started_at: "2026-06-01T10:00:00Z",
  ended_at: null,
  lease_expires_at: null,
  abandoned: false,
  abandon_reason: null,
  links: {
    self: { kind: "session", id },
    task: { kind: "task", id: "42" },
    delegation: null,
    dispatch_run: null,
    evidence: [{ kind: "evidence_event", id: "01EV1" }],
  },
  ...over,
});

let calls: ToolCall[];
let fetchUrls: string[];
let answer: (tool: string, args: Record<string, unknown>) => [number, unknown];

beforeEach(() => {
  localStorage.clear();
  calls = [];
  fetchUrls = [];
  answer = (tool, args) => {
    if (tool === "run_list") {
      return [
        200,
        {
          runs: [
            sampleRun("run-sess-1", {
              kind: "session",
              agent: "builder-1",
              status: "abandoned",
              abandoned: true,
              abandon_reason: "stale_heartbeat",
              task_id: 42,
            }),
            sampleRun("run-disp-2", {
              kind: "dispatch",
              agent: "builder-2",
              status: "completed",
              outcome: "completed",
              ended_at: "2026-06-01T11:00:00Z",
              task_id: 99,
            }),
          ],
          count: 2,
          truncated: false,
          next_cursor: null,
          limit: 200,
        },
      ];
    }
    if (tool === "run_get") {
      return [
        200,
        {
          run: sampleRun(String(args.run_id), {
            kind: "node",
            status: "completed",
            outcome: "ok",
            ended_at: "2026-06-01T10:30:00Z",
            abandoned: false,
            delegation_id: 17,
            notes: "line one\nline two",
            auth_token: "top-secret-tok",
            meta: {
              api_key: "sk-hidden",
              nested: [{ Token: "bearer-hidden", Cookie: "sid=hidden", ok: "visible" }],
              Authorization: "Bearer xyz",
              user_passwd: "pw-hidden",
            },
            links: {
              self: { kind: "run", id: String(args.run_id) },
              task: { kind: "task", id: "42" },
              delegation: { kind: "delegation", id: "17" },
              dispatch_run: { kind: "run", id: "disp-parent-1" },
              evidence: [
                { kind: "evidence_event", id: "01EV1" },
                { kind: "evidence_event", id: "01EV2" },
              ],
            },
          }),
        },
      ];
    }
    return [404, { message: "unexpected tool" }];
  };

  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    fetchUrls.push(url);
    if (url === "/api/session") {
      return Response.json({ identity: "operator", auth: "cookie", csrf_token: "csrf-runs-1" });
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
  localStorage.clear();
});

function openApp(initialPath: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const root = createRootRoute({ component: () => <Outlet /> });
  const runs = createRoute({
    getParentRoute: () => root,
    path: "/runs",
    validateSearch: (raw: Record<string, unknown>): RunsSearch => validateRunsSearch(raw),
    component: function RunsRouteStub() {
      const navigate = runs.useNavigate();
      const search = parseRunsSearch(runs.useSearch() as Record<string, unknown>);
      return (
        <RunsPage
          search={search}
          onSearch={(next) => void navigate({ search: parseRunsSearch(next as Record<string, unknown>) })}
        />
      );
    },
  });
  const runDetail = createRoute({
    getParentRoute: () => root,
    path: "/runs/$id",
    component: function RunDetailRouteStub() {
      const { id } = runDetail.useParams();
      return <RunDetailPage key={id} id={id} />;
    },
  });
  const work = createRoute({
    getParentRoute: () => root,
    path: "/work",
    component: () => <p data-testid="work-page">Work</p>,
  });
  const delegationDetail = createRoute({
    getParentRoute: () => root,
    path: "/delegations/$id",
    component: () => <p data-testid="delegation-page">Delegation</p>,
  });
  const router = createRouter({
    routeTree: root.addChildren([runs, runDetail, work, delegationDetail]),
    basepath: "/ui/app",
    history: createMemoryHistory({ initialEntries: [initialPath] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { client, router };
}

it("redacts every secret-shaped key at any depth matching ui/mod.rs", () => {
  for (const k of [
    "token",
    "Token",
    "access_token",
    "client_secret",
    "password",
    "PASSWD",
    "api_key",
    "myApiKey",
    "Authorization",
    "set_cookie",
  ]) {
    expect(isSecretKey(k)).toBe(true);
  }
  expect(isSecretKey("agent")).toBe(false);
  expect(isSecretKey("outcome")).toBe(false);

  const redacted = redactValue({
    a: 1,
    nested: { api_key: "x", list: [{ Token: "y", keep: "z" }] },
  }) as Record<string, unknown>;
  expect(redacted).toEqual({
    a: 1,
    nested: { api_key: "[redacted]", list: [{ Token: "[redacted]", keep: "z" }] },
  });

  const fields = formatDetailFields({
    zeta: "last",
    links: { evidence: [] },
    api_key: "secret-top",
    alpha: { password: "pw", ok: true },
    multi: "a\nb",
    empty: null,
  });
  expect(fields.map((f) => f.key)).toEqual(["alpha", "api_key", "empty", "multi", "zeta"]);
  expect(fields.find((f) => f.key === "api_key")).toEqual({
    key: "api_key",
    value: "[redacted]",
    pre: false,
  });
  expect(fields.find((f) => f.key === "alpha")?.pre).toBe(true);
  expect(fields.find((f) => f.key === "alpha")?.value).toContain('"[redacted]"');
  expect(fields.find((f) => f.key === "alpha")?.value).not.toContain("pw");
  expect(fields.find((f) => f.key === "multi")?.pre).toBe(true);
  expect(fields.find((f) => f.key === "empty")?.value).toBe("");
});

it("calls run_list with limit 200 + CSRF, renders runs with abandoned chips, task links, and run links without Classic view", async () => {
  openApp("/ui/app/runs");

  const runLink = await screen.findByRole("link", { name: "run-sess-1" });
  expect(runLink.getAttribute("href")).toBe("/ui/app/runs/run-sess-1");
  expect(screen.getByRole("link", { name: "#42" }).getAttribute("href")).toBe("/ui/app/work?task=42");
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();
  expect(screen.getByText("abandoned: stale_heartbeat")).toBeTruthy();
  expect(screen.getByText("run-disp-2")).toBeTruthy();

  expect(calls).toHaveLength(1);
  expect(calls[0]).toEqual({
    url: "/api/tools/run_list",
    method: "POST",
    tool: "run_list",
    args: { limit: 200 },
    csrf: "csrf-runs-1",
  });
  expect(fetchUrls.some((u) => u.startsWith("/api/runs"))).toBe(false);
});

it("sends agent and kind filters to run_list, drops unknown kind silently, and filters status client-side with notice", async () => {
  const { router } = openApp("/ui/app/runs?agent=builder-1&kind=bogus&status=completed");

  expect(await screen.findByText("Status matches among the newest 200 runs.")).toBeTruthy();
  expect(screen.getByText("run-disp-2")).toBeTruthy();
  expect(screen.queryByText("run-sess-1")).toBeNull();

  // Unknown kind was dropped silently; status was NOT sent to run_list.
  expect(calls[0]?.args).toEqual({ limit: 200, agent: "builder-1" });
  const currentSearch = router.state.matches.at(-1)?.search as RunsSearch;
  expect(currentSearch.agent).toBe("builder-1");
  expect(currentSearch.kind).toBeUndefined();
  expect(currentSearch.status).toBe("completed");

  // Submitting the filter form updates URL and sends valid kind to run_list.
  const form = screen.getByRole("form", { name: "Filter runs" });
  fireEvent.change(within(form).getByLabelText("Agent"), { target: { value: "builder-2" } });
  fireEvent.change(within(form).getByLabelText("Kind"), { target: { value: "dispatch" } });
  fireEvent.change(within(form).getByLabelText("Status"), { target: { value: "" } });
  fireEvent.submit(form);

  await waitFor(() =>
    expect(calls.some((c) => c.tool === "run_list" && c.args.agent === "builder-2" && c.args.kind === "dispatch")).toBe(
      true,
    ),
  );
  expect(screen.queryByText("Status matches among the newest 200 runs.")).toBeNull();
});

it("shows truncation notice when truncated is true and empty notice when no rows match", async () => {
  answer = () => [
    200,
    {
      runs: [sampleRun("run-1", { status: "running" })],
      count: 1,
      truncated: true,
      next_cursor: "2026-06-01T10:00:00Z|run-1",
      limit: 200,
    },
  ];
  openApp("/ui/app/runs");
  expect(await screen.findByText("Showing the newest 200 runs.")).toBeTruthy();

  cleanup();
  answer = () => [200, { runs: [], count: 0, truncated: false, next_cursor: null, limit: 200 }];
  openApp("/ui/app/runs");
  expect(await screen.findByText("No runs.")).toBeTruthy();
});

it("renders an inline alert preserving exact message on 403 profile refusal", async () => {
  answer = () => [403, { message: "run_list is not in this profile" }];
  openApp("/ui/app/runs");

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("run_list is not in this profile");
  expect(screen.queryByText("No runs.")).toBeNull();
});

const cancelledDispatch = (id: string, over: Partial<RunRow> = {}) =>
  sampleRun(id, {
    kind: "dispatch",
    status: "cancelled",
    outcome: "cancelled",
    ended_at: "2026-06-01T10:30:00Z",
    ...over,
  });

it("keeps cancelled dispatches filterable and requires an explicit stop confirmation", async () => {
  const runs = [
    cancelledDispatch("run-node", { termination_outcome: "unknown" }),
    cancelledDispatch("run-legacy"),
    cancelledDispatch("run-null", { termination_outcome: null }),
    cancelledDispatch("run-unrecognized", { termination_outcome: "other" }),
    cancelledDispatch("run-confirmed", { termination_outcome: "confirmed" }),
    cancelledDispatch("node-item", { kind: "node" }),
    sampleRun("run-live", { kind: "dispatch", termination_outcome: "requested" }),
  ];
  answer = () => [200, { runs }];
  openApp("/ui/app/runs?status=cancelled");

  const row = (name: string) => within(screen.getByRole("row", { name: new RegExp(name) }));
  await screen.findByRole("link", { name: "run-node" });
  for (const id of ["run-node", "run-legacy", "run-null", "run-unrecognized"]) {
    expect(row(id).getByText("Stop unconfirmed")).toBeTruthy();
    expect(row(id).getByText("Hub record")).toBeTruthy();
  }
  expect(row("run-confirmed").getByText("Stop confirmed")).toBeTruthy();
  expect(row("node-item").queryByText(/Stop/)).toBeNull();
  expect(screen.queryByText("run-live")).toBeNull();
  expect(calls.map((c) => c.tool)).toEqual(["run_list"]);
});

it("distinguishes a stop request and an unresolved lease from ordinary failures", async () => {
  const runs = [
    sampleRun("run-live", { kind: "dispatch", termination_outcome: "requested" }),
    sampleRun("run-lost", {
      kind: "dispatch", status: "failed", failure_reason: "lease_expired_outcome_unknown",
    }),
    sampleRun("run-reconciled", {
      kind: "dispatch", status: "failed", failure_reason: "lease_expired_outcome_unknown",
      termination_outcome: "confirmed",
    }),
    sampleRun("run-crash", { kind: "dispatch", status: "failed", failure_reason: "exit_1" }),
    sampleRun("session-1", { kind: "session", termination_outcome: "requested" }),
  ];
  answer = () => [200, { runs }];
  openApp("/ui/app/runs");

  expect(await screen.findByText("Stop requested")).toBeTruthy();
  expect(screen.getByRole("row", { name: /run-lost.*Stop unconfirmed/ })).toBeTruthy();
  expect(screen.getByRole("row", { name: /run-reconciled.*Stop confirmed/ })).toBeTruthy();
  expect(screen.getByRole("row", { name: /run-crash/ }).textContent).not.toContain("Stop");
});

it("refreshes the stop confirmation without treating the hub timestamp as a worker exit", async () => {
  let termination = "unknown";
  answer = () => [200, { run: cancelledDispatch("run-1", { termination_outcome: termination }) }];
  openApp("/ui/app/runs/run-1");

  expect(await screen.findByText("Stop unconfirmed")).toBeTruthy();
  expect(screen.getByText(/work may still be running/i)).toBeTruthy();
  expect(screen.getByText(/hub recorded cancellation/i)).toBeTruthy();
  expect(screen.queryByText(/· ended/)).toBeNull();
  termination = "confirmed";
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(await screen.findByText("Stop confirmed")).toBeTruthy();
  expect(screen.queryByText(/work may still be running/i)).toBeNull();
  expect(screen.getByText(/hub recorded cancellation/i)).toBeTruthy();
  expect(calls.map((c) => c.tool)).toEqual(["run_get", "run_get"]);
});

it("hides a prior stop confirmation when the refresh is denied", async () => {
  answer = () => [200, { run: cancelledDispatch("run-1", { termination_outcome: "confirmed" }) }];
  openApp("/ui/app/runs/run-1");
  expect(await screen.findByText("Stop confirmed")).toBeTruthy();

  answer = () => [403, { message: "Run access denied" }];
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(await screen.findByText("Run access denied")).toBeTruthy();
  expect(screen.queryByText("Stop confirmed")).toBeNull();
  expect(screen.queryByRole("region", { name: "Details" })).toBeNull();
});

const reviewRunId = "run-42-r2";
const reviewTask = { status: "waiting_review", waiting_review_run_id: reviewRunId };

function mockFinishedDispatch(readTask: () => [number, unknown]) {
  answer = (tool, args) => {
    if (tool === "run_get") {
      return [200, { run: sampleRun(String(args.run_id), { kind: "dispatch", status: "finished" }) }];
    }
    if (tool === "platform_object_get" && args.kind === "task" && args.id === "42") {
      return readTask();
    }
    return [404, { message: "unexpected tool" }];
  };
}

it("links a finished dispatch awaiting review to its task drawer", async () => {
  mockFinishedDispatch(() => [200, { task: reviewTask }]);
  openApp(`/ui/app/runs/${reviewRunId}`);

  const link = await screen.findByRole("link", { name: "Awaiting review" });
  expect(link.getAttribute("href")).toBe("/ui/app/work?task=42");
  expect(calls.map((c) => c.tool)).toEqual(["run_get", "platform_object_get"]);
});

it("leaves the review link off an older attempt of the same task", async () => {
  mockFinishedDispatch(() => [200, { task: reviewTask }]);
  const { client } = openApp("/ui/app/runs/run-42-r1");

  await act(async () => {
    await waitFor(() => expect(client.getQueryState(taskDetailQuery(42).queryKey)?.status).toBe("success"));
  });
  expect(screen.getByRole("heading", { name: "Run run-42-r1" })).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Awaiting review" })).toBeNull();
});

it.each([403, 404])("keeps run detail usable when task detail returns %i", async (status) => {
  mockFinishedDispatch(() => [status, { message: "Task unavailable" }]);
  const { client } = openApp(`/ui/app/runs/${reviewRunId}`);

  await waitFor(() => expect(client.getQueryState(taskDetailQuery(42).queryKey)?.status).toBe("error"));
  expect(screen.getByRole("region", { name: "Details" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "#42" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByRole("link", { name: "Awaiting review" })).toBeNull();
});

it("clears the review link when Refresh finds that the review has been resolved", async () => {
  let taskStatus = "waiting_review";
  mockFinishedDispatch(() => [200, { task: { ...reviewTask, status: taskStatus } }]);
  const { client } = openApp(`/ui/app/runs/${reviewRunId}`);
  expect(await screen.findByRole("link", { name: "Awaiting review" })).toBeTruthy();

  taskStatus = "done";
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(client.getQueryData(taskDetailQuery(42).queryKey)?.task.status).toBe("done"));
  });
  expect(screen.queryByRole("link", { name: "Awaiting review" })).toBeNull();
  expect(screen.getByRole("region", { name: "Details" })).toBeTruthy();
});

it("renders RunDetailPage with summary, evidence count, cross-links, redacted alphabetical details, and zero localStorage caching", async () => {
  const setItemSpy = vi.spyOn(Storage.prototype, "setItem");
  openApp("/ui/app/runs/node-item-7");

  expect(await screen.findByRole("heading", { name: /Run node-item-7/ })).toBeTruthy();
  expect(screen.getByText(/2 ledger event\(s\)/)).toBeTruthy();
  expect(screen.getByRole("link", { name: "← Runs" }).getAttribute("href")).toBe("/ui/app/runs");
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();
  expect(screen.getByRole("link", { name: "#42" }).getAttribute("href")).toBe("/ui/app/work?task=42");
  expect(screen.getByRole("link", { name: "#17" }).getAttribute("href")).toBe("/ui/app/delegations/17");
  expect(screen.getByRole("link", { name: "disp-parent-1" }).getAttribute("href")).toBe("/ui/app/runs/disp-parent-1");

  expect(calls[0]).toEqual({
    url: "/api/tools/run_get",
    method: "POST",
    tool: "run_get",
    args: { run_id: "node-item-7" },
    csrf: "csrf-runs-1",
  });
  expect(fetchUrls.some((u) => u.startsWith("/api/runs"))).toBe(false);

  // Details <dl> is alphabetically sorted, excludes "links", and redacts secret keys at all depths.
  const detailsSection = screen.getByRole("region", { name: "Details" });
  const terms = Array.from(detailsSection.querySelectorAll("dt")).map((el) => el.textContent);
  expect(terms).not.toContain("links");
  expect(terms).toEqual([...terms].sort((a, b) => ((a ?? "") < (b ?? "") ? -1 : (a ?? "") > (b ?? "") ? 1 : 0)));

  const html = detailsSection.innerHTML;
  expect(html).toContain("[redacted]");
  expect(html).not.toContain("top-secret-tok");
  expect(html).not.toContain("sk-hidden");
  expect(html).not.toContain("bearer-hidden");
  expect(html).not.toContain("sid=hidden");
  expect(html).not.toContain("Bearer xyz");
  expect(html).not.toContain("pw-hidden");
  expect(html).toContain("visible");

  // Multiline string and nested object render inside <pre>.
  const pres = Array.from(detailsSection.querySelectorAll("pre")).map((el) => el.textContent ?? "");
  expect(pres.some((p) => p.includes("line one\nline two"))).toBe(true);
  expect(pres.some((p) => p.includes('"api_key": "[redacted]"'))).toBe(true);

  // Never caches run detail in localStorage.
  expect(setItemSpy).not.toHaveBeenCalled();
  expect(localStorage.length).toBe(0);
  setItemSpy.mockRestore();
});

it("guards >128-char run ids client-side without calling run_get", async () => {
  const longId = "r".repeat(129);
  openApp(`/ui/app/runs/${longId}`);

  expect(await screen.findByRole("heading", { name: "Run unavailable" })).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("unknown run");
  expect(screen.getByRole("link", { name: "← Runs" }).getAttribute("href")).toBe("/ui/app/runs");
  expect(calls).toHaveLength(0);
});

it("shows Run unavailable alert on 404 and 403 from run_get", async () => {
  answer = () => [404, { message: 'unknown run "missing-1"' }];
  openApp("/ui/app/runs/missing-1");
  expect(await screen.findByRole("heading", { name: "Run unavailable" })).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain('unknown run "missing-1"');
  expect(screen.getByRole("link", { name: "← Runs" }).getAttribute("href")).toBe("/ui/app/runs");

  cleanup();
  answer = () => [403, { message: "run_get is not in this profile" }];
  openApp("/ui/app/runs/secret-1");
  expect(await screen.findByRole("heading", { name: "Run unavailable" })).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("run_get is not in this profile");
});

it("displays task run count (run X of Y) distinctly from attempt on RunsPage", async () => {
  const usual = answer;
  answer = (tool, args) => {
    if (tool === "run_list") {
      return [
        200,
        {
          runs: [
            {
              kind: "dispatch",
              run_id: "run-99-r2",
              status: "finished",
              agent: "builder-1",
              started_at: "2026-12-30T10:00:00Z",
              ended_at: "2026-12-30T10:05:00Z",
              task_id: 99,
              task_run_index: 2,
              task_run_count: 3,
              review_on_finish: true,
              reviewer_label: "operator",
            },
          ],
          truncated: false,
        },
      ];
    }
    return usual(tool, args);
  };
  openApp("/ui/app/runs");
  expect(await screen.findByText(/run 2 of 3/)).toBeTruthy();
});

it("parses node item ids strictly and summarizes node receipts", () => {
  expect(parseNodeItemIdFromEvidenceRef("node:Desktop:nd-e796eb94609d4ad6")).toBe("nd-e796eb94609d4ad6");
  expect(parseNodeItemIdFromEvidenceRef("node:my-node_1:nd-0123456789abcdef")).toBe("nd-0123456789abcdef");
  expect(parseNodeItemIdFromEvidenceRef("pr#2@new-r2")).toBeNull();
  expect(parseNodeItemIdFromEvidenceRef("node:Desktop:nd-SHORT")).toBeNull();
  expect(parseNodeItemIdFromEvidenceRef(null)).toBeNull();

  expect(
    resolveNodeItemIdForRun({ kind: "dispatch", run_id: "run-1", evidence_ref: "node:Desktop:nd-e796eb94609d4ad6" }),
  ).toBe("nd-e796eb94609d4ad6");
  expect(resolveNodeItemIdForRun({ kind: "node", run_id: "nd-0123456789abcdef", evidence_ref: null })).toBe(
    "nd-0123456789abcdef",
  );
  expect(resolveNodeItemIdForRun({ kind: "dispatch", run_id: "run-1", evidence_ref: "abc123" })).toBeNull();

  const empty = summarizeNodeReceipt({
    item_id: "nd-e796eb94609d4ad6",
    status: "finished",
    receipt: { status: "finished", text: "   ", exit_code: 0, files_modified: [], truncated: false },
  });
  expect(empty.hasReceipt).toBe(true);
  expect(empty.hasAnswer).toBe(false);
  expect(empty.exitCode).toBe(0);
  expect(empty.filesChangedCount).toBe(0);
  expect(empty.truncated).toBe(false);

  const running = summarizeNodeReceipt({
    item_id: "nd-e796eb94609d4ad6",
    status: "claimed",
    receipt: null,
  });
  expect(running.hasReceipt).toBe(false);
  expect(running.inProgress).toBe(true);
});

it("shows the node receipt answer on RunDetailPage for node-backed dispatch runs and refetches on Refresh", async () => {
  let receiptText = "<b>escaped</b>\nCompleted step 1.";
  answer = (tool, args) => {
    if (tool === "run_get") {
      return [
        200,
        {
          run: sampleRun(String(args.run_id), {
            kind: "dispatch",
            status: "finished",
            outcome: "finished",
            ended_at: "2026-12-30T16:25:00Z",
            evidence_ref: "node:Desktop:nd-e796eb94609d4ad6",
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
              text: receiptText,
              exit_code: 0,
              files_modified: ["README.md"],
              truncated: false,
            },
          },
        },
      ];
    }
    return [404, { message: "unexpected tool" }];
  };

  openApp("/ui/app/runs/run-3480-1");
  const answerRegion = await screen.findByRole("region", { name: "Run answer" });
  expect(await within(answerRegion).findByText("exit code 0")).toBeTruthy();
  expect(within(answerRegion).getByText("1 file changed")).toBeTruthy();
  expect(answerRegion.querySelector("pre")!.textContent).toBe("<b>escaped</b>\nCompleted step 1.");
  expect(answerRegion.querySelector("b")).toBeNull();

  receiptText = "Updated receipt text.";
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  await waitFor(() => expect(answerRegion.querySelector("pre")!.textContent).toBe("Updated receipt text."));
  expect(calls.filter((c) => c.tool === "node_items")).toHaveLength(2);
});

it("shows empty-answer notice, refusal notice, and local-harness notice cleanly on RunDetailPage", async () => {
  // 1. Empty answer on a node run
  answer = (tool, args) => {
    if (tool === "run_get") {
      return [
        200,
        {
          run: sampleRun(String(args.run_id), {
            kind: "node",
            status: "finished",
            outcome: "finished",
            evidence_ref: "node:Desktop:nd-e796eb94609d4ad6",
          }),
        },
      ];
    }
    if (tool === "node_items") {
      return [
        200,
        {
          item: {
            item_id: "nd-e796eb94609d4ad6",
            status: "finished",
            receipt: { status: "finished", text: "", exit_code: 0, files_modified: [], truncated: false },
          },
        },
      ];
    }
    return [404, { message: "unexpected" }];
  };
  openApp("/ui/app/runs/nd-e796eb94609d4ad6");
  const emptyRegion = await screen.findByRole("region", { name: "Run answer" });
  expect(await within(emptyRegion).findByText("This run finished without an answer.")).toBeTruthy();
  expect(within(emptyRegion).getByText("exit code 0")).toBeTruthy();
  expect(within(emptyRegion).getByText("0 files changed")).toBeTruthy();

  // 2. node_items refused (404/403)
  cleanup();
  answer = (tool, args) => {
    if (tool === "run_get") {
      return [
        200,
        {
          run: sampleRun(String(args.run_id), {
            kind: "dispatch",
            status: "finished",
            evidence_ref: "node:Desktop:nd-0123456789abcdef",
          }),
        },
      ];
    }
    if (tool === "node_items") {
      return [404, { message: "no node item nd-0123456789abcdef visible to you" }];
    }
    return [404, { message: "unexpected" }];
  };
  openApp("/ui/app/runs/run-hidden-1");
  const deniedRegion = await screen.findByRole("region", { name: "Run answer" });
  expect((await within(deniedRegion).findByRole("alert")).textContent).toContain(
    "no node item nd-0123456789abcdef visible to you",
  );
  expect(screen.getByRole("region", { name: "Details" })).toBeTruthy();

  // 3. Local harness dispatch run (does not call node_items)
  cleanup();
  calls = [];
  answer = (tool, args) => {
    if (tool === "run_get") {
      return [
        200,
        {
          run: sampleRun(String(args.run_id), {
            kind: "dispatch",
            status: "finished",
            harness: "codex",
            evidence_ref: "commit-abc123",
          }),
        },
      ];
    }
    return [404, { message: "unexpected" }];
  };
  openApp("/ui/app/runs/run-local-1");
  const localRegion = await screen.findByRole("region", { name: "Run answer" });
  expect(within(localRegion).getByText(/local harness run \(codex\)/i)).toBeTruthy();
  await waitFor(() => expect(calls.map((c) => c.tool)).toEqual(["run_get", "platform_object_get"]));
});
